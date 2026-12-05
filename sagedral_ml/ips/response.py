"""
IPSModule for executing Linux network firewall blocking actions (nftables / iptables).
Strictly validates IP addresses and enforces Whitelist Protection.
"""

import ipaddress
import logging
import re
import shutil
import subprocess
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Set

logger = logging.getLogger("sagedral_ml.ips.response")

HARDCODED_WHITELIST: Set[str] = {"127.0.0.1", "::1"}


def get_local_ip_addresses() -> Set[str]:
    """Enumerate all local IPv4/IPv6 addresses assigned to ANY interface on the
    running host (lo, eth0 NAT, eth1 bridged, wifi0, docker0, etc.) and return
    as a set of validated IP strings.

    Purpose: prevents SAGEDRAL-ML from auto-blocking its OWN host IP addresses
    when the user accidentally points capture.interface to an internal/NAT
    interface and sees legitimate self-traffic (ssh, dashboard HTTP, apt)
    classified as anomaly DDoS.
    """
    found: Set[str] = set()
    try:
        res = subprocess.run(
            ["ip", "-o", "addr", "show"],
            capture_output=True, text=True, timeout=3,
        )
    except Exception as e:
        logger.debug(f"Could not list local IPs: {e}")
        return found
    ipv4_re = re.compile(r"\binet\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})")
    ipv6_re = re.compile(r"\binet6\s+([0-9a-fA-F:]+)")
    for line in res.stdout.splitlines():
        for m in ipv4_re.finditer(line):
            try:
                found.add(str(ipaddress.IPv4Address(m.group(1))))
            except ValueError:
                pass
        for m in ipv6_re.finditer(line):
            tok = m.group(1).split("/", 1)[0]
            try:
                found.add(str(ipaddress.IPv6Address(tok)))
            except ValueError:
                pass
    return found


def get_local_broadcast_addresses() -> Set[str]:
    """Directed-broadcast addresses of local IPv4 subnets (``brd`` field)."""
    found: Set[str] = set()
    try:
        res = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"],
            capture_output=True, text=True, timeout=3,
        )
    except Exception as e:
        logger.debug(f"Could not list broadcast addresses: {e}")
        return found
    for match in re.finditer(r"\bbrd\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})", res.stdout):
        try:
            found.add(str(ipaddress.IPv4Address(match.group(1))))
        except ValueError:
            pass
    return found


def validate_ip(ip: str) -> str:
    """
    Validate and sanitize IP address string.
    Raises ValueError if IP is invalid.
    """
    if not ip or not isinstance(ip, str):
        raise ValueError("IP address must be a non-empty string.")

    cleaned = ip.strip()
    try:
        parsed = ipaddress.ip_address(cleaned)
        return str(parsed)
    except ValueError:
        raise ValueError(f"Invalid IP address format: '{ip}'")


def validate_ip_or_network(value: str) -> str:
    """Validate either a single IP address or a CIDR network and return canonical string."""
    if not value or not isinstance(value, str):
        raise ValueError("IP address or CIDR network must be a non-empty string.")

    cleaned = value.strip()
    try:
        if "/" in cleaned:
            return str(ipaddress.ip_network(cleaned, strict=False))
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        raise ValueError(f"Invalid IP/CIDR format: '{value}'")


IPTABLES_CHAINS = (("INPUT", "-s"), ("FORWARD", "-s"), ("OUTPUT", "-d"))


def _nft_already_exists(stderr: Optional[str]) -> bool:
    return "File exists" in (stderr or "")


def _nft_missing(stderr: Optional[str]) -> bool:
    text = stderr or ""
    return "No such file or directory" in text or "does not exist" in text


def _iptables_rule(binary: str, action: str, chain: str, flag: str, target: str) -> List[str]:
    return [binary, action, chain, flag, target, "-j", "DROP"]


def _iptables_ensure(binary: str, chain: str, flag: str, target: str) -> bool:
    """Insert a DROP rule only when an identical rule is not present (-C)."""
    check = subprocess.run(
        _iptables_rule(binary, "-C", chain, flag, target), capture_output=True, timeout=5
    )
    if check.returncode == 0:
        return True
    insert = subprocess.run(
        _iptables_rule(binary, "-I", chain, flag, target), capture_output=True, timeout=5
    )
    return insert.returncode == 0


def _iptables_remove_all(binary: str, chain: str, flag: str, target: str) -> None:
    """Delete every duplicate of the DROP rule (older versions inserted copies)."""
    for _ in range(32):
        result = subprocess.run(
            _iptables_rule(binary, "-D", chain, flag, target), capture_output=True, timeout=5
        )
        if result.returncode != 0:
            return


def calculate_escalated_duration(base_duration_seconds: Optional[int], strike_count: int) -> Optional[int]:
    """Return strike-based block duration. None/0 means permanent."""
    if base_duration_seconds is None or base_duration_seconds <= 0:
        return None
    if strike_count <= 1:
        multiplier = 1
    elif strike_count == 2:
        multiplier = 4
    elif strike_count == 3:
        multiplier = 24
    elif strike_count == 4:
        multiplier = 168
    else:
        return None
    return int(base_duration_seconds * multiplier)


def get_default_gateway() -> Optional[str]:
    """Detect default route gateway IP address from system route table."""
    try:
        res = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=3)
        match = re.search(r"default via (\S+)", res.stdout)
        if match:
            return validate_ip(match.group(1))
    except Exception as e:
        logger.debug(f"Could not detect default gateway: {e}")
    return None


class IPSModule:
    """
    Intrusion Prevention System response manager.
    Executes packet drop / IP block rules on Linux host.
    """

    def __init__(
        self,
        enabled: bool = True,
        preferred_backend: str = "nftables",
        whitelist: Optional[List[str]] = None,
        auto_unblock_after: int = 3600,
        protected_networks: Optional[List[str]] = None,
    ):
        self.enabled = enabled
        self.preferred_backend = preferred_backend.lower()
        self.auto_unblock_after = auto_unblock_after
        self.whitelist_single_ips: Set[ipaddress._BaseAddress] = set()
        self.whitelist_subnets: List[ipaddress._BaseNetwork] = []
        self._parse_whitelist_entries(whitelist or [])
        # Protected assets (gateway, management, servers) are treated exactly
        # like whitelist entries for every block path.
        self.protected_single_ips: Set[ipaddress._BaseAddress] = set()
        self.protected_subnets: List[ipaddress._BaseNetwork] = []
        self.set_protected_networks(protected_networks or [])
        self.gateway_ip: Optional[str] = get_default_gateway()
        self.local_ips: Set[str] = get_local_ip_addresses()

        self.backend = self._determine_backend()

        if self.enabled and self.backend == "nftables":
            self.setup_nftables_table()

    def set_protected_networks(self, entries: List[Any]) -> None:
        singles: Set[ipaddress._BaseAddress] = set()
        subnets: List[ipaddress._BaseNetwork] = []
        for entry in entries or []:
            cleaned = str(entry or "").strip()
            if not cleaned:
                continue
            try:
                if "/" in cleaned:
                    subnets.append(ipaddress.ip_network(cleaned, strict=False))
                else:
                    singles.add(ipaddress.ip_address(cleaned))
            except ValueError:
                logger.warning(f"Skipping invalid protected network entry: '{entry}'")
        self.protected_single_ips = singles
        self.protected_subnets = subnets

    def _parse_whitelist_entries(self, entries: List[Any]) -> None:
        for entry in entries:
            if isinstance(entry, dict):
                entry = entry.get("ip", "")
            if not entry or not isinstance(entry, str):
                continue
            cleaned = entry.strip()
            try:
                if "/" in cleaned:
                    network = ipaddress.ip_network(cleaned, strict=False)
                    self.whitelist_subnets.append(network)
                else:
                    addr = ipaddress.ip_address(cleaned)
                    self.whitelist_single_ips.add(addr)
            except ValueError:
                logger.warning(f"Skipping invalid whitelist entry: '{entry}'")

    def _determine_backend(self) -> str:
        if self.preferred_backend == "nftables" and shutil.which("nft"):
            return "nftables"
        elif shutil.which("iptables"):
            return "iptables"
        elif shutil.which("nft"):
            return "nftables"
        else:
            logger.error("Neither nftables nor iptables found in PATH: the IPS CANNOT block anything (install nftables).")
            return "none"

    def is_whitelisted(self, ip: str) -> bool:
        try:
            clean_ip_str = validate_ip(ip)
            parsed_ip = ipaddress.ip_address(clean_ip_str)
        except ValueError:
            return True

        if clean_ip_str in HARDCODED_WHITELIST:
            return True
        if parsed_ip in self.whitelist_single_ips or parsed_ip in self.protected_single_ips:
            return True
        for subnet in list(self.whitelist_subnets) + list(self.protected_subnets):
            if parsed_ip in subnet:
                return True
        if self.gateway_ip and clean_ip_str == self.gateway_ip:
            return True
        if clean_ip_str in self.local_ips:
            return True
        return False

    def add_to_whitelist(self, entry: str) -> bool:
        cleaned = (entry or "").strip()
        if not cleaned:
            return False
        try:
            if "/" in cleaned:
                network = ipaddress.ip_network(cleaned, strict=False)
                self.whitelist_subnets.append(network)
            else:
                addr = ipaddress.ip_address(cleaned)
                self.whitelist_single_ips.add(addr)
            return True
        except ValueError:
            return False

    def remove_from_whitelist(self, entry: str) -> bool:
        cleaned = (entry or "").strip()
        if not cleaned:
            return False
        try:
            if "/" in cleaned:
                network = ipaddress.ip_network(cleaned, strict=False)
                if network in self.whitelist_subnets:
                    self.whitelist_subnets.remove(network)
                    return True
            else:
                addr = ipaddress.ip_address(cleaned)
                if addr in self.whitelist_single_ips:
                    self.whitelist_single_ips.remove(addr)
                    return True
        except ValueError:
            pass
        return False

    def is_entry_whitelisted(self, entry: str) -> bool:
        """Validate a single IP or CIDR and check if it overlaps the protected whitelist."""
        try:
            if "/" in (entry or ""):
                network = ipaddress.ip_network(entry.strip(), strict=False)
                singles = set(self.whitelist_single_ips) | set(self.protected_single_ips)
                singles |= {ipaddress.ip_address(ip) for ip in HARDCODED_WHITELIST}
                if self.gateway_ip:
                    singles.add(ipaddress.ip_address(self.gateway_ip))
                for local in self.local_ips:
                    try:
                        singles.add(ipaddress.ip_address(local))
                    except ValueError:
                        pass
                if any(ip.version == network.version and ip in network for ip in singles):
                    return True
                subnets = list(self.whitelist_subnets) + list(self.protected_subnets)
                return any(
                    existing.version == network.version and network.overlaps(existing)
                    for existing in subnets
                )
            return self.is_whitelisted(entry)
        except ValueError:
            return True

    def flush_sets(self) -> None:
        """Empty SAGEDRAL nftables sets so reconcile rebuilds them from the DB."""
        if self.backend != "nftables" or not self.enabled:
            return
        for set_name in ("blocklist", "blocklist6", "blocknets", "blocknets6"):
            try:
                subprocess.run(
                    ["nft", "flush", "set", "inet", "sagedral", set_name],
                    capture_output=True, check=False, timeout=5,
                )
            except Exception as exc:
                logger.debug("nft flush set %s note: %s", set_name, exc)

    async def reconcile_from_db(self, db_session) -> None:
        try:
            from sagedral_ml.database import crud
            # Entries that expired while the service was down must not be
            # re-applied; deactivate them before rebuilding firewall state.
            expired = await crud.get_expired_blocked_ips(db_session)
            for item in expired:
                await crud.unblock_ip_db(db_session, item.ip)
            if expired:
                logger.info("Reconcile: deactivated %d expired block(s).", len(expired))
            self.flush_sets()
            active_blocked = await crud.get_active_blocked_ips(db_session)
            logger.info(f"Reconciling {len(active_blocked)} active blocked IPs from database...")
            success = 0
            skipped_whitelisted = 0
            failed = 0
            for entry in active_blocked:
                try:
                    ip_str = entry.ip if hasattr(entry, "ip") else str(entry)
                    if "/" in ip_str:
                        if self.is_entry_whitelisted(ip_str):
                            logger.warning(
                                f"Reconcile skip: network {ip_str} overlaps whitelist"
                            )
                            skipped_whitelisted += 1
                            continue
                        result = self.block_network(ip_str)
                    elif self.is_whitelisted(ip_str):
                        logger.warning(f"Reconcile skip: IP {ip_str} is whitelisted")
                        skipped_whitelisted += 1
                        continue
                    else:
                        result = self.block_ip(ip_str)
                    if result:
                        success += 1
                    else:
                        failed += 1
                except Exception as e:
                    logger.error(f"Reconcile error processing IP entry: {e}")
                    failed += 1
            logger.info(
                f"IPS reconcile complete: success={success}, skipped_whitelisted={skipped_whitelisted}, failed={failed}"
            )
        except Exception as e:
            logger.error(f"Failed to reconcile IPS from database: {e}")

    def setup_nftables_table(self) -> bool:
        """Initialize sagedral nftables table and blocklist set."""
        if self.backend != "nftables":
            return False

        cmds = [
            ["nft", "add", "table", "inet", "sagedral"],
            ["nft", "add", "set", "inet", "sagedral", "blocklist", "{ type ipv4_addr; }"],
            ["nft", "add", "set", "inet", "sagedral", "blocklist6", "{ type ipv6_addr; }"],
            ["nft", "add", "set", "inet", "sagedral", "blocknets", "{ type ipv4_addr; flags interval; }"],
            ["nft", "add", "set", "inet", "sagedral", "blocknets6", "{ type ipv6_addr; flags interval; }"],
            ["nft", "add", "chain", "inet", "sagedral", "input", "{ type filter hook input priority 0; }"],
            ["nft", "flush", "chain", "inet", "sagedral", "input"],
            ["nft", "add", "rule", "inet", "sagedral", "input", "ip", "saddr", "@blocklist", "drop"],
            ["nft", "add", "rule", "inet", "sagedral", "input", "ip6", "saddr", "@blocklist6", "drop"],
            ["nft", "add", "rule", "inet", "sagedral", "input", "ip", "saddr", "@blocknets", "drop"],
            ["nft", "add", "rule", "inet", "sagedral", "input", "ip6", "saddr", "@blocknets6", "drop"],
            ["nft", "add", "chain", "inet", "sagedral", "forward", "{ type filter hook forward priority 0; }"],
            ["nft", "flush", "chain", "inet", "sagedral", "forward"],
            ["nft", "add", "rule", "inet", "sagedral", "forward", "ip", "saddr", "@blocklist", "drop"],
            ["nft", "add", "rule", "inet", "sagedral", "forward", "ip6", "saddr", "@blocklist6", "drop"],
            ["nft", "add", "rule", "inet", "sagedral", "forward", "ip", "saddr", "@blocknets", "drop"],
            ["nft", "add", "rule", "inet", "sagedral", "forward", "ip6", "saddr", "@blocknets6", "drop"],
            ["nft", "add", "chain", "inet", "sagedral", "output", "{ type filter hook output priority 0; }"],
            ["nft", "flush", "chain", "inet", "sagedral", "output"],
            ["nft", "add", "rule", "inet", "sagedral", "output", "ip", "daddr", "@blocklist", "drop"],
            ["nft", "add", "rule", "inet", "sagedral", "output", "ip6", "daddr", "@blocklist6", "drop"],
        ]

        for cmd in cmds:
            try:
                subprocess.run(cmd, capture_output=True, check=False, timeout=5)
            except Exception as e:
                logger.debug(f"nftables setup command '{' '.join(cmd)}' note: {e}")
        logger.info("nftables table 'inet sagedral' initialized.")
        return True

    def block_ip(self, ip: str) -> bool:
        """Block specified IP address in firewall."""
        if not self.enabled:
            logger.info(f"IPS disabled: skipping block for IP {ip}")
            return False

        try:
            clean_ip = validate_ip(ip)
        except ValueError as e:
            logger.error(f"Cannot block invalid IP: {e}")
            return False

        if self.is_whitelisted(clean_ip):
            logger.warning(f"IP {clean_ip} is whitelisted! Block action aborted.")
            return False

        if self.backend == "nftables":
            parsed = ipaddress.ip_address(clean_ip)
            set_name = "blocklist6" if parsed.version == 6 else "blocklist"
            cmd = ["nft", "add", "element", "inet", "sagedral", set_name, f"{{ {clean_ip} }}"]
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if res.returncode == 0 or _nft_already_exists(res.stderr):
                    logger.info(f"Successfully blocked IP {clean_ip} via nftables.")
                    return True
                logger.error(f"nftables block error: {res.stderr}")
            except Exception as e:
                logger.error(f"Failed to execute nftables command: {e}")
            return False

        elif self.backend == "iptables":
            binary = "ip6tables" if ipaddress.ip_address(clean_ip).version == 6 else "iptables"
            try:
                ok = True
                for chain, flag in IPTABLES_CHAINS:
                    ok = _iptables_ensure(binary, chain, flag, clean_ip) and ok
                if ok:
                    logger.info(f"Successfully blocked IP {clean_ip} via {binary}.")
                return ok
            except Exception as e:
                logger.error(f"Failed to execute iptables command: {e}")
            return False

        elif self.backend == "mock":  # test double, set explicitly by the test-suite only
            logger.info(f"[MOCK IPS] Blocked IP {clean_ip}")
            return True
        else:
            logger.error(f"[IPS] No firewall backend: IP {clean_ip} was NOT blocked")
            return False

    def unblock_ip(self, ip: str) -> bool:
        """Unblock specified IP address in firewall."""
        try:
            clean_ip = validate_ip(ip)
        except ValueError as e:
            logger.error(f"Cannot unblock invalid IP: {e}")
            return False

        if self.backend == "nftables":
            parsed = ipaddress.ip_address(clean_ip)
            set_name = "blocklist6" if parsed.version == 6 else "blocklist"
            cmd = ["nft", "delete", "element", "inet", "sagedral", set_name, f"{{ {clean_ip} }}"]
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if res.returncode == 0 or _nft_missing(res.stderr):
                    # Absent element means the goal state already holds.
                    logger.info(f"Successfully unblocked IP {clean_ip} via nftables.")
                    return True
                logger.error(f"nftables unblock error: {res.stderr}")
            except Exception as e:
                logger.error(f"Failed to execute nftables unblock: {e}")
            return False

        elif self.backend == "iptables":
            binary = "ip6tables" if ipaddress.ip_address(clean_ip).version == 6 else "iptables"
            try:
                for chain, flag in IPTABLES_CHAINS:
                    _iptables_remove_all(binary, chain, flag, clean_ip)
                logger.info(f"Successfully unblocked IP {clean_ip} via {binary}.")
                return True
            except Exception as e:
                logger.error(f"Failed to execute iptables unblock: {e}")
            return False

        elif self.backend == "mock":
            logger.info(f"[MOCK IPS] Unblocked IP {clean_ip}")
            return True
        else:
            logger.error(f"[IPS] No firewall backend: nothing to unblock for {clean_ip}")
            return False

    def block_network(self, network: str) -> bool:
        """Block an IPv4/IPv6 CIDR after overlap checks against whitelist."""
        try:
            clean_network = validate_ip_or_network(network)
            parsed = ipaddress.ip_network(clean_network, strict=False)
        except ValueError as exc:
            logger.error("Cannot block invalid network: %s", exc)
            return False
        if parsed.prefixlen == parsed.max_prefixlen:
            return self.block_ip(str(parsed.network_address))
        if self.is_entry_whitelisted(clean_network):
            logger.warning("Network %s overlaps whitelist; block aborted.", clean_network)
            return False
        if not self.enabled:
            return False
        if self.backend == "nftables":
            set_name = "blocknets6" if parsed.version == 6 else "blocknets"
            command = [
                "nft",
                "add",
                "element",
                "inet",
                "sagedral",
                set_name,
                "{ %s }" % clean_network,
            ]
        elif self.backend == "iptables":
            binary = "ip6tables" if parsed.version == 6 else "iptables"
            try:
                ok = _iptables_ensure(binary, "FORWARD", "-s", clean_network)
                return _iptables_ensure(binary, "INPUT", "-s", clean_network) and ok
            except Exception as exc:
                logger.error("Network block failed: %s", exc)
                return False
        elif self.backend == "mock":
            logger.info("[MOCK IPS] Blocked network %s", clean_network)
            return True
        else:
            logger.error("[IPS] No firewall backend: network %s was NOT blocked", clean_network)
            return False
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=5
            )
            return result.returncode == 0 or _nft_already_exists(result.stderr)
        except Exception as exc:
            logger.error("Network block failed: %s", exc)
            return False

    def unblock_network(self, network: str) -> bool:
        try:
            clean_network = validate_ip_or_network(network)
            parsed = ipaddress.ip_network(clean_network, strict=False)
        except ValueError:
            return False
        if parsed.prefixlen == parsed.max_prefixlen:
            return self.unblock_ip(str(parsed.network_address))
        if self.backend == "nftables":
            set_name = "blocknets6" if parsed.version == 6 else "blocknets"
            command = [
                "nft",
                "delete",
                "element",
                "inet",
                "sagedral",
                set_name,
                "{ %s }" % clean_network,
            ]
        elif self.backend == "iptables":
            binary = "ip6tables" if parsed.version == 6 else "iptables"
            try:
                _iptables_remove_all(binary, "FORWARD", "-s", clean_network)
                _iptables_remove_all(binary, "INPUT", "-s", clean_network)
                return True
            except Exception:
                return False
        else:
            return True
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=5
            )
            return result.returncode == 0 or _nft_missing(result.stderr)
        except Exception:
            return False


class ConnectionRateLimiter:
    """Sliding-window flow limiter keyed by source IP."""

    def __init__(
        self,
        maximum: int = 100,
        window_seconds: int = 60,
    ) -> None:
        self.maximum = max(1, int(maximum))
        self.window_seconds = max(1, int(window_seconds))
        self._events: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def record(self, ip: str, now: Optional[float] = None) -> bool:
        """Record one flow and return True when the rate is exceeded."""
        timestamp = time.time() if now is None else float(now)
        cutoff = timestamp - self.window_seconds
        with self._lock:
            events = self._events.setdefault(ip, deque())
            while events and events[0] < cutoff:
                events.popleft()
            events.append(timestamp)
            exceeded = len(events) > self.maximum
            if not events:
                self._events.pop(ip, None)
            return exceeded

    def count(self, ip: str) -> int:
        with self._lock:
            return len(self._events.get(ip, ()))
