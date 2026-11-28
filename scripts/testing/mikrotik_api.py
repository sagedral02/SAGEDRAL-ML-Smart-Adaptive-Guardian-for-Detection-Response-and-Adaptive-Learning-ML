#!/usr/bin/env python3
"""Minimal RouterOS API client (port 8728) for the SAGEDRAL lab MikroTik.

Supports both the legacy MD5 challenge login (RouterOS < 6.43, e.g. 6.30.4)
and the plain login of newer releases. No third-party dependencies.

Usage:
  python3 scripts/testing/mikrotik_api.py [--host 192.168.88.1] [--user admin] \
          CMD [CMD ...]
  CMD = RouterOS API sentence, words separated by '|', e.g.
        "/ip/firewall/nat/print"
        "/ip/firewall/nat/add|=chain=srcnat|=dst-address=192.168.20.0/24|=action=accept|=place-before=0"
  --audit   print identity, addresses, routes, NAT, filter (input) rules
  Password: env MIKROTIK_PASSWORD (default empty). Never commit it.
"""
import argparse
import hashlib
import os
import socket
import sys


class RouterOS:
    def __init__(self, host, port=8728, timeout=8):
        self.sock = socket.create_connection((host, port), timeout=timeout)

    # --- wire encoding -------------------------------------------------
    @staticmethod
    def _enc_len(n):
        if n < 0x80:
            return bytes([n])
        if n < 0x4000:
            return (n | 0x8000).to_bytes(2, "big")
        if n < 0x200000:
            return (n | 0xC00000).to_bytes(3, "big")
        if n < 0x10000000:
            return (n | 0xE0000000).to_bytes(4, "big")
        return b"\xf0" + n.to_bytes(4, "big")

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("connection closed by router")
            buf += chunk
        return buf

    def _dec_len(self):
        c = self._recv_exact(1)[0]
        if c < 0x80:
            return c
        if c < 0xC0:
            return ((c & 0x3F) << 8) | self._recv_exact(1)[0]
        if c < 0xE0:
            return ((c & 0x1F) << 16) | int.from_bytes(self._recv_exact(2), "big")
        if c < 0xF0:
            return ((c & 0x0F) << 24) | int.from_bytes(self._recv_exact(3), "big")
        return int.from_bytes(self._recv_exact(4), "big")

    def _send(self, words):
        data = b"".join(self._enc_len(len(w.encode())) + w.encode() for w in words) + b"\x00"
        self.sock.sendall(data)

    def _read_sentence(self):
        words = []
        while True:
            n = self._dec_len()
            if n == 0:
                return words
            words.append(self._recv_exact(n).decode(errors="replace"))

    def talk(self, words):
        """Send one sentence, return list of (reply_type, {attr: value})."""
        self._send(words)
        replies = []
        while True:
            sentence = self._read_sentence()
            if not sentence:
                continue
            kind, attrs = sentence[0], {}
            for w in sentence[1:]:
                if w.startswith("="):
                    k, _, v = w[1:].partition("=")
                    attrs[k] = v
            replies.append((kind, attrs))
            if kind in ("!done", "!fatal"):
                return replies

    def login(self, user, password):
        r = self.talk(["/login", "=name=" + user, "=password=" + password])
        if r[-1][0] == "!done" and "ret" in r[-1][1]:  # legacy challenge
            chal = bytes.fromhex(r[-1][1]["ret"])
            digest = hashlib.md5(b"\x00" + password.encode() + chal).hexdigest()
            r = self.talk(["/login", "=name=" + user, "=response=00" + digest])
        if any(k in ("!trap", "!fatal") for k, _ in r):
            raise PermissionError("login failed: %s" % r)


def show(title, replies):
    print("\n## " + title)
    for kind, attrs in replies:
        if kind == "!re":
            print("  " + "  ".join("%s=%s" % (k, v) for k, v in attrs.items() if k != ".id" or True))
        elif kind == "!trap":
            print("  !! " + attrs.get("message", str(attrs)))


AUDIT = [
    ("identity", ["/system/identity/print"]),
    ("resource", ["/system/resource/print"]),
    ("addresses", ["/ip/address/print"]),
    ("routes", ["/ip/route/print"]),
    ("nat", ["/ip/firewall/nat/print"]),
    ("filter", ["/ip/firewall/filter/print"]),
    ("services", ["/ip/service/print"]),
    ("mac-server", ["/tool/mac-server/print"]),
    ("dhcp-network", ["/ip/dhcp-server/network/print"]),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default=os.environ.get("MIKROTIK_HOST", "192.168.88.1"))
    ap.add_argument("--port", type=int, default=8728)
    ap.add_argument("--user", default=os.environ.get("MIKROTIK_USER", "admin"))
    ap.add_argument("--audit", action="store_true")
    ap.add_argument("cmds", nargs="*")
    a = ap.parse_args()
    if not a.audit and not a.cmds:
        ap.error("give --audit or at least one CMD")
    try:
        ros = RouterOS(a.host, a.port)
        ros.login(a.user, os.environ.get("MIKROTIK_PASSWORD", ""))
    except Exception as exc:  # noqa: BLE001 - CLI tool
        sys.exit("[ERROR] %s:%d — %s" % (a.host, a.port, exc))
    if a.audit:
        for title, words in AUDIT:
            show(title, ros.talk(words))
    for c in a.cmds:
        show(c, ros.talk(c.split("|")))


if __name__ == "__main__":
    main()
