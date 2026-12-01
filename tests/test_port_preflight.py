"""run_app must fail fast when the API port is busy (sagedral_full_debug.log Errno 98 loop)."""

import socket

import pytest

from sagedral_ml.main import _preflight_api_port


def test_free_port_passes():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    _preflight_api_port("127.0.0.1", port)  # released above -> must not raise


def test_busy_port_exits_98():
    with socket.socket() as holder:
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        port = holder.getsockname()[1]
        with pytest.raises(SystemExit) as exc:
            _preflight_api_port("127.0.0.1", port)
        assert exc.value.code == 98
