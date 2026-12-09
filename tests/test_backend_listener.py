import errno

import backend.main as backend_main
from backend.main import _listener_addresses


def test_lan_listener_includes_loopback_for_local_oauth_callback():
    assert _listener_addresses("192.168.100.151") == [
        "127.0.0.1",
        "192.168.100.151",
    ]


def test_loopback_listener_does_not_create_an_extra_listener():
    assert _listener_addresses("127.0.0.1") == ["127.0.0.1"]


def test_localhost_listener_uses_ipv4_loopback():
    assert _listener_addresses("localhost") == ["127.0.0.1"]


def test_unavailable_lan_address_falls_back_to_loopback(monkeypatch):
    calls = []

    def create_listeners(host, port):
        calls.append((host, port))
        if host == "192.168.100.150":
            raise OSError(errno.EADDRNOTAVAIL, "address unavailable")
        return ["loopback listener"]

    monkeypatch.setattr(backend_main, "_create_listener_sockets", create_listeners)

    listeners = backend_main._create_listener_sockets_with_fallback(
        "192.168.100.150", 8745
    )

    assert listeners == ["loopback listener"]
    assert calls == [("192.168.100.150", 8745), ("127.0.0.1", 8745)]
