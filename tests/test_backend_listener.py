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
