"""Tests for device discovery, MAC randomization, OUI lookup, and classification."""

from __future__ import annotations

from backend.discovery.categorizer import categorize_device
from backend.discovery.engine import (
    DiscoveredHost,
    DiscoveryEngine,
    parse_arp_output,
    parse_nmap_xml,
)
from backend.discovery.mac_vendor import MacVendorLookup, is_randomized_mac, normalize_mac
from backend.models.orm import Device, EventLog


def test_mac_normalization_and_randomization_detection():
    assert normalize_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    assert normalize_mac("3c22.fb01.0203") == "3C:22:FB:01:02:03"
    assert normalize_mac("invalid") is None

    # Locally administered unicast bit (0x02) -> randomized MAC
    assert is_randomized_mac("42:89:DD:22:DB:1F") is True
    assert is_randomized_mac("02:11:22:33:44:55") is True
    # Globally unique OUI -> not randomized
    assert is_randomized_mac("3C:22:FB:01:02:03") is False
    assert is_randomized_mac("68:F5:43:49:B7:50") is False


def test_mac_vendor_lookup_and_categorization():
    lookup = MacVendorLookup()
    assert lookup.lookup("B8:27:EB:11:22:33") is not None
    assert lookup.lookup("42:89:DD:22:DB:1F") == "Private / Randomized MAC"

    cat_ps, conf_ps, _ = categorize_device(vendor="Sony Interactive Entertainment", hostname="PS5-LivingRoom")
    assert cat_ps == "playstation" and conf_ps >= 0.85

    cat_pr, _, _ = categorize_device(services=["_ipp._tcp"], open_ports=[631])
    assert cat_pr == "printer"

    cat_tv, _, _ = categorize_device(hostname="LG-WebOS-TV", open_ports=[8008])
    assert cat_tv == "smart_tv"

    cat_gw, _, _ = categorize_device(is_gateway=True)
    assert cat_gw == "router"


def test_parse_arp_and_nmap_xml():
    arp_sample = """
    ? (10.23.0.1) at 02:00:00:00:00:01 on en0 ifscope [ethernet]
    10.23.0.42 dev eth0 lladdr 02:00:00:00:00:02 REACHABLE
    ? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent
    """
    parsed_arp = parse_arp_output(arp_sample)
    assert len(parsed_arp) == 2
    assert parsed_arp[0][0] == "10.23.0.1"
    assert parsed_arp[1][1] == "02:00:00:00:00:02"

    nmap_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="10.23.0.25" addrtype="ipv4"/>
        <address addr="02:00:00:00:00:03" addrtype="mac" vendor="Example Vendor"/>
        <hostnames><hostname name="test-host.local"/></hostnames>
        <ports>
          <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
        </ports>
        <os><osmatch name="Linux 6.x" accuracy="94"/></os>
        <times srtt="1420"/>
      </host>
    </nmaprun>"""
    hosts = parse_nmap_xml(nmap_xml)
    assert len(hosts) == 1
    assert hosts[0].hostname == "test-host.local"
    assert hosts[0].os_name == "Linux 6.x"
    assert hosts[0].os_confidence == 0.94
    assert hosts[0].open_ports == [22]
    assert hosts[0].latency_ms == 1.42


def test_mac_randomization_correlation_continuity(temp_backend):
    app, _client, _cfg = temp_backend
    engine = DiscoveryEngine()

    with app.state.db_manager.SessionLocal() as db:
        first_obs = DiscoveredHost(
            ipv4="10.23.0.77",
            mac_address="42:11:22:33:44:55",
            hostname="example-device.local",
            segment="10.23.0.0/24",
            methods={"arp", "mdns"},
        )
        dev1, created1, _ = engine._reconcile_device(db, first_obs, dev_now := __import__("datetime").datetime.now(__import__("datetime").timezone.utc))
        db.commit()
        assert created1 is True
        assert dev1.mac_randomized is True

        # Device rotates randomized MAC while keeping hostname & segment
        rotated_obs = DiscoveredHost(
            ipv4="10.23.0.78",
            mac_address="62:AA:BB:CC:DD:EE",
            hostname="example-device.local",
            segment="10.23.0.0/24",
            methods={"arp", "mdns"},
        )
        dev2, created2, evt = engine._reconcile_device(db, rotated_obs, dev_now)
        db.commit()
        assert created2 is False
        assert dev2.id == dev1.id
        assert dev2.mac_address == "62:AA:BB:CC:DD:EE"
        assert "42:11:22:33:44:55" in dev2.previous_macs_json
        assert evt is not None and evt["event_type"] == "device_identity_changed"
        assert db.query(Device).count() == 1
        assert db.query(EventLog).filter(EventLog.event_type == "device_identity_changed").count() == 1


def test_discovery_updates_paired_network_device_instead_of_duplicate(temp_backend):
    app, _client, _cfg = temp_backend
    with app.state.db_manager.SessionLocal() as db:
        paired = Device(
            logical_key="network-pair:existing",
            name="Galaxy Tab S10 FE",
            ipv4="192.168.1.25",
            pairing_mode="network_only",
            browser_token_hash="hashed-browser-credential",
            agent_paired=False,
        )
        duplicate = Device(
            logical_key="mac:42:11:22:33:44:55",
            name="Unknown Device",
            ipv4="192.168.1.25",
            mac_address="42:11:22:33:44:55",
        )
        db.add_all([paired, duplicate])
        db.commit()
        paired_id = paired.id

        updated, created, _event = DiscoveryEngine()._reconcile_device(
            db,
            DiscoveredHost(
                ipv4="192.168.1.25",
                mac_address="42:11:22:33:44:55",
                vendor="Private / Randomized MAC",
                methods={"arp"},
            ),
            __import__("datetime").datetime.now(__import__("datetime").timezone.utc),
        )

        assert created is False
        assert updated.id == paired_id
        assert updated.mac_address == "42:11:22:33:44:55"
        assert updated.manufacturer == "Private / Randomized MAC"
