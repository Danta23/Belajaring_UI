from PyQt5 import QtGui

from desktop.components.topology import TopologyCanvas


def test_topology_layout_separates_blueprint_layers(qapp):
    canvas = TopologyCanvas()
    canvas.resize(1400, 900)
    nodes = [
        {"id": "internet", "kind": "internet", "label": "Internet", "status": "online"},
        {"id": "gw-a", "category": "router", "label": "Gateway A", "is_gateway": True},
        {"id": "gw-b", "category": "router", "label": "Gateway B", "is_gateway": True},
        {"id": "switch", "category": "switch", "label": "Switch"},
    ] + [
        {"id": f"device-{index}", "category": "laptop", "label": f"Device {index}"}
        for index in range(13)
    ]

    canvas.set_topology(nodes, [])

    points = list(canvas._positions.values())
    assert len(points) == len(nodes)
    assert len({(round(point.x(), 2), round(point.y(), 2)) for point in points}) == len(nodes)
    assert canvas._positions["internet"].y() < canvas._positions["gw-a"].y()
    assert canvas._positions["gw-a"].y() < canvas._positions["switch"].y()
    assert canvas._positions["switch"].y() < canvas._positions["device-0"].y()
    assert min(
        (left - right).manhattanLength()
        for index, left in enumerate(points)
        for right in points[index + 1 :]
    ) > 40
    image = QtGui.QImage(canvas.size(), QtGui.QImage.Format_ARGB32)
    image.fill(QtGui.QColor("white"))
    painter = QtGui.QPainter(image)
    canvas.render(painter)
    painter.end()
    assert image.pixelColor(32, 32) != QtGui.QColor("white")
    canvas.close()


def test_app_and_website_empty_states_explain_unpaired_devices(qapp):
    from desktop.client import NetmonApiClient
    from desktop.settings import DesktopSettings
    from desktop.themes.engine import build_palette
    from desktop.views.analytics import ApplicationAnalyticsView, WebsiteAnalyticsView

    palette = build_palette(DesktopSettings(theme_mode="dark"))
    app_view = ApplicationAnalyticsView(NetmonApiClient(), palette)
    web_view = WebsiteAnalyticsView(NetmonApiClient(), palette)
    empty_device_list = {
        "items": [
            {
                "id": 1,
                "display_name": "Laptop",
                "ipv4": "192.168.1.10",
                "agent_paired": False,
            }
        ]
    }

    app_view._populate_devices(empty_device_list)
    web_view._populate_activity_devices(empty_device_list)
    app_view._apply_data({"rankings": [], "sessions": []})
    web_view._apply_data({"rankings": [], "by_browser": [], "by_category": [], "dns_estimates": []})

    assert "Pair Endpoint Agent" in app_view.lbl_empty_data.text()
    assert "Pair Endpoint Agent" in web_view.lbl_empty_data.text()
    assert "data source is paired" in app_view.lbl_live_status.text()
    assert "data source is paired" in web_view.lbl_live_status.text()
    app_view.close()
    web_view.close()
