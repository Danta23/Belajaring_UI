from backend.models.orm import Device


def test_overview_separates_unknown_status_from_unclassified_category(
    temp_backend, auth_headers
):
    app, client, _settings = temp_backend
    with app.state.db_manager.SessionLocal() as db:
        db.add_all(
            [
                Device(
                    logical_key="test-online",
                    name="Online",
                    status="online",
                    category="tablet",
                    is_new=True,
                ),
                Device(
                    logical_key="test-offline",
                    name="Offline",
                    status="offline",
                    category="other",
                    is_new=False,
                ),
                Device(
                    logical_key="test-status-unknown",
                    name="Unknown status",
                    status="unknown",
                    category="other",
                    is_new=True,
                ),
            ]
        )
        db.commit()

    response = client.get("/api/overview", headers=auth_headers)

    assert response.status_code == 200
    network = response.json()["network_overview"]
    assert network["total_devices"] == 3
    assert network["online_devices"] == 1
    assert network["offline_devices"] == 1
    assert network["unknown_status_devices"] == 1
    assert network["unknown_devices"] == 2
    assert network["newly_discovered"] == 2
