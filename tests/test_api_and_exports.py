"""API, auth, exports, and 50-attack simulation tests."""

import json
import pytest

from app import create_app


@pytest.fixture()
def client():
    app = create_app("testing")
    with app.test_client() as c:
        yield c


def _login(client, username="demo", password="demo1234"):
    return client.post("/login", data={"username": username, "password": password}, follow_redirects=False)


def test_healthz_is_public(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.get_json()["status"] == "ok"


def test_auth_required_and_wrong_password_rejected(client):
    assert client.get("/api/stats").status_code == 401
    assert client.get("/").status_code == 302

    bad = _login(client, "demo", "wrongpass")
    assert bad.status_code == 200
    assert b"Invalid username or password" in bad.data

    ok = _login(client, "demo", "demo1234")
    assert ok.status_code == 302


def test_exports_csv_and_json(client):
    _login(client)
    csv_res = client.get("/api/alerts/export.csv?severity=CRITICAL")
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.mimetype
    text = csv_res.data.decode("utf-8")
    assert "rule_id" in text.splitlines()[0]
    assert "mitre_ids" in text.splitlines()[0]

    json_res = client.get("/api/alerts/export.json?type=Port+Scan")
    assert json_res.status_code == 200
    payload = json.loads(json_res.data.decode("utf-8"))
    assert payload["banner"] == "Lab Simulation Only - No Real Network Blocking"
    assert all(a["type"] == "Port Scan" for a in payload["alerts"])


def test_simulation_runs_exactly_50_attacks(client):
    _login(client)
    res = client.post("/api/simulate/attack", json={"mode": "IPS", "seed": 123, "sync": True})
    assert res.status_code == 200
    run = res.get_json()
    assert run["status"] == "COMPLETED"
    assert run["total_attacks"] == 50
    assert run["completed_attacks"] == 50
    assert run["detected_count"] >= 45
    assert run["blocked_count"] >= 40
    assert sum(run["breakdown"].values()) == 50


def test_banner_present_on_all_pages(client):
    banner = b"Lab Simulation Only - No Real Network Blocking"
    assert banner in client.get("/login").data
    _login(client)
    for route in ("/", "/topology", "/alerts", "/vlan-routing", "/servers", "/demo"):
        r = client.get(route)
        assert r.status_code == 200, f"Failed route {route}"
        assert banner in r.data, f"Missing banner on {route}"
