from pathlib import Path

from fastapi.testclient import TestClient

from lta.app import app


def test_public_homepage_is_served() -> None:
    response = TestClient(app).get("/")
    assert response.status_code == 200
    assert "Evidence before" in response.text
    assert "EU AI Act" in response.text


def test_dashboard_shell_is_served_without_exposing_data() -> None:
    response = TestClient(app).get("/dashboard")
    assert response.status_code == 200
    assert "Governance evidence console" in response.text
    assert "localStorage" not in response.text
    assert "document.cookie" not in response.text


def test_dashboard_script_is_served_same_origin() -> None:
    response = TestClient(app).get("/dashboard.js")
    assert response.status_code == 200
    assert "localStorage" not in response.text
    assert "innerHTML" not in response.text


def test_site_assets_exist_in_repository() -> None:
    root = Path(__file__).resolve().parents[1]
    assert (root / "public" / "index.html").is_file()
    assert (root / "web" / "dashboard.html").is_file()
    assert (root / "web" / "dashboard.js").is_file()
