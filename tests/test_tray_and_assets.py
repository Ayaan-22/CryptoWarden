"""Tests for Windows system tray controller and bundled favicon asset."""

from starlette.testclient import TestClient

from src.utils.dashboard_bridge import DashboardBridge
from src.utils.tray import TrayController


def test_dashboard_bridge_serves_favicon_svg():
    bridge = DashboardBridge(host="127.0.0.1", port=8001, auth_token="x" * 32)
    assert "/favicon.svg" in bridge.assets
    client = TestClient(bridge.app, base_url="http://127.0.0.1:8001")
    response = client.get("/favicon.svg")
    assert response.status_code == 200
    assert "image/svg+xml" in response.headers["content-type"]
    assert "<svg" in response.text


def test_tray_controller_noop_on_non_windows(monkeypatch):
    monkeypatch.setattr("src.utils.tray.os.name", "posix")
    tray = TrayController(tooltip="CryptoWarden 3.1")
    assert tray.start() is False
    tray.update_status("CryptoWarden 3.1 — Paused", paused=True)
    assert tray.paused is True
    tray.stop()
