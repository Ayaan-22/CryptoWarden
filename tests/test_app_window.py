"""Tests for desktop app window launcher and frozen bundle path resolution."""

import sys

from src.utils import app_window, runtime


def test_launch_app_window_uses_browser_app_mode(monkeypatch, tmp_path):
    calls = []

    class FakeProc:
        def poll(self):
            return None

    monkeypatch.setattr(app_window, "find_app_browser", lambda: r"C:\Edge\msedge.exe")
    monkeypatch.setattr(
        app_window.subprocess, "Popen", lambda args: calls.append(args) or FakeProc()
    )

    proc = app_window.launch_app_window("http://127.0.0.1:8001/", profile_dir=tmp_path / "profile")
    assert proc is not None
    assert len(calls) == 1
    assert calls[0][0] == r"C:\Edge\msedge.exe"
    assert "--app=http://127.0.0.1:8001/" in calls[0]
    assert f"--user-data-dir={tmp_path / 'profile'}" in calls[0]


def test_launch_app_window_falls_back_to_webbrowser(monkeypatch):
    opened = []
    monkeypatch.setattr(app_window, "find_app_browser", lambda: None)
    monkeypatch.setattr(app_window.webbrowser, "open", lambda url: opened.append(url) or True)

    proc = app_window.launch_app_window("http://127.0.0.1:8001/")
    assert proc is None
    assert opened == ["http://127.0.0.1:8001/"]


def test_frozen_bundle_and_app_roots(monkeypatch, tmp_path):
    exe_dir = tmp_path / "app"
    meipass_dir = tmp_path / "meipass"
    exe_dir.mkdir()
    meipass_dir.mkdir()

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe_dir / "CryptoWarden.exe"))
    monkeypatch.setattr(sys, "_MEIPASS", str(meipass_dir), raising=False)

    assert runtime.is_frozen() is True
    assert runtime.app_root() == exe_dir
    assert runtime.bundle_root() == meipass_dir
