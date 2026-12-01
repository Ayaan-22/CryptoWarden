"""Dedicated desktop application window launcher using installed Chromium/Edge app mode."""

import os
import shutil
import subprocess
import tempfile
import webbrowser
from pathlib import Path


def find_app_browser():
    """Locate Microsoft Edge or Google Chrome for standalone --app window mode."""
    candidates = []
    if os.name == "nt":
        roots = [
            os.environ.get("ProgramFiles(x86)", ""),
            os.environ.get("ProgramFiles", ""),
            os.environ.get("LocalAppData", ""),
        ]
        for root in roots:
            if not root:
                continue
            candidates.append(Path(root) / "Microsoft" / "Edge" / "Application" / "msedge.exe")
            candidates.append(Path(root) / "Google" / "Chrome" / "Application" / "chrome.exe")
    for name in ("msedge", "chrome", "google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            candidates.append(Path(found))
    for path in candidates:
        if path.is_file():
            return str(path)
    return None


def launch_app_window(url, profile_dir=None):
    """Open the console in a dedicated frameless app window; return Popen or None."""
    browser = find_app_browser()
    if not browser:
        webbrowser.open(url)
        return None
    profile = Path(profile_dir) if profile_dir else Path(tempfile.gettempdir()) / "cryptowarden-app"
    profile.mkdir(parents=True, exist_ok=True)
    args = [
        browser,
        f"--app={url}",
        "--window-size=1360,880",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    return subprocess.Popen(args)
