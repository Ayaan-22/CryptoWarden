"""Prepare the static deployable release portal in site/ with checksums and downloads."""

import argparse
import hashlib
import json
import shutil
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_site(root=None, base_url=None, copy_binaries=True):
    from src import __version__

    root = Path(root) if root else ROOT
    dist_dir = root / "dist"
    site_dir = root / "site"
    downloads_dir = site_dir / "downloads"

    specs = [
        (
            "windows-exe",
            "CryptoWarden Desktop App",
            "CryptoWarden.exe",
            "Windows 10 / 11 (x64)",
            "Recommended",
            "Standalone executable with dedicated desktop app window, Windows system tray controller, and embedded local console.",
        ),
        (
            "python-wheel",
            "Python Wheel Package",
            f"cryptowarden-{__version__}-py3-none-any.whl",
            "Python 3.11+ (Windows / Linux)",
            "CLI & Console",
            "Built wheel distribution for pip/venv installations with offline console assets included.",
        ),
        (
            "source-tarball",
            "Source Distribution",
            f"cryptowarden-{__version__}.tar.gz",
            "Cross-platform Source",
            "Source",
            "Complete source archive including backend, dashboard, simulator, and test suite.",
        ),
    ]

    if copy_binaries:
        downloads_dir.mkdir(parents=True, exist_ok=True)
    assets_dir = site_dir / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    for shot in ("console-desktop.png", "console-management-desktop.png"):
        shot_src = root / "docs" / "assets" / shot
        if shot_src.is_file():
            shutil.copy2(shot_src, assets_dir / shot)

    artifacts = []
    for artifact_id, name, filename, platform, badge, description in specs:
        src_path = dist_dir / filename
        if not src_path.is_file():
            raise FileNotFoundError(f"Missing release artifact: {src_path}")
        if copy_binaries:
            shutil.copy2(src_path, downloads_dir / filename)
        url = f"{base_url.rstrip('/')}/{filename}" if base_url else f"./downloads/{filename}"
        artifacts.append(
            {
                "id": artifact_id,
                "name": name,
                "filename": filename,
                "platform": platform,
                "badge": badge,
                "description": description,
                "url": url,
                "size_bytes": src_path.stat().st_size,
                "sha256": sha256_file(src_path),
            }
        )

    manifest = {
        "version": __version__,
        "released_at": date.today().isoformat(),
        "status": "Hardened Monitoring & Response Candidate",
        "artifacts": artifacts,
    }
    (site_dir / "releases.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main():
    parser = argparse.ArgumentParser(description="Build CryptoWarden static download portal")
    parser.add_argument(
        "--base-url",
        help="Optional external release base URL (e.g. GitHub Releases) instead of ./downloads",
    )
    parser.add_argument(
        "--no-copy",
        action="store_true",
        help="Do not copy binaries into site/downloads (use with --base-url)",
    )
    args = parser.parse_args()
    manifest = build_site(base_url=args.base_url, copy_binaries=not args.no_copy)
    print(
        f"Prepared site/ for CryptoWarden {manifest['version']} ({len(manifest['artifacts'])} artifacts)"
    )


if __name__ == "__main__":
    main()
