"""Create Windows Desktop and Start Menu shortcuts for CryptoWarden.exe."""

import argparse
import os
import subprocess
from pathlib import Path


def create_shortcut(
    target_exe,
    shortcut_path,
    icon_path=None,
    arguments="",
    description="CryptoWarden Endpoint Console",
):
    if os.name != "nt":
        raise RuntimeError("Windows shortcuts are only supported on Windows")
    target = Path(target_exe).resolve()
    if not target.is_file():
        raise FileNotFoundError(f"Executable not found: {target}")
    shortcut = Path(shortcut_path).resolve()
    shortcut.parent.mkdir(parents=True, exist_ok=True)
    icon = Path(icon_path).resolve() if icon_path else target
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$s = $ws.CreateShortcut('{str(shortcut).replace(chr(39), chr(39) * 2)}'); "
        f"$s.TargetPath = '{str(target).replace(chr(39), chr(39) * 2)}'; "
        f"$s.WorkingDirectory = '{str(target.parent).replace(chr(39), chr(39) * 2)}'; "
        f"$s.Arguments = '{arguments.replace(chr(39), chr(39) * 2)}'; "
        f"$s.Description = '{description.replace(chr(39), chr(39) * 2)}'; "
        f"$s.IconLocation = '{str(icon).replace(chr(39), chr(39) * 2)},0'; "
        "$s.Save()"
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
        check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return shortcut


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Create Windows shortcuts for CryptoWarden")
    parser.add_argument("--exe", default=str(root / "dist" / "CryptoWarden.exe"))
    parser.add_argument("--icon", default=str(root / "assets" / "cryptowarden.ico"))
    parser.add_argument("--desktop", action="store_true", help="Create a Desktop shortcut")
    parser.add_argument("--start-menu", action="store_true", help="Create a Start Menu shortcut")
    args = parser.parse_args()
    if not args.desktop and not args.start_menu:
        args.desktop = args.start_menu = True
    if args.desktop:
        desktop = Path(os.environ.get("USERPROFILE", Path.home())) / "Desktop" / "CryptoWarden.lnk"
        print(f"Created: {create_shortcut(args.exe, desktop, args.icon)}")
    if args.start_menu:
        programs = (
            Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / "CryptoWarden.lnk"
        )
        print(f"Created: {create_shortcut(args.exe, programs, args.icon)}")


if __name__ == "__main__":
    main()
