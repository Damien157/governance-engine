"""Watch the places malware uses to survive a reboot.

Reuses the integrity monitor on a curated list of autostart locations.
Any added or modified file there is worth a human look: legitimate
installs do it too, but rarely without you knowing.
"""
from __future__ import annotations

import sys
from pathlib import Path


def autostart_locations(home: Path | None = None, platform: str | None = None) -> list[Path]:
    home = Path(home or Path.home())
    platform = platform or sys.platform
    if platform.startswith("linux"):
        return [
            Path("/etc/crontab"), Path("/etc/cron.d"), Path("/var/spool/cron"),
            Path("/etc/systemd/system"), Path("/etc/rc.local"), Path("/etc/profile.d"),
            Path("/etc/ld.so.preload"), Path("/etc/xdg/autostart"),
            home / ".config/autostart", home / ".config/systemd/user",
            home / ".bashrc", home / ".bash_profile", home / ".profile", home / ".zshrc",
            home / ".ssh/authorized_keys",
        ]
    if platform == "darwin":
        return [
            Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons"),
            home / "Library/LaunchAgents", Path("/etc/periodic"),
            home / ".zshrc", home / ".bash_profile", home / ".ssh/authorized_keys",
        ]
    if platform.startswith("win"):
        appdata = home / "AppData/Roaming"
        return [
            appdata / "Microsoft/Windows/Start Menu/Programs/Startup",
            Path("C:/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp"),
            Path("C:/Windows/System32/Tasks"),
            # Registry Run keys need a registry reader; not covered here.
        ]
    return []
