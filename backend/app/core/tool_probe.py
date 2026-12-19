"""Read-only availability probe for optional external cybersecurity tools."""

import shutil
import subprocess
from typing import Any

from app.config import get_settings


def _check_binary(name: str, configured_path: str = "") -> dict[str, Any]:
    candidate = configured_path.strip() or shutil.which(name)
    if candidate:
        return {
            "name": name,
            "status": "AVAILABLE",
            "path": candidate,
            "required": False,
        }
    return {
        "name": name,
        "status": "UNAVAILABLE",
        "path": None,
        "required": False,
    }


def _check_wsl_distro(distro: str) -> dict[str, Any]:
    wsl_bin = shutil.which("wsl")
    if not wsl_bin:
        return {"name": f"wsl:{distro}", "status": "UNAVAILABLE", "path": None, "required": False}
    try:
        res = subprocess.run(
            [wsl_bin, "-l", "-q"],
            capture_output=True,
            text=False,
            timeout=3,
            check=False,
        )
        raw = res.stdout.decode("utf-16-le", errors="ignore")
        distros = [line.strip().strip("\x00") for line in raw.splitlines() if line.strip()]
        found = any(distro.lower() == d.lower() for d in distros)
        return {
            "name": f"wsl:{distro}",
            "status": "AVAILABLE" if found else "UNAVAILABLE",
            "path": wsl_bin if found else None,
            "installed_distros": distros,
            "required": False,
        }
    except Exception:
        return {"name": f"wsl:{distro}", "status": "UNAVAILABLE", "path": None, "required": False}


def probe_external_tools() -> list[dict[str, Any]]:
    """Return non-invasive readiness status for optional CyberLab adapters."""
    settings = get_settings()
    return [
        _check_binary("nmap", settings.nmap_path),
        _check_binary("tshark", settings.tshark_path),
        _check_binary("adb", settings.adb_path),
        _check_binary("jadx", settings.jadx_path),
        _check_wsl_distro(settings.wsl_distro),
    ]

