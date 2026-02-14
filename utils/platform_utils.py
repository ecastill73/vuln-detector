import platform
import subprocess
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Package:
    name: str
    version: str
    source: str  # e.g. "dpkg", "rpm", "pacman", "winreg"


@dataclass
class Vulnerability:
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    description: str
    remediation: str
    category: str = ""  # cve, config, network, permissions
    references: list = field(default_factory=list)


def get_os_info() -> dict:
    """Detect OS, distribution, and version."""
    info = {
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "hostname": platform.node(),
        "distribution": "",
    }
    if info["system"] == "Linux":
        try:
            result = run_command(["lsb_release", "-ds"])
            if result:
                info["distribution"] = result.strip()
        except Exception:
            pass
        if not info["distribution"]:
            try:
                with open("/etc/os-release") as f:
                    for line in f:
                        if line.startswith("PRETTY_NAME="):
                            info["distribution"] = line.split("=", 1)[1].strip().strip('"')
                            break
            except FileNotFoundError:
                pass
    elif info["system"] == "Windows":
        info["distribution"] = f"Windows {platform.win32_ver()[0]}"
    return info


def is_linux() -> bool:
    return platform.system() == "Linux"


def is_windows() -> bool:
    return platform.system() == "Windows"


def run_command(cmd: list[str], timeout: int = 30) -> Optional[str]:
    """Run a system command safely and return stdout, or None on failure."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if result.returncode == 0:
            return result.stdout
        return None
    except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError):
        return None
