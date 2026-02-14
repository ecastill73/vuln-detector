from utils.platform_utils import Package, run_command


def collect_packages() -> list[Package]:
    """Collect installed software from Windows registry and WMIC."""
    packages = []
    packages.extend(_collect_from_registry())
    packages.extend(_collect_updates())
    return packages


def _collect_from_registry() -> list[Package]:
    """Read installed software from Windows registry."""
    packages = []
    try:
        import winreg
    except ImportError:
        return packages

    registry_paths = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]

    for hive, path in registry_paths:
        try:
            key = winreg.OpenKey(hive, path)
        except OSError:
            continue
        try:
            i = 0
            while True:
                try:
                    subkey_name = winreg.EnumKey(key, i)
                    i += 1
                    with winreg.OpenKey(key, subkey_name) as subkey:
                        try:
                            name = winreg.QueryValueEx(subkey, "DisplayName")[0]
                            version = ""
                            try:
                                version = winreg.QueryValueEx(subkey, "DisplayVersion")[0]
                            except OSError:
                                pass
                            if name:
                                packages.append(Package(name=name, version=version, source="winreg"))
                        except OSError:
                            pass
                except OSError:
                    break
        finally:
            winreg.CloseKey(key)

    return packages


def _collect_updates() -> list[Package]:
    """List installed Windows updates via wmic."""
    output = run_command(["wmic", "qfe", "list", "brief", "/format:csv"])
    if not output:
        return []
    packages = []
    lines = output.strip().splitlines()
    if len(lines) < 2:
        return packages
    # CSV format: Node,Description,FixComments,HotFixID,InstalledBy,InstalledOn
    for line in lines[1:]:
        parts = line.split(",")
        if len(parts) >= 4:
            hotfix_id = parts[3].strip()
            if hotfix_id:
                packages.append(Package(name=hotfix_id, version="", source="wmic"))
    return packages
