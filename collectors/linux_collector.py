from utils.platform_utils import Package, run_command


def collect_packages() -> list[Package]:
    """Collect installed packages from the current Linux system."""
    packages = []

    # Try dpkg (Debian/Ubuntu)
    packages = _collect_dpkg()
    if packages:
        return packages

    # Try rpm (RHEL/Fedora/CentOS)
    packages = _collect_rpm()
    if packages:
        return packages

    # Try pacman (Arch)
    packages = _collect_pacman()
    if packages:
        return packages

    return packages


def _collect_dpkg() -> list[Package]:
    output = run_command([
        "dpkg-query", "-W", "-f=${Package}\t${Version}\t${Status}\n"
    ])
    if not output:
        return []
    packages = []
    for line in output.strip().splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and "installed" in parts[2]:
            packages.append(Package(name=parts[0], version=parts[1], source="dpkg"))
    return packages


def _collect_rpm() -> list[Package]:
    output = run_command(["rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
    if not output:
        return []
    packages = []
    for line in output.strip().splitlines():
        parts = line.split("\t")
        if len(parts) == 2:
            packages.append(Package(name=parts[0], version=parts[1], source="rpm"))
    return packages


def _collect_pacman() -> list[Package]:
    output = run_command(["pacman", "-Q"])
    if not output:
        return []
    packages = []
    for line in output.strip().splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            packages.append(Package(name=parts[0], version=parts[1], source="pacman"))
    return packages
