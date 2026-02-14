import socket

from scanners.base import Scanner
from utils.platform_utils import Vulnerability

# Top 100 common ports with service names
COMMON_PORTS = {
    20: "FTP Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP",
    110: "POP3", 111: "RPCBind", 119: "NNTP", 123: "NTP", 135: "MS-RPC",
    137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS/SMB", 143: "IMAP",
    161: "SNMP", 162: "SNMP Trap", 179: "BGP", 194: "IRC", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 515: "LPD",
    520: "RIP", 523: "IBM DB2", 530: "RPC", 543: "Kerberos", 544: "kshell",
    548: "AFP", 554: "RTSP", 587: "SMTP Submission", 631: "CUPS/IPP",
    636: "LDAPS", 873: "Rsync", 902: "VMware", 990: "FTPS", 993: "IMAPS",
    995: "POP3S", 1080: "SOCKS", 1433: "MS-SQL", 1434: "MS-SQL Browser",
    1521: "Oracle DB", 1723: "PPTP", 2049: "NFS", 2082: "cPanel",
    2083: "cPanel SSL", 2181: "ZooKeeper", 2222: "SSH Alt", 2375: "Docker",
    2376: "Docker TLS", 3000: "Dev Server", 3306: "MySQL", 3389: "RDP",
    3690: "SVN", 4443: "HTTPS Alt", 4444: "Metasploit", 5000: "Dev Server",
    5432: "PostgreSQL", 5672: "RabbitMQ", 5900: "VNC", 5984: "CouchDB",
    6379: "Redis", 6443: "Kubernetes API", 6660: "IRC", 6667: "IRC",
    7001: "WebLogic", 8000: "HTTP Alt", 8080: "HTTP Proxy", 8443: "HTTPS Alt",
    8888: "HTTP Alt", 9000: "PHP-FPM", 9090: "Prometheus", 9200: "Elasticsearch",
    9300: "Elasticsearch", 9418: "Git", 10000: "Webmin", 11211: "Memcached",
    27017: "MongoDB", 27018: "MongoDB", 28017: "MongoDB Web", 50000: "SAP",
    50070: "Hadoop", 61616: "ActiveMQ",
}

# Ports that are risky if exposed without encryption/authentication
RISKY_PORTS = {
    21: ("HIGH", "FTP often transmits credentials in cleartext"),
    23: ("CRITICAL", "Telnet transmits all data including passwords in cleartext"),
    25: ("MEDIUM", "SMTP may allow open relay if misconfigured"),
    69: ("HIGH", "TFTP has no authentication mechanism"),
    111: ("MEDIUM", "RPCBind can leak service information"),
    135: ("MEDIUM", "MS-RPC can be exploited for remote attacks"),
    139: ("HIGH", "NetBIOS/SMB can expose file shares and system info"),
    161: ("HIGH", "SNMP v1/v2 use community strings in cleartext"),
    445: ("HIGH", "SMB has been target of many exploits (EternalBlue, etc.)"),
    514: ("MEDIUM", "Syslog may leak sensitive log data"),
    1080: ("MEDIUM", "SOCKS proxy may allow unauthorized network access"),
    2375: ("CRITICAL", "Docker API without TLS allows container escape / host takeover"),
    3389: ("MEDIUM", "RDP is frequently targeted for brute-force attacks"),
    4444: ("CRITICAL", "Common reverse shell / Metasploit handler port"),
    5900: ("HIGH", "VNC often has weak authentication"),
    6379: ("CRITICAL", "Redis without authentication allows data theft and RCE"),
    6667: ("MEDIUM", "IRC may indicate compromised system (botnet C2)"),
    11211: ("HIGH", "Memcached without auth can be used for amplification attacks"),
    27017: ("HIGH", "MongoDB without authentication allows full database access"),
    9200: ("HIGH", "Elasticsearch without auth exposes all indexed data"),
}


class NetworkScanner(Scanner):
    """Scan for open ports on localhost."""

    def __init__(self, top_ports: int = 100):
        self._top_ports = top_ports

    @property
    def name(self) -> str:
        return "Network Scanner"

    def scan(self) -> list[Vulnerability]:
        vulns = []
        ports_to_scan = sorted(COMMON_PORTS.keys())[:self._top_ports]
        open_ports = []

        for port in ports_to_scan:
            if self._is_port_open(port):
                open_ports.append(port)

        if not open_ports:
            return vulns

        # Report open ports summary
        port_list = ", ".join(f"{p}/{COMMON_PORTS.get(p, 'unknown')}" for p in open_ports)
        vulns.append(Vulnerability(
            severity="INFO",
            title=f"{len(open_ports)} open port(s) detected on localhost",
            description=f"Open ports: {port_list}",
            remediation="Review each open port and close unnecessary services.",
            category="network",
        ))

        # Check for risky services
        for port in open_ports:
            if port in RISKY_PORTS:
                severity, reason = RISKY_PORTS[port]
                service = COMMON_PORTS.get(port, "unknown")
                vulns.append(Vulnerability(
                    severity=severity,
                    title=f"Risky service on port {port}/{service}",
                    description=f"{reason}. Service '{service}' is listening on port {port}.",
                    remediation=f"Disable {service} if not needed, or restrict access via firewall and use encrypted alternatives.",
                    category="network",
                ))

        return vulns

    @staticmethod
    def _is_port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.5) -> bool:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                return s.connect_ex((host, port)) == 0
        except OSError:
            return False
