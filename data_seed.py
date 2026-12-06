"""Synthetic seed network. Every host, CVE-like id and identity here is
invented for the demo; no real infrastructure is described."""
from .graph import Graph

ENTRIES = ["internet", "phish-inbox"]
GOALS = ["student-db"]


def build_seed():
    g = Graph()
    assets = [
        ("internet", "Internet", {"exposed": True, "kind": "entry"}),
        ("phish-inbox", "Staff inbox", {"exposed": True, "kind": "entry"}),
        ("vpn-gw", "VPN gateway", {"exposed": True, "kind": "network"}),
        ("web-portal", "Student portal", {"exposed": True, "kind": "web"}),
        ("app-server", "Portal app server", {"kind": "server"}),
        ("workstation", "Staff workstation", {"kind": "endpoint"}),
        ("file-server", "File server", {"kind": "server"}),
        ("backup-server", "Backup server", {"kind": "server"}),
        ("student-db", "Student records DB",
         {"kind": "database", "crown_jewel": True}),
        ("print-server", "Print server", {"kind": "server"}),
    ]
    for node_id, name, props in assets:
        g.add_node(node_id, "Asset", name=name, **props)
    vulns = [
        ("vuln-vpn-rce", 9.8, "Unpatched VPN gateway RCE (synthetic)"),
        ("vuln-portal-sqli", 8.6, "Portal SQL injection (synthetic)"),
        ("vuln-smb-relay", 7.5, "SMB relay on file server (synthetic)"),
        ("vuln-weak-backup", 6.1, "Weak backup credentials (synthetic)"),
    ]
    for node_id, severity, title in vulns:
        g.add_node(node_id, "Vulnerability", severity=severity, title=title)
    identities = [
        ("id-staff", "Staff account"),
        ("id-admin", "Domain admin"),
        ("id-svc-backup", "Backup service account"),
    ]
    for node_id, name in identities:
        g.add_node(node_id, "Identity", name=name)

    edges = [
        ("internet", "vpn-gw", "REACHES", {"via": "https"}),
        ("internet", "web-portal", "REACHES", {"via": "https"}),
        ("vpn-gw", "vuln-vpn-rce", "HAS_VULN", {}),
        ("vuln-vpn-rce", "workstation", "REACHES", {"via": "vpn tunnel"}),
        ("web-portal", "vuln-portal-sqli", "HAS_VULN", {}),
        ("vuln-portal-sqli", "app-server", "REACHES", {"via": "sqli"}),
        ("app-server", "student-db", "REACHES", {"via": "jdbc"}),
        ("phish-inbox", "workstation", "REACHES", {"via": "macro"}),
        ("workstation", "id-staff", "AUTHENTICATES_TO", {}),
        ("id-staff", "file-server", "REACHES", {"via": "smb"}),
        ("file-server", "vuln-smb-relay", "HAS_VULN", {}),
        ("vuln-smb-relay", "id-admin", "AUTHENTICATES_TO", {}),
        ("id-admin", "student-db", "REACHES", {"via": "admin"}),
        ("id-admin", "backup-server", "REACHES", {"via": "admin"}),
        ("backup-server", "vuln-weak-backup", "HAS_VULN", {}),
        ("vuln-weak-backup", "id-svc-backup", "AUTHENTICATES_TO", {}),
        ("id-svc-backup", "student-db", "REACHES", {"via": "restore"}),
        ("workstation", "print-server", "REACHES", {"via": "ipp"}),
        ("file-server", "student-db", "STORES", {"via": "nightly export"}),
    ]
    for src, dst, rel, props in edges:
        g.add_edge(src, dst, rel, **props)
    return g
