from typing import List, Dict, Tuple
from models import Finding

# Rule-based vulnerability signatures, CVSS v3.1 base metrics, & remediation guidance
RISK_RULES = [
    {
        "keywords": ["bindshell", "1524", "metasploitable root shell"],
        "severity": "Critical",
        "cvss_score": 10.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "title_override": "Unauthenticated Remote Root Bindshell Exposed",
        "remediation": "Immediately terminate the bound shell process on TCP/1524, block the port via host firewall (iptables/ufw), and audit the system for unauthorized backdoors.",
    },
    {
        "keywords": ["vsftpd 2.3.4"],
        "severity": "Critical",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "title_override": "Outdated / Backdoored FTP Daemon (vsftpd 2.3.4)",
        "remediation": "Upgrade vsftpd to a verified current release from trusted OS repositories, disable anonymous logins, and migrate file transfers to SFTP over SSH.",
    },
    {
        "keywords": ["anonymous ftp"],
        "severity": "High",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "title_override": "Anonymous FTP Authentication Enabled",
        "remediation": "Set `anonymous_enable=NO` in `/etc/vsftpd.conf` and restart the FTP service.",
    },
    {
        "keywords": ["telnet", "linux telnetd"],
        "severity": "High",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "title_override": "Cleartext Remote Administration Service (Telnet)",
        "remediation": "Disable `telnetd` in `/etc/inetd.conf` or systemd and enforce key-based SSHv2 for all remote shell access.",
    },
    {
        "keywords": ["netkit-rsh", "rexecd", "login"],
        "severity": "High",
        "cvss_score": 8.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "title_override": "Legacy Trust-Based R-Services Enabled (rsh/rlogin/rexec)",
        "remediation": "Disable `rsh`, `rlogin`, and `rexec` services immediately and remove any `.rhosts` or `/etc/hosts.equiv` trust files.",
    },
    {
        "keywords": ["unrealircd", "unreal3.2.8.1"],
        "severity": "Critical",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "title_override": "Vulnerable IRC Daemon Version (UnrealIRCd 3.2.8.1)",
        "remediation": "Stop UnrealIRCd immediately and replace with a patched, checksum-verified release if IRC service is required.",
    },
    {
        "keywords": ["samba smbd 3.0.20", "samba 3.0.20"],
        "severity": "Critical",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "title_override": "Outdated Samba Service Vulnerable to Command Execution (Samba 3.0.20)",
        "remediation": "Upgrade Samba to a supported 4.x release, disable SMBv1, and restrict ports 139/445 to internal trusted subnets.",
    },
    {
        "keywords": ["message_signing: disabled"],
        "severity": "Medium",
        "cvss_score": 5.9,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N",
        "title_override": "SMB Message Signing Disabled (Relay Risk)",
        "remediation": "Enforce SMB packet signing (`server signing = mandatory` in `smb.conf`) to prevent NTLM relay and man-in-the-middle tampering.",
    },
    {
        "keywords": ["sslv2 supported"],
        "severity": "High",
        "cvss_score": 7.4,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "title_override": "Deprecated SSLv2 Protocol & Weak Ciphers Enabled",
        "remediation": "Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1; configure the service to allow only TLS 1.2 and TLS 1.3 with strong AEAD ciphers.",
    },
    {
        "keywords": ["vnc (protocol 3.3)"],
        "severity": "High",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "title_override": "VNC Remote Desktop Exposed with Weak Legacy Protocol",
        "remediation": "Bind VNC exclusively to localhost (`127.0.0.1`), tunnel access over SSH, and enforce strong authentication.",
    },
    {
        "keywords": ["x-frame-options", "clickjacking"],
        "severity": "Low",
        "cvss_score": 3.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "title_override": "Missing Anti-Clickjacking Header (X-Frame-Options)",
        "remediation": "Configure the web server to send `X-Frame-Options: DENY` (or `SAMEORIGIN`) and a `Content-Security-Policy: frame-ancestors 'none'` header.",
    },
    {
        "keywords": ["x-content-type-options"],
        "severity": "Low",
        "cvss_score": 3.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "title_override": "Missing MIME-Sniffing Protection (X-Content-Type-Options)",
        "remediation": "Add the `X-Content-Type-Options: nosniff` HTTP response header on all served assets.",
    },
    {
        "keywords": ["http trace", "trace method"],
        "severity": "Medium",
        "cvss_score": 5.3,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "title_override": "HTTP TRACE Method Enabled (Cross-Site Tracing Risk)",
        "remediation": "Set `TraceEnable Off` in the Apache HTTP Server configuration and reload the service.",
    },
    {
        "keywords": ["directory indexing", "directory listing"],
        "severity": "Medium",
        "cvss_score": 5.3,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "title_override": "Web Directory Indexing Enabled",
        "remediation": "Remove `Indexes` from the Apache `Options` directive (`Options -Indexes`) to prevent exposure of directory contents.",
    },
    {
        "keywords": ["phpmyadmin", "/dav", "/cgi-bin"],
        "severity": "Medium",
        "cvss_score": 5.3,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "title_override": "Sensitive Web Application or Administrative Endpoint Exposed",
        "remediation": "Restrict access to administrative interfaces by IP allowlist, enforce strong authentication, and disable unused modules such as WebDAV.",
    },
]

DEFAULT_CVSS_BY_SEVERITY = {
    "Critical": (9.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "High": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "Medium": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "Low": (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
    "Info": (0.0, "N/A"),
}

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def correlate_and_enrich(findings: List[Finding]) -> List[Finding]:
    """
    1. Propagates product/version context from Nmap service records to web/script/MSF findings on the same (host, port).
    2. Applies rule-based severity, CVSS v3.1 score/vector, and remediation guidance.
    3. Deduplicates overlapping findings across tools while merging endpoints and source tool tags.
    """
    service_context: Dict[Tuple[str, int], Tuple[str, str, str]] = {}
    for f in findings:
        if f.source_tool == "nmap" and (f.product or f.version):
            service_context[(f.host, f.port)] = (f.product, f.version, f.service)

    enriched: List[Finding] = []
    for f in findings:
        if (f.host, f.port) in service_context and not f.product:
            prod, ver, svc = service_context[(f.host, f.port)]
            f.product = prod
            f.version = ver
            if f.service in ("http", "msf-vuln") and svc != "unknown":
                f.service = svc

        searchable = f"{f.title} {f.evidence} {f.product} {f.version} {' '.join(f.endpoints)}".lower()
        matched_rule = False
        for rule in RISK_RULES:
            if any(kw in searchable for kw in rule["keywords"]):
                f.severity = rule["severity"]
                f.cvss_score = rule["cvss_score"]
                f.cvss_vector = rule["cvss_vector"]
                if "title_override" in rule:
                    f.title = rule["title_override"]
                f.remediation = rule["remediation"]
                matched_rule = True
                break

        if not matched_rule and f.cvss_score == 0.0:
            score, vec = DEFAULT_CVSS_BY_SEVERITY.get(f.severity, (0.0, "N/A"))
            f.cvss_score = score
            f.cvss_vector = vec

        if not f.remediation:
            f.remediation = "Verify whether this service/endpoint is business-required; restrict network access via firewall rules and keep software patched."

        enriched.append(f)

    deduped: Dict[Tuple[str, int, str], Finding] = {}
    for f in enriched:
        key = (f.host, f.port, f.title.lower())
        if key not in deduped:
            deduped[key] = f
        else:
            existing = deduped[key]
            for tool in f.source_tool.split(", "):
                if tool not in existing.source_tool.split(", "):
                    existing.source_tool = f"{existing.source_tool}, {tool}"
            for ep in f.endpoints:
                if ep not in existing.endpoints:
                    existing.endpoints.append(ep)
            if f.evidence not in existing.evidence:
                existing.evidence = f"{existing.evidence}\n---\n{f.evidence}"

    return sorted(
        deduped.values(),
        key=lambda item: (SEVERITY_ORDER.get(item.severity, 99), -item.cvss_score, item.host, item.port),
    )
