import re
from pathlib import Path
from typing import List
from urllib.parse import urlparse
from models import Finding


def _extract_host_port(target_url: str) -> tuple[str, int, str]:
    parsed = urlparse(target_url if "://" in target_url else f"http://{target_url}")
    host = parsed.hostname or "unknown"
    scheme = parsed.scheme or "http"
    port = parsed.port or (443 if scheme == "https" else 80)
    return host, port, scheme


def parse_gobuster_txt(txt_path: str, target_url: str) -> List[Finding]:
    path = Path(txt_path)
    if not path.exists():
        raise FileNotFoundError(f"Gobuster output not found: {txt_path}")

    host, port, _ = _extract_host_port(target_url)
    findings: List[Finding] = []
    line_pattern = re.compile(r"^(/\S+)\s+\(Status:\s*(\d+)\)")

    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        match = line_pattern.match(line)
        if not match:
            continue

        endpoint, status_code = match.group(1), int(match.group(2))
        if status_code not in (200, 204, 301, 302, 307, 401, 403):
            continue

        severity = "Medium" if any(k in endpoint.lower() for k in ("admin", "phpmyadmin", "test", "backup", "dav", "cgi")) else "Info"

        findings.append(
            Finding(
                host=host,
                port=port,
                protocol="tcp",
                service="http",
                title=f"Exposed Web Path: {endpoint} (HTTP {status_code})",
                evidence=line,
                source_tool="gobuster",
                severity=severity,
                endpoints=[endpoint],
            )
        )

    return findings


def parse_nikto_txt(txt_path: str, target_url: str) -> List[Finding]:
    path = Path(txt_path)
    if not path.exists():
        raise FileNotFoundError(f"Nikto output not found: {txt_path}")

    host, port, _ = _extract_host_port(target_url)
    findings: List[Finding] = []
    uri_pattern = re.compile(r"^\+\s+(/\S*):\s+(.*)")

    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line.startswith("+ "):
            continue

        if any(line.startswith(prefix) for prefix in ("+ Target IP:", "+ Target Hostname:", "+ Target Port:", "+ Start Time:", "+ End Time:", "+ 1 host(s) tested")):
            continue

        uri_match = uri_pattern.match(line)
        if uri_match:
            endpoint = uri_match.group(1)
            description = uri_match.group(2).strip()
            endpoints = [endpoint]
        else:
            description = line[2:].strip()
            endpoints = ["/"]

        findings.append(
            Finding(
                host=host,
                port=port,
                protocol="tcp",
                service="http",
                title=f"Web Server Finding: {description[:75]}{'...' if len(description) > 75 else ''}",
                evidence=description,
                source_tool="nikto",
                severity="Low",
                endpoints=endpoints,
            )
        )

    return findings

