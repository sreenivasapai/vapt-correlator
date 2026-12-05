import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from models import Finding
from parsers.nmap_parser import parse_nmap_xml
from parsers.web_enum_parser import parse_gobuster_txt, parse_nikto_txt
from parsers.risk_mapper import correlate_and_enrich, SEVERITY_ORDER


def generate_markdown_report(findings: List[Finding], target_label: str) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = Counter(f.severity for f in findings)
    hosts = sorted({f.host for f in findings})

    lines = [
        f"# VAPT Recon & Finding Correlation Report — {target_label}",
        "",
        f"- **Generated:** {timestamp}",
        f"- **Target Host(s):** {', '.join(hosts) if hosts else 'N/A'}",
        f"- **Total Correlated Findings:** {len(findings)}",
        "",
        "## Executive Severity Summary",
        "",
        "| Severity | Count |",
        "| :--- | :---: |",
    ]

    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        lines.append(f"| **{sev}** | {counts.get(sev, 0)} |")

    lines.extend([
        "",
        "## Prioritized Findings & Remediation",
        "",
    ])

    for idx, f in enumerate(findings, start=1):
        service_banner = f"{f.product} {f.version}".strip() or f.service
        endpoints_str = ", ".join(f.endpoints) if f.endpoints else "N/A"
        lines.extend([
            f"### {idx}. [{f.severity.upper()}] {f.title}",
            f"- **Host / Port:** `{f.host}:{f.port}/{f.protocol}` (`{service_banner}`)",
            f"- **Detected By:** `{f.source_tool}`",
            f"- **Affected Endpoint(s):** `{endpoints_str}`",
            f"- **Remediation:** {f.remediation}",
            "",
            "**Technical Evidence:**",
            "```text",
            f.evidence,
            "```",
            "",
        ])

    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Automated VAPT Recon & Finding Correlator"
    )
    parser.add_argument("--nmap", required=True, help="Path to Nmap XML (-oX) file")
    parser.add_argument("--gobuster", help="Path to Gobuster text (-o) file")
    parser.add_argument("--nikto", help="Path to Nikto text (-Format txt) file")
    parser.add_argument(
        "--url",
        default="http://10.0.2.3",
        help="Target base URL used for web enumeration scans (default: http://10.0.2.3)",
    )
    parser.add_argument(
        "--out-dir",
        default="output",
        help="Directory to write Markdown and JSON reports (default: output)",
    )
    args = parser.parse_args()

    raw_findings: List[Finding] = []
    raw_findings.extend(parse_nmap_xml(args.nmap))

    if args.gobuster:
        raw_findings.extend(parse_gobuster_txt(args.gobuster, args.url))

    if args.nikto:
        raw_findings.extend(parse_nikto_txt(args.nikto, args.url))

    correlated = correlate_and_enrich(raw_findings)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "vapt_report.json"
    md_path = out_dir / "vapt_report.md"

    json_payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "raw_finding_count": len(raw_findings),
        "correlated_finding_count": len(correlated),
        "severity_summary": {
            sev: sum(1 for f in correlated if f.severity == sev)
            for sev in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get)
        },
        "findings": [f.to_dict() for f in correlated],
    }
    json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")

    target_label = correlated[0].host if correlated else args.url
    md_path.write_text(generate_markdown_report(correlated, target_label), encoding="utf-8")

    print(f"[+] Raw findings ingested: {len(raw_findings)}")
    print(f"[+] Correlated & deduplicated findings: {len(correlated)}")
    print(f"[+] JSON report saved to: {json_path}")
    print(f"[+] Markdown report saved to: {md_path}")


if __name__ == "__main__":
    main()
