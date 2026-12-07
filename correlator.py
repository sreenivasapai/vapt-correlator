import argparse
import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from models import Finding
from parsers.nmap_parser import parse_nmap_xml
from parsers.web_enum_parser import parse_gobuster_txt, parse_nikto_txt
from parsers.msf_parser import parse_msf_xml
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
            f"### {idx}. [{f.severity.upper()}] {f.title} (CVSS {f.cvss_score:.1f})",
            f"- **Host / Port:** `{f.host}:{f.port}/{f.protocol}` (`{service_banner}`)",
            f"- **CVSS v3.1:** `{f.cvss_score:.1f}` (`{f.cvss_vector}`)",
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


def generate_html_report(findings: List[Finding], target_label: str) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = Counter(f.severity for f in findings)
    badge_colors = {
        "Critical": "#b91c1c",
        "High": "#c2410c",
        "Medium": "#b45309",
        "Low": "#1d4ed8",
        "Info": "#4b5563",
    }

    summary_cards = "".join(
        f'<div class="card" style="border-top: 4px solid {badge_colors[s]}">'
        f'<div class="count">{counts.get(s, 0)}</div><div class="label">{s}</div></div>'
        for s in ["Critical", "High", "Medium", "Low", "Info"]
    )

    finding_blocks = []
    for idx, f in enumerate(findings, start=1):
        service_banner = html.escape(f"{f.product} {f.version}".strip() or f.service)
        endpoints_str = html.escape(", ".join(f.endpoints) if f.endpoints else "N/A")
        color = badge_colors.get(f.severity, "#4b5563")
        finding_blocks.append(f"""
        <div class="finding">
          <div class="finding-header">
            <span class="badge" style="background:{color}">{html.escape(f.severity.upper())} | CVSS {f.cvss_score:.1f}</span>
            <h3>{idx}. {html.escape(f.title)}</h3>
          </div>
          <p><strong>Host / Port:</strong> <code>{html.escape(f.host)}:{f.port}/{html.escape(f.protocol)}</code> (<code>{service_banner}</code>)</p>
          <p><strong>CVSS v3.1 Vector:</strong> <code>{html.escape(f.cvss_vector)}</code></p>
          <p><strong>Detected By:</strong> <code>{html.escape(f.source_tool)}</code> | <strong>Endpoints:</strong> <code>{endpoints_str}</code></p>
          <p><strong>Remediation:</strong> {html.escape(f.remediation)}</p>
          <pre>{html.escape(f.evidence)}</pre>
        </div>
        """)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>VAPT Report — {html.escape(target_label)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }}
  .container {{ max-width: 1000px; margin: auto; }}
  h1, h2, h3 {{ color: #f8fafc; }}
  .meta {{ color: #94a3b8; margin-bottom: 1.5rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 1rem; margin-bottom: 2rem; }}
  .card {{ background: #1e293b; padding: 1rem; border-radius: 8px; text-align: center; }}
  .card .count {{ font-size: 1.75rem; font-weight: 700; }}
  .card .label {{ color: #94a3b8; font-size: 0.9rem; }}
  .finding {{ background: #1e293b; border-radius: 8px; padding: 1.25rem; margin-bottom: 1rem; border: 1px solid #334155; }}
  .finding-header {{ display: flex; align-items: center; gap: 0.75rem; flex-wrap: wrap; }}
  .finding-header h3 {{ margin: 0; font-size: 1.1rem; }}
  .badge {{ color: #fff; padding: 0.2rem 0.6rem; border-radius: 4px; font-size: 0.8rem; font-weight: 700; }}
  code {{ background: #0f172a; padding: 0.15rem 0.4rem; border-radius: 4px; color: #38bdf8; }}
  pre {{ background: #020617; padding: 0.9rem; border-radius: 6px; overflow-x: auto; color: #cbd5e1; font-size: 0.85rem; }}
</style>
</head>
<body>
<div class="container">
  <h1>VAPT Recon &amp; Finding Correlation Report — {html.escape(target_label)}</h1>
  <div class="meta">Generated: {timestamp} | Correlated Findings: {len(findings)}</div>
  <div class="grid">{summary_cards}</div>
  <h2>Prioritized Findings &amp; Remediation</h2>
  {"".join(finding_blocks)}
</div>
</body>
</html>"""


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Automated VAPT Recon & Finding Correlator"
    )
    parser.add_argument("--nmap", required=True, help="Path to Nmap XML (-oX) file")
    parser.add_argument("--gobuster", help="Path to Gobuster text (-o) file")
    parser.add_argument("--nikto", help="Path to Nikto text (-Format txt) file")
    parser.add_argument("--msf", help="Path to Metasploit db_export XML file")
    parser.add_argument(
        "--url",
        default="http://10.0.2.3",
        help="Target base URL used for web enumeration scans (default: http://10.0.2.3)",
    )
    parser.add_argument(
        "--out-dir",
        default="output",
        help="Directory to write JSON, Markdown, and HTML reports (default: output)",
    )
    args = parser.parse_args()

    raw_findings: List[Finding] = []
    raw_findings.extend(parse_nmap_xml(args.nmap))

    if args.gobuster:
        raw_findings.extend(parse_gobuster_txt(args.gobuster, args.url))

    if args.nikto:
        raw_findings.extend(parse_nikto_txt(args.nikto, args.url))

    if args.msf:
        raw_findings.extend(parse_msf_xml(args.msf))

    correlated = correlate_and_enrich(raw_findings)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "vapt_report.json"
    md_path = out_dir / "vapt_report.md"
    html_path = out_dir / "vapt_report.html"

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
    html_path.write_text(generate_html_report(correlated, target_label), encoding="utf-8")

    print(f"[+] Raw findings ingested: {len(raw_findings)}")
    print(f"[+] Correlated & deduplicated findings: {len(correlated)}")
    print(f"[+] JSON report saved to: {json_path}")
    print(f"[+] Markdown report saved to: {md_path}")
    print(f"[+] HTML report saved to: {html_path}")


if __name__ == "__main__":
    main()
