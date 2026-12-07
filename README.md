# VAPT Recon & Finding Correlator

A modular Python vulnerability assessment telemetry parser and correlation engine that ingests scan outputs from **Nmap**, **Gobuster**, **Nikto**, and **Metasploit**, normalizes findings into a unified schema, deduplicates overlapping alerts across tools, attaches **CVSS v3.1** scores/vectors and remediation guidance, and exports **JSON**, **Markdown**, and **HTML** audit reports.

## Architecture

```text
vapt-correlator/
├── models.py                  # Unified Finding dataclass with CVSS v3.1 fields & correlation keys
├── correlator.py              # CLI orchestrator & JSON/Markdown/HTML report generator
├── parsers/
│   ├── nmap_parser.py         # XXE-safe (defusedxml) Nmap XML parser (ports, banners, port & host NSE scripts)
│   ├── web_enum_parser.py     # Gobuster directory & Nikto web misconfiguration parsers
│   ├── msf_parser.py          # XXE-safe Metasploit db_export XML parser (services & vulns)
│   └── risk_mapper.py         # Cross-tool context propagation, deduplication, CVSS v3.1 & remediation engine
├── sample_inputs/             # Isolated lab telemetry (Nmap XML, Gobuster, Nikto, Metasploit XML)
└── output/                    # Generated vapt_report.{json,md,html} (gitignored)
