# VAPT Recon & Finding Correlator

A Python-based vulnerability assessment telemetry parser and finding correlator that ingests outputs from reconnaissance and web scanning tools (Nmap XML, Gobuster, Nikto), normalizes findings into a unified schema, deduplicates overlapping alerts, and generates structured remediation reports.

## Current Progress
- **Phase 1 (Complete):** Normalized `Finding` schema (`models.py`) and XXE-safe Nmap XML parser (`parsers/nmap_parser.py`) supporting open ports, service banners, port-level NSE scripts, and host-level NSE scripts.
- **Phase 2 (Next):** Web enumeration parsers (Gobuster/Nikto) and cross-tool deduplication.
