from pathlib import Path
from typing import List
import defusedxml.ElementTree as ET
from models import Finding


def parse_msf_xml(xml_path: str) -> List[Finding]:
    """
    Safely parses a Metasploit `db_export -f xml` file into normalized Finding objects.
    Extracts discovered services and recorded vulnerability (<vuln>) entries.
    """
    path = Path(xml_path)
    if not path.exists():
        raise FileNotFoundError(f"Metasploit XML file not found: {xml_path}")

    tree = ET.parse(str(path))
    root = tree.getroot()
    findings: List[Finding] = []

    for host_elem in root.findall(".//host"):
        addr_elem = host_elem.find("address")
        ip_address = addr_elem.text.strip() if addr_elem is not None and addr_elem.text else "unknown"

        # 1. Service records from Metasploit workspace
        for svc_elem in host_elem.findall(".//service"):
            state = (svc_elem.findtext("state") or "").strip().lower()
            if state and state != "open":
                continue

            port_text = (svc_elem.findtext("port") or "0").strip()
            port_id = int(port_text) if port_text.isdigit() else 0
            protocol = (svc_elem.findtext("proto") or "tcp").strip().lower()
            service_name = (svc_elem.findtext("name") or "unknown").strip()
            info = (svc_elem.findtext("info") or "").strip()

            if port_id == 0:
                continue

            findings.append(
                Finding(
                    host=ip_address,
                    port=port_id,
                    protocol=protocol,
                    service=service_name,
                    title=f"Open {protocol.upper()} port {port_id} ({service_name})",
                    evidence=f"MSF Service Info: {info or service_name}",
                    source_tool="metasploit",
                    severity="Info",
                )
            )

        # 2. Vulnerability records (<vuln>) logged by Metasploit scanners
        for vuln_elem in host_elem.findall(".//vuln"):
            vuln_name = (vuln_elem.findtext("name") or "Metasploit Vulnerability").strip()
            vuln_info = (vuln_elem.findtext("info") or "").strip()
            port_text = (vuln_elem.findtext("port") or "0").strip()
            port_id = int(port_text) if port_text.isdigit() else 0
            protocol = (vuln_elem.findtext("proto") or "tcp").strip().lower()

            refs = [
                r.text.strip()
                for r in vuln_elem.findall(".//ref")
                if r.text and r.text.strip()
            ]
            ref_str = f" | Refs: {', '.join(refs)}" if refs else ""

            findings.append(
                Finding(
                    host=ip_address,
                    port=port_id,
                    protocol=protocol,
                    service="msf-vuln",
                    title=f"MSF Vuln: {vuln_name}",
                    evidence=f"{vuln_info or vuln_name}{ref_str}",
                    source_tool="metasploit-vuln",
                    severity="Medium",
                )
            )

    return findings
