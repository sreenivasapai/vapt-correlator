from pathlib import Path
from typing import List
import defusedxml.ElementTree as ET
from models import Finding


def parse_nmap_xml(xml_path: str) -> List[Finding]:
    """
    Safely parses an Nmap XML (-oX) file into normalized Finding objects.
    Extracts open ports, service details, port-level NSE scripts, and host-level NSE scripts.
    """
    path = Path(xml_path)
    if not path.exists():
        raise FileNotFoundError(f"Nmap XML file not found: {xml_path}")

    tree = ET.parse(str(path))
    root = tree.getroot()
    findings: List[Finding] = []

    for host_elem in root.findall("host"):
        status = host_elem.find("status")
        if status is not None and status.get("state") != "up":
            continue

        ip_address = "unknown"
        for addr in host_elem.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip_address = addr.get("addr", "unknown")
                break

        # 1. Port-level services & NSE scripts
        ports_elem = host_elem.find("ports")
        if ports_elem is not None:
            for port_elem in ports_elem.findall("port"):
                state_elem = port_elem.find("state")
                if state_elem is None or state_elem.get("state") != "open":
                    continue

                port_id = int(port_elem.get("portid", 0))
                protocol = port_elem.get("protocol", "tcp")

                service_elem = port_elem.find("service")
                service_name = "unknown"
                product = ""
                version = ""

                if service_elem is not None:
                    service_name = service_elem.get("name", "unknown")
                    product = service_elem.get("product", "")
                    version = service_elem.get("version", "")

                banner = f"{product} {version}".strip() or "No version banner"

                findings.append(
                    Finding(
                        host=ip_address,
                        port=port_id,
                        protocol=protocol,
                        service=service_name,
                        product=product,
                        version=version,
                        title=f"Open {protocol.upper()} port {port_id} ({service_name})",
                        evidence=f"Service: {service_name} | Banner: {banner}",
                        source_tool="nmap",
                        severity="Info",
                    )
                )

                for script_elem in port_elem.findall("script"):
                    script_id = script_elem.get("id", "unknown-script")
                    script_output = script_elem.get("output", "").strip()
                    if not script_output:
                        continue

                    findings.append(
                        Finding(
                            host=ip_address,
                            port=port_id,
                            protocol=protocol,
                            service=service_name,
                            product=product,
                            version=version,
                            title=f"NSE Script Finding: {script_id}",
                            evidence=script_output,
                            source_tool="nmap-nse",
                            severity="Low",
                        )
                    )

        # 2. Host-level NSE scripts (e.g., smb-security-mode, smb-os-discovery)
        hostscript_elem = host_elem.find("hostscript")
        if hostscript_elem is not None:
            for script_elem in hostscript_elem.findall("script"):
                script_id = script_elem.get("id", "unknown-host-script")
                script_output = script_elem.get("output", "").strip()
                if not script_output:
                    continue

                findings.append(
                    Finding(
                        host=ip_address,
                        port=0,
                        protocol="host",
                        service="host-script",
                        title=f"Host NSE Script: {script_id}",
                        evidence=script_output,
                        source_tool="nmap-hostscript",
                        severity="Low",
                    )
                )

    return findings
