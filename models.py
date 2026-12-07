from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any


@dataclass
class Finding:
    host: str
    port: int
    protocol: str
    service: str
    title: str
    evidence: str
    source_tool: str
    product: str = ""
    version: str = ""
    severity: str = "Info"  # Critical, High, Medium, Low, Info
    cvss_score: float = 0.0
    cvss_vector: str = "N/A"
    endpoints: List[str] = field(default_factory=list)
    remediation: str = ""

    @property
    def correlation_key(self) -> tuple:
        """Primary grouping key to link findings across multiple tools."""
        return (self.host, self.port, self.protocol.lower(), self.service.lower())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
