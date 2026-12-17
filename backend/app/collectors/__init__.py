from app.collectors.abuseipdb import AbuseIpdbConnector
from app.collectors.cisa_kev import CisaKevConnector
from app.collectors.misp_circl import MispCirclConnector
from app.collectors.mitre import MitreAttackConnector
from app.collectors.nvd import NvdConnector
from app.collectors.otx import OtxConnector
from app.collectors.threatfox import ThreatFoxConnector
from app.collectors.urlhaus import UrlhausConnector

# Nom de la source (table threat_sources) -> classe du connecteur
REGISTRY = {
    c.name: c
    for c in (CisaKevConnector, NvdConnector, MitreAttackConnector, ThreatFoxConnector, UrlhausConnector, AbuseIpdbConnector, OtxConnector, MispCirclConnector)
}
