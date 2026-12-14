from .availability import AvailabilityCollector
from .cisco_assets import CiscoAssetsCollector
from .cisco_support import CiscoSupportCollector
from .netbox import NetBoxCollector
from .wlc import WlcCollector
from .dnac import DnacCollector
from .fortianalyzer import FortiAnalyzerCollector
from .fortimanager import FortiManagerCollector
from .infoblox import InfobloxCollector
from .ise import IseCollector

ALL = [
    DnacCollector,
    IseCollector,
    InfobloxCollector,
    FortiManagerCollector,
    FortiAnalyzerCollector,
    CiscoSupportCollector,
    AvailabilityCollector,
    NetBoxCollector,
    CiscoAssetsCollector,
    WlcCollector,
]
