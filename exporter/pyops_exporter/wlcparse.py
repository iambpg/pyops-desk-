"""Turn WLC SNMP columns into controller snapshots and Prometheus families.

The SNMP walker hands this module index -> value maps. Nothing here opens a
socket, so the parsing and the legacy/new classification can be tested with
mocked walks. Client MAC addresses are never kept.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from .lifecycle import has_announced_sale
from .util import gauge, label

# Column OIDs verified against AIRESPACE-WIRELESS-MIB (bsnWireless
# 1.3.6.1.4.1.14179.2) and CISCO-LWAPP-AP-MIB (1.3.6.1.4.1.9.9.513).
# CISCO-LWAPP-AP-MIB has cLApName and does not define cLApModel or
# cLApSerialNumber (cisco-mibs revision 202110010000Z). Model and serial stay
# on bsnAPModel / bsnAPSerialNumber. cLApName fills a missing AP name.
SYS_DESCR = (1, 3, 6, 1, 2, 1, 1, 1, 0)
ENT_MODEL = (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 13, 1)
ENT_SERIAL = (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 11, 1)
ENT_MODEL_COL = (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 13)
ENT_SERIAL_COL = (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 11)
SSID_NAME = (1, 3, 6, 1, 4, 1, 14179, 2, 1, 1, 1, 2)
SSID_ADMIN = (1, 3, 6, 1, 4, 1, 14179, 2, 1, 1, 1, 6)  # disable(0), enable(1)
SSID_CLIENTS = (1, 3, 6, 1, 4, 1, 14179, 2, 1, 1, 1, 38)
AP_NAME = (1, 3, 6, 1, 4, 1, 14179, 2, 2, 1, 1, 3)
AP_MODEL = (1, 3, 6, 1, 4, 1, 14179, 2, 2, 1, 1, 16)
AP_SERIAL = (1, 3, 6, 1, 4, 1, 14179, 2, 2, 1, 1, 17)
AP_CLIENTS = (1, 3, 6, 1, 4, 1, 14179, 2, 2, 13, 1, 4)  # MAC + radio slot
MOBILE_MAC = (1, 3, 6, 1, 4, 1, 14179, 2, 1, 4, 1, 1)
CL_AP_NAME = (1, 3, 6, 1, 4, 1, 9, 9, 513, 1, 1, 1, 1, 5)

_VERSION = re.compile(r"Version\s+([0-9][0-9A-Za-z.]*)", re.IGNORECASE)
_QUAD = re.compile(r"\b(\d+\.\d+\.\d+\.\d+)\b")
_PID = re.compile(
    r"(AIR-CAP[A-Z0-9-]*|AIR-CT[A-Z0-9-]*|AIR-AP\d[A-Z0-9-]*|C9800[A-Z0-9-]*|CW91[A-Z0-9-]*|C91[A-Z0-9-]*)",
    re.IGNORECASE,
)


def oid_text(oid: tuple[int, ...]) -> str:
    return ".".join(str(part) for part in oid)


def index_of(full: tuple[int, ...], column: tuple[int, ...]) -> tuple[int, ...] | None:
    if len(full) <= len(column) or full[: len(column)] != column:
        return None
    return full[len(column) :]


def software_version(sysdescr: str) -> str:
    """IOS-XE puts 'Version 17.9.4a' in sysDescr. AireOS sometimes has a dotted quad."""
    text = " ".join(str(sysdescr or "").split())
    match = _VERSION.search(text)
    if match:
        return match.group(1).rstrip(".")
    match = _QUAD.search(text)
    if match:
        return match.group(1)
    return text[:120]


def model_pid(value: str) -> str:
    """PID used as the metric label and the EoX key. Free text stays as written."""
    raw = " ".join(str(value or "").split())
    if not raw:
        return ""
    match = _PID.search(raw)
    if match:
        return match.group(1).upper()
    return raw[:120]


def admin_status(value) -> str:
    """bsnDot11EssAdminStatus: disable(0), enable(1)."""
    if isinstance(value, str):
        low = value.strip().lower()
        if low in {"1", "enable", "enabled", "enable(1)"}:
            return "enabled"
        if low in {"0", "disable", "disabled", "disable(0)"}:
            return "disabled"
        if low.isdigit():
            value = int(low)
        else:
            return "unknown"
    if value == 1:
        return "enabled"
    if value == 0:
        return "disabled"
    return "unknown"


def as_int(value) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        match = re.search(r"-?\d+", value)
        if match:
            return int(match.group(0))
    return None


def pick_entity(indexed: dict | None) -> str:
    """entPhysical* index 1, otherwise the first non-empty row."""
    rows = indexed or {}
    chosen = rows.get((1,))
    if chosen is not None and str(chosen).strip():
        return str(chosen).strip()
    for key in sorted(rows):
        text = str(rows[key] or "").strip()
        if text:
            return text
    return ""


def format_index(index: tuple[int, ...]) -> str:
    if len(index) >= 6 and all(isinstance(part, int) and 0 <= part <= 255 for part in index[:6]):
        return ":".join(f"{part:02x}" for part in index[:6])
    return ".".join(str(part) for part in index)


def _ap_key(index: tuple[int, ...]) -> tuple[int, ...]:
    """bsnAPIfLoadNumOfClients is indexed by AP MAC then radio slot."""
    if len(index) >= 6 and all(isinstance(part, int) and 0 <= part <= 255 for part in index[:6]):
        return index[:6]
    return index


@dataclass
class WlcSample:
    name: str
    ip: str
    up: int = 0
    success: int = 0
    duration: float = 0.0
    model: str = ""
    serial: str = ""
    version: str = ""
    ssids: list = field(default_factory=list)
    aps: list = field(default_factory=list)
    client_count: int = 0
    error: str = ""


def build_sample(
    name: str,
    ip: str,
    *,
    sysdescr: str = "",
    model: str = "",
    serial: str = "",
    ssid_name: dict | None = None,
    ssid_admin: dict | None = None,
    ssid_clients: dict | None = None,
    ap_name: dict | None = None,
    ap_model: dict | None = None,
    ap_serial: dict | None = None,
    ap_clients: dict | None = None,
    cl_ap_name: dict | None = None,
    mobile_count: int | None = None,
    up: int = 1,
    success: int = 1,
    duration: float = 0.0,
    error: str = "",
) -> WlcSample:
    """Column maps are index -> value. None means that table was not walked."""
    names = dict(ap_name or {})
    fallback = cl_ap_name or {}
    if not any(str(value or "").strip() for value in names.values()):
        names = dict(fallback)
    else:
        for idx, value in fallback.items():
            if not str(names.get(idx) or "").strip() and str(value or "").strip():
                names[idx] = value
    models = ap_model or {}
    serials = ap_serial or {}
    clients_by_ap: dict[tuple, int] = {}
    if ap_clients is not None:
        for idx, value in ap_clients.items():
            count = as_int(value)
            if count is None:
                continue
            key = _ap_key(tuple(idx))
            clients_by_ap[key] = clients_by_ap.get(key, 0) + count

    raw_aps = []
    for idx, raw_name in names.items():
        key = tuple(idx)
        ap_model_text = model_pid(str(models.get(key) or "")) or "unknown"
        raw_aps.append({
            "name": " ".join(str(raw_name or "").split()),
            "model": ap_model_text,
            "serial": " ".join(str(serials.get(key) or "").split()),
            "clients": clients_by_ap.get(_ap_key(key), 0) if ap_clients is not None else 0,
            "index": key,
        })
    seen: Counter = Counter()
    for ap in raw_aps:
        seen[ap["name"] or ""] += 1
    aps = []
    blank = 0
    for ap in raw_aps:
        ap_name_text = ap["name"]
        if not ap_name_text or seen[ap_name_text] > 1:
            ident = format_index(ap["index"])
            ap_name_text = f"{ap_name_text} {ident}".strip() if ap_name_text else ident
        if not ap_name_text:
            blank += 1
            ap_name_text = f"unnamed-{blank}"
        aps.append({
            "name": ap_name_text,
            "model": ap["model"],
            "serial": ap["serial"],
            "clients": ap["clients"],
        })

    ssids = []
    by_ssid: dict[str, dict] = {}
    for idx, raw_ssid in (ssid_name or {}).items():
        ssid = " ".join(str(raw_ssid or "").split())
        if not ssid:
            continue
        status = admin_status((ssid_admin or {}).get(idx, "unknown"))
        clients = None
        if ssid_clients is not None and idx in ssid_clients:
            clients = as_int(ssid_clients.get(idx)) or 0
        current = by_ssid.get(ssid)
        if current is None:
            by_ssid[ssid] = {"ssid": ssid, "status": status, "clients": clients}
        else:
            if clients is not None:
                current["clients"] = (current["clients"] or 0) + clients
            if status == "enabled":
                current["status"] = "enabled"
    ssids = [by_ssid[key] for key in sorted(by_ssid)]

    # An empty map means the column was missing or the table had no rows, so the
    # next cheaper source can still supply the controller total. A map of zeros
    # is a real zero and stops the fallback.
    if ssid_clients:
        total = sum(row["clients"] or 0 for row in ssids)
    elif ap_clients:
        total = sum(row["clients"] for row in aps)
    elif mobile_count is not None:
        total = max(0, int(mobile_count))
    else:
        total = 0

    pid = model_pid(model) or "unknown"
    return WlcSample(
        name=name,
        ip=ip,
        up=1 if up else 0,
        success=1 if success else 0,
        duration=float(duration or 0),
        model=pid,
        serial=" ".join(str(serial or "").split())[:120],
        version=software_version(sysdescr),
        ssids=ssids,
        aps=aps,
        client_count=total,
        error=error,
    )


def eox_pids(samples: list[WlcSample]) -> list[str]:
    """Model PIDs from controllers whose required walks finished."""
    found = set()
    for sample in samples:
        if not sample.success:
            continue
        if sample.model and sample.model.lower() != "unknown":
            found.add(sample.model)
        for ap in sample.aps:
            model = ap.get("model") or ""
            if model and model.lower() != "unknown":
                found.add(model)
    return sorted(found)


def _class_of(lifecycle, model: str, announced: set[str]) -> tuple[str, str]:
    if not model or model.lower() == "unknown":
        return "other", "none"
    klass, rule = lifecycle.match(
        model,
        model,
        announced_eos=has_announced_sale(model, model, announced),
    )
    return klass, rule or "none"


def families_from_samples(samples: list[WlcSample], lifecycle, announced: set[str] | None = None) -> list:
    announced = announced or set()
    up = gauge("wlc_up", "1 if the controller answered SNMP", ["wlc", "ip"])
    info = gauge(
        "wlc_info",
        "1 per controller. class is legacy, new, or other. rule is exact, family, eox, or none.",
        ["wlc", "ip", "model", "serial", "version", "class", "rule"],
    )
    ap_count = gauge("wlc_ap_count", "Access points reported by this controller", ["wlc"])
    clients = gauge(
        "wlc_client_count",
        "Clients on this controller. Sum of bsnDot11EssNumberOfMobileStations when that column is present, "
        "otherwise the sum of per-AP radio clients, otherwise a bsnMobileStationTable row count.",
        ["wlc"],
    )
    ssid_info = gauge(
        "wlc_ssid_info",
        "1 per SSID. status is enabled or disabled from bsnDot11EssAdminStatus.",
        ["wlc", "ssid", "status"],
    )
    ssid_clients = gauge(
        "wlc_ssid_clients",
        "Clients on this SSID (bsnDot11EssNumberOfMobileStations)",
        ["wlc", "ssid"],
    )
    ap_clients = gauge(
        "wlc_ap_clients",
        "Clients on this access point, summed across radios (bsnAPIfLoadNumOfClients)",
        ["wlc", "ap", "model"],
    )
    ap_info = gauge("wlc_ap_info", "1 per access point", ["wlc", "ap", "model", "serial"])
    model_count = gauge(
        "wlc_ap_model_count",
        "Access points by model PID across controllers whose scrape succeeded. "
        "class is legacy, new, or other. rule is exact, family, eox, or none.",
        ["model", "class", "rule"],
    )
    duration = gauge("wlc_scrape_duration_seconds", "Seconds spent polling this controller", ["wlc"])
    success = gauge("wlc_scrape_success", "1 if the required SNMP walks finished", ["wlc"])

    models: Counter = Counter()
    model_class: dict[str, tuple[str, str]] = {}
    for sample in samples:
        wlc = label(sample.name, "unknown")
        ip = label(sample.ip, "")
        up.add_metric([wlc, ip], sample.up)
        duration.add_metric([wlc], sample.duration)
        success.add_metric([wlc], sample.success)
        if not sample.up:
            continue
        klass, rule = _class_of(lifecycle, sample.model, announced)
        info.add_metric([
            wlc, ip, label(sample.model, "unknown"), label(sample.serial, ""),
            label(sample.version, ""), klass, rule,
        ], 1)
        if not sample.success:
            continue
        ap_count.add_metric([wlc], len(sample.aps))
        clients.add_metric([wlc], sample.client_count)
        for ssid in sample.ssids:
            ssid_name = label(ssid["ssid"], "")
            if not ssid_name:
                continue
            ssid_info.add_metric([wlc, ssid_name, ssid.get("status") or "unknown"], 1)
            if ssid.get("clients") is not None:
                ssid_clients.add_metric([wlc, ssid_name], ssid["clients"])
        for ap in sample.aps:
            ap_name = label(ap["name"], "unknown")
            ap_model = label(ap["model"], "unknown")
            ap_clients.add_metric([wlc, ap_name, ap_model], ap.get("clients") or 0)
            ap_info.add_metric([wlc, ap_name, ap_model, label(ap.get("serial"), "")], 1)
            if ap_model != "unknown":
                models[ap_model] += 1
                model_class.setdefault(ap_model, _class_of(lifecycle, ap_model, announced))
    for model, count in sorted(models.items()):
        klass, rule = model_class[model]
        model_count.add_metric([model, klass, rule], count)
    return [up, info, ap_count, clients, ssid_info, ssid_clients, ap_clients, ap_info, model_count, duration, success]
