"""Turn FortiAnalyzer 7.2 logs and FortiView rows into report records.

Gauges built from these records are totals for the last window
(FAZ_EVENT_WINDOW, FAZ_PERF_WINDOW, or FAZ_FORTIVIEW_WINDOW), not counters.
`*_seen` counters count distinct log lines observed since process start so
Grafana can use increase() over $__range after the exporter has been up.
"""
from __future__ import annotations

import logging
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional
from urllib.parse import unquote
from zoneinfo import ZoneInfo

from prometheus_client.core import CounterMetricFamily

from .config import env_list, env_str
from .sdwan import SdwanSpec, link_for_member, vendor_for_text
from .util import gauge, label, sap_code, to_float

log = logging.getLogger(__name__)

_WINDOW = re.compile(r"^(\d+)\s*([smhd])$", re.I)
_TO_STATE = re.compile(r"\bto\s+(down|up|dead|alive|fail|pass(?:ed)?)\b", re.I)
_BLOB_KEYS = ("logdesc", "msg", "action", "status", "newvalue", "oldvalue", "subtype", "eventtype")
_DOWN_EXACT = {"down", "dead", "fail", "failed", "failure", "tunnel-down"}
_UP_EXACT = {"up", "alive", "pass", "passed", "tunnel-up"}

# Used when config/faz_events.yaml is missing. Keep in step with that file.
_DEFAULT_LISTS = {
    "power": ["power supply", "power loss", "system power", "power redundancy", "power fail"],
    "reboot": [r"\brestart", r"\breboot", r"\bboot\b", "fortigate started", "system started"],
    "device_down": ["device offline", "device down", "tunnel-down", "tunnel down"],
    "device_up": ["device online", "device up", "tunnel-up", "tunnel up"],
    "state_change": [
        "member status changed", "virtual wan link status", "sd-wan status",
        "sd-wan sla notification", "status changed", "tunnel-down", "tunnel-up",
        "device offline", "device online", "link monitor",
    ],
    "perf": ["system performance statistics", "perf-stats"],
    "down_state": [r"\bdown\b", r"\bdead\b", r"\bfail", "tunnel-down", "not meet", "violat"],
    "up_state": [r"\bup\b", r"\balive\b", r"\bpass(ed)?\b", "tunnel-up", "restored", "recovered"],
    # Monthly link store. Real SD-WAN log samples are not confirmed yet; edit faz_events.yaml.
    "sdwan_down": [r"status changed from up to down", r"\bto down\b", r"member status.*\bdown\b", r"health-?check.*\bdown\b"],
    "sdwan_up": [r"status changed from down to up", r"\bto up\b", r"member status.*\bup\b", r"health-?check.*\bup\b"],
    "sla_fail": [r"not met", r"not meet", r"sla-fail", r"sla fail", r"sla failed"],
    "sla_pass": [r"sla met", r"sla-pass", r"sla pass", r"sla restored"],
}
_DEFAULT_SEARCHES = (
    {"name": "perf", "logtype": "event", "window": "perf", "filter": 'action=="perf-stats"'},
    {
        "name": "incidents", "logtype": "event", "window": "event",
        "filter": '(subtype=="system") and ((logdesc~"power") or (logdesc~"reboot") or (logdesc~"restart") or (logdesc~"started") or (logdesc~"offline") or (logdesc~"Link monitor"))',
    },
    {
        "name": "sdwan", "logtype": "event", "window": "event",
        "filter": '(subtype=="sdwan") and ((logdesc~"status") or (logdesc~"Member") or (logdesc~"notification") or (logdesc~"changed") or (logdesc~"Virtual WAN"))',
    },
    {
        "name": "vpn", "logtype": "event", "window": "event",
        "filter": '(subtype=="vpn") and ((action=="tunnel-up") or (action=="tunnel-down") or (logdesc~"tunnel"))',
    },
)

# Not site outages. 0100022902 is the FortiGate logging link to FortiAnalyzer.
# 0100022205 is a certificate event.
_DEFAULT_EXCLUDE_LOGID = ("0100022902", "0100022205")
_DEFAULT_EXCLUDE_LOGDESC = ("fortianalyzer connection down", "certificate")

# FortiView 7.2 view name, category filter, sort field, report id.
FORTIVIEW_REPORTS = (
    {"report": "applications", "view": "top-applications", "filter": "", "sort": "bandwidth", "kind": "app"},
    {"report": "sources", "view": "top-sources", "filter": "", "sort": "bandwidth", "kind": "source"},
    {"report": "fileshare", "view": "top-applications", "filter": 'appcat=="Storage.Backup"', "sort": "bandwidth", "kind": "app"},
    {"report": "fileshare_users", "view": "top-sources", "filter": 'appcat=="Storage.Backup"', "sort": "bandwidth", "kind": "user_bytes"},
    {"report": "p2p_bytes", "view": "top-sources", "filter": 'appcat=="P2P"', "sort": "bandwidth", "kind": "user_bytes"},
    {"report": "p2p_sessions", "view": "top-sources", "filter": 'appcat=="P2P"', "sort": "sessions", "kind": "user_sessions"},
    {"report": "video_apps", "view": "top-applications", "filter": 'appcat=="Video/Audio"', "sort": "bandwidth", "kind": "app"},
    {"report": "video_users", "view": "top-sources", "filter": 'appcat=="Video/Audio"', "sort": "sessions", "kind": "user_sessions"},
    {"report": "video_user_bytes", "view": "top-sources", "filter": 'appcat=="Video/Audio"', "sort": "bandwidth", "kind": "user_bytes"},
)
UTIL_VIEWS = ("sdwan-performance", "top-interfaces", "interface-bandwidth")
PERF_VIEWS = ("resource-usage", "system-resource")


class EventSpec:
    def __init__(self):
        self.power: list[re.Pattern] = []
        self.reboot: list[re.Pattern] = []
        self.device_down: list[re.Pattern] = []
        self.device_up: list[re.Pattern] = []
        self.state_change: list[re.Pattern] = []
        self.perf: list[re.Pattern] = []
        self.down_state: list[re.Pattern] = []
        self.up_state: list[re.Pattern] = []
        self.sdwan_down: list[re.Pattern] = []
        self.sdwan_up: list[re.Pattern] = []
        self.sla_fail: list[re.Pattern] = []
        self.sla_pass: list[re.Pattern] = []
        self.searches: list[dict] = []
        self.exclude_logid: set[str] = set()
        self.exclude_logdesc: list[re.Pattern] = []


def resolve_events_path() -> str:
    explicit = env_str("FAZ_EVENTS_FILE")
    if explicit:
        return explicit
    here = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "config", "faz_events.yaml"))
    for path in ("/config/faz_events.yaml", here, "config/faz_events.yaml"):
        if os.path.isfile(path):
            return path
    return ""


def _compile_list(items, key: str) -> list[re.Pattern]:
    out = []
    for pat in items or []:
        if not isinstance(pat, str) or not pat.strip():
            continue
        try:
            out.append(re.compile(pat, re.IGNORECASE))
        except re.error as e:
            log.warning("faz event pattern %s %r is not a regex (%s)", key, pat, e)
    return out


def _logid_set(values) -> set[str]:
    """Match the string FAZ sends, with and without leading zeros."""
    found = set()
    for value in values or []:
        text = str(value).strip()
        if not text:
            continue
        found.add(text)
        if text.isdigit():
            found.add(text.lstrip("0") or "0")
            found.add(text.zfill(10))
    return found


def log_excluded(row: dict, spec: EventSpec) -> bool:
    """True for logs that must not count as site availability (logging link, certificates)."""
    logid = str(row.get("logid") or "").strip()
    if logid and _logid_set([logid]) & spec.exclude_logid:
        return True
    desc = str(row.get("logdesc") or "")
    return any(cre.search(desc) for cre in spec.exclude_logdesc)


def prepare_log(row: dict) -> dict:
    """7.2 msg is URL-encoded. Decode it before regex matching."""
    msg = row.get("msg")
    if not isinstance(msg, str) or "%" not in msg:
        return row
    decoded = unquote(msg)
    if decoded == msg:
        return row
    out = dict(row)
    out["msg"] = decoded
    return out


def _compile(pattern: str, setting: str):
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as e:
        log.error("%s %r is not a valid regex (%s); ignoring it", setting, pattern, e)
        return None


def load_event_spec(path: str = "") -> EventSpec:
    spec = EventSpec()
    raw: dict = {}
    path = path or resolve_events_path()
    if path:
        try:
            import yaml
            with open(path, encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
            if isinstance(loaded, dict):
                raw = loaded
            else:
                log.warning("faz event file %s is not a mapping; using defaults", path)
        except ImportError:
            log.warning("PyYAML is not installed; FAZ event file %s was not read", path)
        except (OSError, Exception) as e:  # noqa: BLE001 - yaml.YAMLError or IO
            log.warning("faz event file %s unreadable (%s); using defaults", path, e)
    elif not path:
        log.warning("faz event file not found; using built-in 7.2 matchers")
    for key in _DEFAULT_LISTS:
        if key in raw:
            spec.__dict__[key] = _compile_list(raw.get(key) or [], key)
        else:
            spec.__dict__[key] = _compile_list(_DEFAULT_LISTS[key], key)
    spec.exclude_logid = _logid_set(raw.get("exclude_logid") if "exclude_logid" in raw else _DEFAULT_EXCLUDE_LOGID)
    if "exclude_logdesc" in raw:
        spec.exclude_logdesc = _compile_list(raw.get("exclude_logdesc") or [], "exclude_logdesc")
    else:
        spec.exclude_logdesc = _compile_list(_DEFAULT_EXCLUDE_LOGDESC, "exclude_logdesc")
    if "searches" in raw and isinstance(raw.get("searches"), dict):
        for name, item in raw["searches"].items():
            if not isinstance(item, dict):
                continue
            spec.searches.append({
                "name": str(name),
                "logtype": str(item.get("logtype") or "event"),
                "window": "perf" if str(item.get("window") or "event").lower() == "perf" else "event",
                "filter": str(item.get("filter") or ""),
            })
    else:
        spec.searches = [dict(item) for item in _DEFAULT_SEARCHES]
    return spec


def faz_timezone():
    """FAZ system zone. Default Africa/Johannesburg (CAT, UTC+2, no DST)."""
    name = env_str("FAZ_TIMEZONE", "Africa/Johannesburg")
    upper = name.upper().replace(" ", "")
    if upper in ("CAT", "SAST", "UTC+2", "UTC+02", "UTC+02:00", "GMT+2", "GMT+02:00"):
        return timezone(timedelta(hours=2))
    try:
        return ZoneInfo(name)
    except Exception as e:  # noqa: BLE001 - ZoneInfoNotFoundError and friends
        log.warning("FAZ_TIMEZONE %r is not a zone (%s); using Africa/Johannesburg", name, e)
        try:
            return ZoneInfo("Africa/Johannesburg")
        except Exception:  # noqa: BLE001
            return timezone(timedelta(hours=2))


def parse_window(text: str, default_s: int) -> int:
    match = _WINDOW.fullmatch((text or "").strip())
    if not match:
        if (text or "").strip():
            log.warning("invalid FAZ window %r; using %ss", text, default_s)
        return default_s
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2).lower()]
    return max(60, int(match.group(1)) * mult)


def local_range(seconds: int, tz, now: Optional[datetime] = None) -> tuple[str, str, float, float]:
    """Local FAZ strings plus UTC epoch bounds. The API takes the strings, not the epochs."""
    end = now.astimezone(tz) if now is not None else datetime.now(tz)
    end = end.replace(microsecond=0)
    start = end - timedelta(seconds=seconds)
    return (
        start.strftime("%Y-%m-%d %H:%M:%S"),
        end.strftime("%Y-%m-%d %H:%M:%S"),
        start.timestamp(),
        end.timestamp(),
    )


def parse_event_time(row: dict, tz) -> Optional[float]:
    """7.2 eventtime is epoch nanoseconds. Otherwise date+time in the FAZ zone."""
    raw = row.get("eventtime")
    num = to_float(raw) if raw not in (None, "") else None
    if num is not None and num > 0:
        if num >= 1e17:
            num = num / 1e9
        elif num >= 1e14:
            num = num / 1e6
        elif num >= 1e11:
            num = num / 1e3
        if 1_420_070_400 < num < 4_102_444_800:
            return num
    date, clock = row.get("date"), row.get("time")
    if isinstance(date, str) and isinstance(clock, str) and date.strip() and clock.strip():
        try:
            dt = datetime.strptime(f"{date.strip()} {clock.strip()}", "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
        try:
            return dt.replace(tzinfo=tz).timestamp()
        except (OverflowError, OSError, ValueError):
            return None
    return None


def select_faz_adoms(names: list[str]) -> list[str]:
    """FAZ_ADOM_MATCH (default pnp) is a case-insensitive re.search.

    FAZ_ADOMS is an exact-name list. When both are set the union is kept.
    FAZ_ADOM_EXCLUDE, when non-empty, drops names that match (also re.search).
    """
    explicit = env_list("FAZ_ADOMS")
    match_raw = env_str("FAZ_ADOM_MATCH", "pnp")
    exclude_raw = env_str("FAZ_ADOM_EXCLUDE")
    matcher = _compile(match_raw, "FAZ_ADOM_MATCH") if match_raw else None
    if match_raw and matcher is None and not explicit:
        log.error("FAZ_ADOM_MATCH is invalid; no ADOMs selected")
        return []
    explicit_set = set(explicit)
    if explicit or matcher is not None:
        picked = [name for name in names if name in explicit_set or (matcher is not None and matcher.search(name))]
    else:
        picked = list(names)
    if exclude_raw:
        ex = _compile(exclude_raw, "FAZ_ADOM_EXCLUDE")
        if ex is not None:
            picked = [name for name in picked if ex.search(name) is None]
    log.info("faz ADOMs selected (%d): %s", len(picked), ", ".join(picked) if picked else "(none)")
    return picked


def hub_predicate() -> Callable[[str, str], bool]:
    adom_raw = env_str("FAZ_HUB_ADOM_MATCH", "pnp-hubs")
    dev_raw = env_str("FAZ_HUB_DEVICE_MATCH")
    adom_re = _compile(adom_raw, "FAZ_HUB_ADOM_MATCH") if adom_raw else None
    dev_re = _compile(dev_raw, "FAZ_HUB_DEVICE_MATCH") if dev_raw else None

    def is_hub(adom: str, device: str) -> bool:
        if adom_re is not None and adom_re.search(adom or ""):
            return True
        if dev_re is not None and dev_re.search(device or ""):
            return True
        return False

    return is_hub


def index_devices(rows: list[dict]) -> tuple[dict, set]:
    by_sn: dict[str, str] = {}
    names: set[str] = set()
    for row in rows:
        name = str(row.get("name") or "").strip()
        sn = str(row.get("sn") or row.get("serial") or "").strip()
        if name:
            names.add(name)
        if sn and name:
            by_sn[sn] = name
            by_sn[sn.upper()] = name
    return by_sn, names


def _first_str(row: dict, *keys: str) -> str:
    for key in keys:
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, (int, float)) and not isinstance(value, bool) and key in ("member",):
            return str(value)
    return ""


def device_of(row: dict, by_sn: dict, names: set) -> str:
    raw = _first_str(row, "devname", "device", "hostname", "dev_name")
    devid = _first_str(row, "devid", "serial", "sn")
    if raw in names:
        return raw
    if devid and by_sn.get(devid):
        return by_sn[devid]
    if devid and by_sn.get(devid.upper()):
        return by_sn[devid.upper()]
    if raw and raw.lower() not in ("all_fortigate", "all_devices"):
        return raw
    return devid or ""


def blob(row: dict) -> str:
    parts = []
    for key in _BLOB_KEYS:
        value = row.get(key)
        if value is None or isinstance(value, (dict, list)):
            continue
        text = str(value).strip()
        if text:
            parts.append(text)
    return " \n ".join(parts)


def _hit(patterns: list[re.Pattern], text: str) -> bool:
    return any(cre.search(text) for cre in patterns)


def direction_of(row: dict, spec: EventSpec, text: str = "") -> str:
    for key in ("status", "newvalue", "action"):
        value = str(row.get(key) or "").strip().lower().replace("_", "-")
        if value in _DOWN_EXACT:
            return "down"
        if value in _UP_EXACT:
            return "up"
    text = text or blob(row)
    match = _TO_STATE.search(text)
    if match:
        word = match.group(1).lower()
        return "down" if word in ("down", "dead", "fail") else "up"
    down = _hit(spec.down_state, text)
    up = _hit(spec.up_state, text)
    if down and not up:
        return "down"
    if up and not down:
        return "up"
    return ""


def is_perf(row: dict, spec: EventSpec, text: str) -> bool:
    action = str(row.get("action") or "").strip().lower().replace("_", "-")
    if action in ("perf-stats", "perf-stat"):
        return True
    return _hit(spec.perf, text)


def is_state_change(row: dict, spec: EventSpec, text: str) -> bool:
    action = str(row.get("action") or "").strip().lower()
    if action in ("tunnel-down", "tunnel-up"):
        return True
    return _hit(spec.state_change, text)


def interface_of(row: dict) -> str:
    for key in ("interface", "srcintf", "intf", "dstintf"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, dict) and value.get("name"):
            return str(value["name"]).strip()
    member = _first_str(row, "member")
    return member


def member_of(row: dict, interface: str) -> str:
    member = _first_str(row, "member")
    if member and not member.isdigit():
        return member
    return interface or member


def vendor_of(row: dict, member: str, spec: SdwanSpec) -> str:
    """Prefer the interface description. Alias is only a fallback for older logs."""
    for key in ("description", "alias", "comment", "interface", "srcintf", "member"):
        value = row.get(key)
        if isinstance(value, dict):
            value = value.get("name")
        if not isinstance(value, str) or not value.strip():
            continue
        found = vendor_for_text(value.strip(), spec)
        if found:
            return found
    return member or interface_of(row) or "unknown"


def link_of(interface: str, member: str, spec: SdwanSpec) -> str:
    return link_for_member({"interface": interface or member, "zone": "", "comment": ""}, spec)


def _num(row: dict, *keys: str) -> Optional[float]:
    folded = None
    for key in keys:
        if key in row:
            num = to_float(row.get(key))
            if num is not None:
                return num
    if folded is None:
        folded = {str(k).lower(): v for k, v in row.items()}
    for key in keys:
        if key in folded:
            num = to_float(folded.get(key))
            if num is not None:
                return num
    return None


def _percent(row: dict, *keys: str) -> Optional[float]:
    num = _num(row, *keys)
    if num is None or num < 0 or num > 100:
        return None
    return num


def dedup_key(row: dict, ts: Optional[float]) -> tuple:
    return (
        str(row.get("devid") or ""),
        str(row.get("eventtime") or (int(ts) if ts else "")),
        str(row.get("logid") or ""),
        str(row.get("logdesc") or ""),
        str(row.get("interface") or row.get("member") or ""),
        str(row.get("msg") or "")[:120],
    )


class _Num:
    __slots__ = ("max", "sum", "n")

    def __init__(self):
        self.max = None
        self.sum = 0.0
        self.n = 0

    def add(self, value: Optional[float]) -> None:
        if value is None:
            return
        self.n += 1
        self.sum += float(value)
        self.max = float(value) if self.max is None else max(self.max, float(value))

    def avg(self) -> Optional[float]:
        if not self.n:
            return None
        return self.sum / self.n


def _blank_nums() -> dict:
    return {"cpu": _Num(), "mem": _Num(), "sess": _Num()}


def _blank_sla() -> dict:
    return {"lat": _Num(), "jit": _Num(), "loss": _Num()}


def reduce_logs(
    logs_by_adom: dict[str, list[dict]],
    inventory: dict[str, tuple[dict, set]],
    spec: EventSpec,
    sdwan: SdwanSpec,
    is_hub: Callable[[str, str], bool],
    broadband: set[str],
    lte: set[str],
    event_start: float,
    event_end: float,
    perf_start: float,
    perf_end: float,
    tz,
) -> dict:
    """Aggregate one poll. Gauges are recomputed from these logs; counters are not."""
    sites: dict[tuple, dict] = {}
    points: dict[tuple, list] = {}
    perf: dict[tuple, dict] = {}
    sla: dict[tuple, dict] = {}
    util: dict[tuple, dict] = {}
    counter_keys: dict[tuple, list] = {}
    hub_ids: set[tuple] = set()

    def site(adom, device, sap):
        key = (adom, device, sap)
        row = sites.get(key)
        if row is None:
            row = {"adom": adom, "device": device, "sap_code": sap, "availability": 0, "power": 0, "reboot": 0}
            sites[key] = row
        return row

    def mark(kind, adom, device, sap, dedup, ts):
        counter_keys.setdefault((kind, adom, device, sap), []).append(((kind, dedup), ts or event_end))

    for adom, logs in logs_by_adom.items():
        by_sn, names = inventory.get(adom) or ({}, set())
        seen_local = set()
        for row in logs:
            if not isinstance(row, dict):
                continue
            row = prepare_log(row)
            if log_excluded(row, spec):
                continue
            dedup = dedup_key(row, None)
            if dedup in seen_local:
                continue
            seen_local.add(dedup)
            text = blob(row)
            perf_log = is_perf(row, spec, text)
            ts = parse_event_time(row, tz)
            device = device_of(row, by_sn, names)
            if not device:
                continue
            sap = sap_code(device)
            dev_l = label(device)
            if is_hub(adom, device):
                hub_ids.add((adom, dev_l, sap))
            if perf_log:
                if ts is not None and (ts < perf_start or ts > perf_end):
                    continue
                bucket = perf.get((adom, dev_l, sap))
                if bucket is None:
                    bucket = _blank_nums()
                    perf[(adom, dev_l, sap)] = bucket
                bucket["cpu"].add(_percent(row, "cpu"))
                bucket["mem"].add(_percent(row, "mem", "memory"))
                sess = _num(row, "totalsession", "totalsessions", "session")
                if sess is not None and sess >= 0:
                    bucket["sess"].add(sess)
                _add_util(util, row, adom, dev_l, sap, sdwan)
                continue
            if ts is not None and (ts < event_start or ts > event_end):
                continue
            power = _hit(spec.power, text)
            reboot = _hit(spec.reboot, text)
            state = is_state_change(row, spec, text)
            avail = state or _hit(spec.device_down, text) or _hit(spec.device_up, text)
            if power or reboot or avail:
                rec = site(adom, dev_l, sap)
                stamp = ts if ts is not None else event_end
                key = dedup_key(row, stamp)
                if power:
                    rec["power"] += 1
                    mark("power", adom, dev_l, sap, key, stamp)
                if reboot:
                    rec["reboot"] += 1
                    mark("reboot", adom, dev_l, sap, key, stamp)
                if avail:
                    rec["availability"] += 1
                    mark("availability", adom, dev_l, sap, key, stamp)
            iface = interface_of(row)
            member = member_of(row, iface)
            link = link_of(iface, member, sdwan) if (iface or member) else ""
            kind = _kind(link, broadband, lte)
            direction = direction_of(row, spec, text) if state else ""
            if state and direction and kind and member:
                lkey = (adom, dev_l, sap, link, label(member, ""), vendor_of(row, member, sdwan), kind)
                if ts is not None:
                    points.setdefault(lkey, []).append((ts, direction))
            if is_hub(adom, device) and (iface or member):
                lat = _num(row, "latency")
                jit = _num(row, "jitter")
                loss = _num(row, "packetloss", "packet_loss", "pktloss")
                if any(v is not None for v in (lat, jit, loss)):
                    skey = (adom, dev_l, sap, label(member or iface, ""), link or "")
                    bucket = sla.get(skey)
                    if bucket is None:
                        bucket = _blank_sla()
                        sla[skey] = bucket
                    if lat is not None and lat >= 0:
                        bucket["lat"].add(lat)
                    if jit is not None and jit >= 0:
                        bucket["jit"].add(jit)
                    if loss is not None and loss >= 0:
                        bucket["loss"].add(loss)
            _add_util(util, row, adom, dev_l, sap, sdwan)

    power_by = {(s["adom"], s["device"]): s["power"] for s in sites.values()}
    links = []
    for key, events in points.items():
        adom, device, sap, link_name, member, vendor, kind = key
        seconds, downs = downtime_seconds(events, event_start, event_end)
        if seconds <= 0 and downs <= 0:
            continue
        links.append({
            "adom": adom, "device": device, "sap_code": sap, "link": link_name,
            "member": member, "vendor": label(vendor, member or "unknown"), "kind": kind,
            "downtime": seconds, "events": downs,
            "power": power_by.get((adom, device), 0),
        })
    return {
        "sites": [row for row in sites.values() if row["availability"] or row["power"] or row["reboot"]],
        "links": links,
        "perf": perf,
        "sla": sla,
        "util": util,
        "counter_keys": counter_keys,
        "hub_ids": hub_ids,
    }


def _kind(link_name: str, broadband: set[str], lte: set[str]) -> str:
    folded = (link_name or "").lower()
    if not folded:
        return ""
    if folded in lte:
        return "lte"
    if folded in broadband:
        return "broadband"
    return ""


def downtime_seconds(points: list[tuple[float, str]], start: float, end: float) -> tuple[float, int]:
    """Pair down then up inside the window. An open down runs until `end`.

    An up with no earlier down in the window adds no time (the previous state
    is unknown). Repeated downs while already down do not start a second interval.
    The event count is the number of down logs.
    """
    ordered = sorted((ts, direction) for ts, direction in points if start <= ts <= end)
    open_at = None
    total = 0.0
    downs = 0
    for ts, direction in ordered:
        if direction == "down":
            downs += 1
            if open_at is None:
                open_at = ts
        elif direction == "up" and open_at is not None:
            total += max(0.0, ts - open_at)
            open_at = None
    if open_at is not None:
        total += max(0.0, end - open_at)
    return total, downs


def _add_util(util: dict, row: dict, adom: str, device: str, sap: str, sdwan: SdwanSpec) -> None:
    found = util_samples(row)
    if not found:
        return
    iface = interface_of(row)
    member = member_of(row, iface)
    if not member and not iface:
        return
    link_name = link_of(iface, member, sdwan)
    vendor = vendor_of(row, member or iface, sdwan)
    key = (adom, device, sap, link_name or "", label(member or iface, ""), label(vendor, member or "unknown"))
    bucket = util.get(key)
    if bucket is None:
        bucket = {"in": _Num(), "out": _Num()}
        util[key] = bucket
    for direction, value in found:
        if value < 0 or value > 100:
            continue
        bucket[direction].add(value)


def util_samples(row: dict) -> list[tuple[str, float]]:
    """Percent fields only. Names containing util/percent/pct/usage.

    inbandwidth/outbandwidth are percent when every value of that field on this
    row is in 0..100. Byte counters (FortiView application bandwidth) are not
    read here; callers pass traffic rows to bytes_of instead.
    """
    found = []
    for key, value in row.items():
        if not isinstance(key, str):
            continue
        folded = key.lower().replace("-", "").replace("_", "")
        num = to_float(value)
        if num is None:
            continue
        if any(tok in folded for tok in ("util", "percent", "pct", "usage")):
            if any(tok in folded for tok in ("out", "tx", "egress", "upload", "sent")):
                found.append(("out", num))
            elif any(tok in folded for tok in ("in", "rx", "ingress", "download", "rcvd")):
                found.append(("in", num))
            continue
        if folded in ("inbandwidth", "bandwidthin", "rxbandwidth", "downbandwidth") and 0 <= num <= 100:
            found.append(("in", num))
        elif folded in ("outbandwidth", "bandwidthout", "txbandwidth", "upbandwidth") and 0 <= num <= 100:
            found.append(("out", num))
    return found


def _stat_row(nums: dict, adom: str, device: str, sap: str) -> dict:
    row = {"adom": adom, "device": device, "sap_code": sap}
    for src, dst in (("cpu", "cpu"), ("mem", "mem"), ("sess", "sess")):
        bucket = nums[src]
        row[f"{dst}_max"] = bucket.max
        row[f"{dst}_avg"] = bucket.avg()
        row[f"{dst}_n"] = bucket.n
    return row


def finalize_events(reduced: dict, top_n: int) -> dict:
    perf_rows = [_stat_row(nums, adom, device, sap) for (adom, device, sap), nums in reduced["perf"].items()]
    hub_ids = reduced.get("hub_ids") or set()
    hubs = [row for row in perf_rows if (row["adom"], row["device"], row["sap_code"]) in hub_ids]
    devices = _top_perf(perf_rows, top_n)
    sla_rows = []
    for (adom, device, sap, member, link_name), nums in reduced["sla"].items():
        sla_rows.append({
            "adom": adom, "device": device, "sap_code": sap, "member": member, "link": link_name,
            "latency_max": nums["lat"].max, "latency_avg": nums["lat"].avg(),
            "jitter_max": nums["jit"].max, "jitter_avg": nums["jit"].avg(),
            "loss_max": nums["loss"].max, "loss_avg": nums["loss"].avg(),
        })
    util_rows = []
    for key, nums in reduced["util"].items():
        adom, device, sap, link_name, member, vendor = key
        util_rows.append({
            "adom": adom, "device": device, "sap_code": sap, "link": link_name,
            "member": member, "vendor": vendor,
            "in_max": nums["in"].max, "in_avg": nums["in"].avg(), "in_n": nums["in"].n,
            "out_max": nums["out"].max, "out_avg": nums["out"].avg(), "out_n": nums["out"].n,
        })
    return {
        "sites": reduced["sites"],
        "links": _top_links(reduced["links"], top_n),
        "hubs": hubs,
        "sla": sla_rows,
        "perf": devices,
        "util": _top_util(util_rows, top_n),
        "counter_keys": reduced["counter_keys"],
    }


def _top_perf(rows: list[dict], top_n: int) -> list[dict]:
    by_cpu = sorted((r for r in rows if r["cpu_n"]), key=lambda r: (-r["cpu_max"], r["device"]))[:top_n]
    by_mem = sorted((r for r in rows if r["mem_n"]), key=lambda r: (-r["mem_max"], r["device"]))[:top_n]
    chosen = {}
    for row in by_cpu + by_mem:
        chosen[(row["adom"], row["device"], row["sap_code"])] = row
    return list(chosen.values())


def _top_links(rows: list[dict], top_n: int) -> list[dict]:
    out = []
    for kind in ("broadband", "lte"):
        group = [row for row in rows if row["kind"] == kind]
        group.sort(key=lambda r: (-r["downtime"], -r["events"], r["device"], r["member"]))
        out.extend(group[:top_n])
    return out


def util_rows_from(rows: list[dict], adom: str, sdwan: SdwanSpec) -> list[dict]:
    """Build util records from FortiView or log rows that carry percent fields."""
    util: dict[tuple, dict] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        device = device_of(row, {}, set())
        if not device:
            continue
        _add_util(util, row, adom, label(device), sap_code(device), sdwan)
    out = []
    for key, nums in util.items():
        adom_n, device, sap, link_name, member, vendor = key
        out.append({
            "adom": adom_n, "device": device, "sap_code": sap, "link": link_name,
            "member": member, "vendor": vendor,
            "in_max": nums["in"].max, "in_avg": nums["in"].avg(), "in_n": nums["in"].n,
            "out_max": nums["out"].max, "out_avg": nums["out"].avg(), "out_n": nums["out"].n,
        })
    return out


def _top_util(rows: list[dict], top_n: int) -> list[dict]:
    def peak(row):
        vals = [v for v in (row["in_max"], row["out_max"]) if v is not None]
        return max(vals) if vals else -1

    def avg_peak(row):
        vals = [v for v in (row["in_avg"], row["out_avg"]) if v is not None]
        return max(vals) if vals else -1

    ranked = [row for row in rows if peak(row) >= 0]
    by_max = sorted(ranked, key=lambda r: (-peak(r), r["device"], r["member"]))[:top_n]
    by_avg = sorted(ranked, key=lambda r: (-avg_peak(r), r["device"], r["member"]))[:top_n]
    chosen = {}
    for row in by_max + by_avg:
        chosen[(row["adom"], row["device"], row["member"], row["link"])] = row
    return list(chosen.values())


def merge_counters(seen: dict, totals: dict, keys: dict, now: float, keep_s: float) -> None:
    """Increment totals once per log line. Drop dedup keys older than keep_s."""
    for series, items in keys.items():
        for dedup, ts in items:
            if dedup in seen:
                continue
            seen[dedup] = ts
            totals[series] = totals.get(series, 0) + 1
    cutoff = now - keep_s
    stale = [key for key, ts in seen.items() if ts < cutoff]
    for key in stale:
        del seen[key]
    if len(seen) > 100000:
        oldest = sorted(seen.items(), key=lambda kv: kv[1])[: len(seen) - 80000]
        for key, _ts in oldest:
            del seen[key]


def hub_device_filter(names: list[str]) -> str:
    """OR of devname== for hub SLA search. Quotes in names are skipped."""
    safe = []
    for name in names:
        if not name or '"' in name or "'" in name or len(name) > 64:
            continue
        safe.append(name)
    safe = safe[:40]
    if not safe:
        return ""
    joined = " or ".join(f'devname=="{name}"' for name in safe)
    return (
        '(subtype=="sdwan") and ((logdesc~"SLA") or (logdesc~"latency") or (logdesc~"jitter") or (logdesc~"packetloss")) and ('
        + joined
        + ")"
    )


def bytes_of(row: dict) -> float:
    """Byte total. FortiView 7.2.8 sends bandwidth, traffic_in, and traffic_out as strings."""
    for key in ("bandwidth", "bytes", "totalbyte", "traffic"):
        num = to_float(row.get(key))
        if num is not None and num >= 0:
            return num
    received = to_float(row.get("traffic_in"))
    if received is None:
        received = to_float(row.get("rcvdbyte")) or 0
    sent = to_float(row.get("traffic_out"))
    if sent is None:
        sent = to_float(row.get("sentbyte")) or 0
    if received or sent:
        return (received or 0) + (sent or 0)
    return 0.0


def sessions_of(row: dict) -> float:
    for key in ("sessions", "session_pass", "session_count", "session", "sessions_allowed"):
        num = to_float(row.get(key))
        if num is not None and num >= 0:
            return num
    return 0.0


def app_of(row: dict) -> str:
    for key in ("appname", "app", "application", "app_group"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "unknown"


def cat_of(row: dict) -> str:
    for key in ("appcat", "category", "app_category"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def source_of(row: dict) -> str:
    for key in ("srcip", "source", "srcname"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def user_of(row: dict) -> str:
    for key in ("user", "unauthuser", "srcname", "srcip", "clouduser"):
        value = row.get(key)
        if isinstance(value, str) and value.strip() and value.strip().lower() not in ("n/a", "unknown"):
            return value.strip()
    return ""


def _cat_match(row: dict, *needles: str) -> bool:
    text = cat_of(row).lower()
    return any(needle.lower() in text for needle in needles)


def aggregate_traffic(rows: list[dict], report: str) -> list[dict]:
    """Sum capped traffic logs when FortiView did not return this report."""
    selected = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if report in ("fileshare", "fileshare_users") and not _cat_match(row, "storage.backup", "storage", "file"):
            continue
        if report in ("p2p_bytes", "p2p_sessions") and not _cat_match(row, "p2p"):
            continue
        if report in ("video_apps", "video_users", "video_user_bytes") and not _cat_match(row, "video/audio", "video"):
            continue
        selected.append(row)
    buckets: dict[tuple, dict] = {}
    for row in selected:
        nbytes = bytes_of(row)
        sessions = sessions_of(row) or 1.0
        if report in ("applications", "fileshare", "video_apps"):
            key = (app_of(row), cat_of(row) or "unknown")
            slot = buckets.setdefault(key, {"app": key[0], "category": key[1], "bytes": 0.0, "sessions": 0.0})
            slot["bytes"] += nbytes
            slot["sessions"] += sessions
        elif report == "sources":
            src = source_of(row) or user_of(row)
            if not src:
                continue
            slot = buckets.setdefault((src,), {"source": src, "bytes": 0.0})
            slot["bytes"] += nbytes
        else:
            who = user_of(row)
            if not who:
                continue
            slot = buckets.setdefault((who,), {"user": who, "bytes": 0.0, "sessions": 0.0})
            slot["bytes"] += nbytes
            slot["sessions"] += sessions
    return list(buckets.values())


def fortiview_records(rows: list[dict], kind: str) -> list[dict]:
    out = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if kind == "app":
            out.append({"app": app_of(row), "category": cat_of(row) or "unknown", "bytes": bytes_of(row), "sessions": sessions_of(row)})
        elif kind == "source":
            src = source_of(row) or user_of(row)
            if src:
                out.append({"source": src, "bytes": bytes_of(row)})
        elif kind == "user_bytes":
            who = user_of(row)
            if who:
                out.append({"user": who, "bytes": bytes_of(row)})
        elif kind == "user_sessions":
            who = user_of(row)
            if who:
                out.append({"user": who, "sessions": sessions_of(row)})
    return out


def top_records(rows: list[dict], field: str, top_n: int) -> list[dict]:
    ranked = sorted(rows, key=lambda r: (-(r.get(field) or 0), str(r.get("app") or r.get("user") or r.get("source") or "")))
    return ranked[:top_n]


def ratio_rows(rows: list[dict]) -> list[dict]:
    total = sum(row.get("bytes") or 0 for row in rows)
    if total <= 0:
        for row in rows:
            row["ratio"] = 0.0
        return rows
    for row in rows:
        row["ratio"] = (row.get("bytes") or 0) / total
    return rows


def render_families(events: Optional[dict], fortiview: Optional[dict], totals: dict, meta: dict) -> list:
    """Prometheus families for the cached report. `events`/`fortiview` may be None before the first poll."""
    fams = []
    window = gauge(
        "faz_event_window_seconds",
        "Length of FAZ_EVENT_WINDOW. Site and link gauges cover this long, ending at the last event poll.",
    )
    window.add_metric([], meta.get("event_window_s") or 0)
    perf_w = gauge(
        "faz_perf_window_seconds",
        "Length of FAZ_PERF_WINDOW. CPU, memory, and log-derived util gauges cover this long.",
    )
    perf_w.add_metric([], meta.get("perf_window_s") or 0)
    fv_w = gauge(
        "faz_fortiview_window_seconds",
        "Length of FAZ_FORTIVIEW_WINDOW. FortiView gauges are totals for this window (FAZ keeps about 7 days).",
    )
    fv_w.add_metric([], meta.get("fv_window_s") or 0)
    fams.extend([window, perf_w, fv_w])

    if meta.get("event_polled"):
        ok = gauge("faz_event_poll_success", "1 if the last event poll finished (a failed sub-query is faz_query_success 0)")
        ok.add_metric([], 1 if meta.get("event_ok") else 0)
        stamp = gauge("faz_event_poll_timestamp_seconds", "Unix time of the last finished event poll")
        stamp.add_metric([], meta.get("event_at") or 0)
        fams.extend([ok, stamp])
    if meta.get("fv_polled"):
        ok = gauge("faz_fortiview_poll_success", "1 if the last FortiView poll finished")
        ok.add_metric([], 1 if meta.get("fv_ok") else 0)
        stamp = gauge("faz_fortiview_poll_timestamp_seconds", "Unix time of the last finished FortiView poll")
        stamp.add_metric([], meta.get("fv_at") or 0)
        fams.extend([ok, stamp])
    if meta.get("fv_duration"):
        dur = gauge(
            "faz_fortiview_duration_seconds",
            "Seconds the last FortiView run for this view took, including polls until percentage 100.",
            ["adom", "view"],
        )
        for (adom, view), seconds in meta["fv_duration"]:
            dur.add_metric([adom, view], seconds)
        fams.append(dur)
    if meta.get("fv_success_ts"):
        done = gauge(
            "faz_fortiview_last_success_timestamp_seconds",
            "Unix time when this FortiView view last returned. Cached rows stay up while a later run is still polling.",
            ["adom", "view"],
        )
        for (adom, view), when in meta["fv_success_ts"]:
            done.add_metric([adom, view], when)
        fams.append(done)

    if events:
        fams.extend(_render_events(events))
    if fortiview:
        fams.extend(_render_fortiview(fortiview))
    util_rows = []
    via = "logs"
    if fortiview and fortiview.get("util"):
        util_rows = fortiview["util"]
        via = "fortiview"
    elif events and events.get("util"):
        util_rows = events["util"]
        via = events.get("util_via") or "logs"
    if util_rows:
        fams.append(_render_util(util_rows, via))
    if events and events.get("truncated"):
        truncated = gauge(
            "faz_logsearch_truncated",
            "1 if this log search stopped at FAZ_LOGSEARCH_MAX_ROWS before FAZ reported the full count.",
            ["adom", "query"],
        )
        for adom, query in events["truncated"]:
            truncated.add_metric([adom, query], 1)
        fams.append(truncated)
    if totals:
        fams.extend(_render_counters(totals))
    return fams


def _render_events(events: dict) -> list:
    avail = gauge(
        "faz_site_availability_events",
        "Device, tunnel, and SD-WAN member state-change logs in the last FAZ_EVENT_WINDOW. Gauge, not a counter.",
        ["adom", "device", "sap_code"],
    )
    power = gauge(
        "faz_site_power_events",
        "Power-supply, power-loss, and System power logs in the last FAZ_EVENT_WINDOW. Gauge, not a counter.",
        ["adom", "device", "sap_code"],
    )
    reboots = gauge(
        "faz_site_reboots",
        "Restart, reboot, and boot logs in the last FAZ_EVENT_WINDOW. Gauge, not a counter.",
        ["adom", "device", "sap_code"],
    )
    for row in events.get("sites") or []:
        labels = [row["adom"], row["device"], row["sap_code"]]
        if row["availability"]:
            avail.add_metric(labels, row["availability"])
        if row["power"]:
            power.add_metric(labels, row["power"])
        if row["reboot"]:
            reboots.add_metric(labels, row["reboot"])

    down = gauge(
        "faz_link_downtime_seconds",
        "Seconds the link was down in the last FAZ_EVENT_WINDOW, pairing member down/up logs. Open downs run to the end of the window. Gauge, not a counter. Divide by 60 for minutes.",
        ["adom", "device", "sap_code", "link", "member", "vendor", "kind"],
    )
    events_g = gauge(
        "faz_link_events",
        "Down events for this link in the last FAZ_EVENT_WINDOW (incident count). Gauge, not a counter.",
        ["adom", "device", "sap_code", "link", "member", "vendor", "kind"],
    )
    power_l = gauge(
        "faz_link_power_events",
        "Power logs for the device that owns this link, same window as faz_site_power_events. Gauge.",
        ["adom", "device", "sap_code", "link", "member", "vendor", "kind"],
    )
    for row in events.get("links") or []:
        labels = [row["adom"], row["device"], row["sap_code"], row["link"], row["member"], row["vendor"], row["kind"]]
        down.add_metric(labels, row["downtime"])
        events_g.add_metric(labels, row["events"])
        power_l.add_metric(labels, row["power"])

    cpu = gauge(
        "faz_device_cpu_percent",
        "Top CPU devices from System performance statistics over FAZ_PERF_WINDOW. stat is max or avg. Gauge.",
        ["adom", "device", "sap_code", "stat"],
    )
    mem = gauge(
        "faz_device_memory_percent",
        "Top memory devices from System performance statistics over FAZ_PERF_WINDOW. stat is max or avg. Gauge.",
        ["adom", "device", "sap_code", "stat"],
    )
    for row in events.get("perf") or []:
        labels = [row["adom"], row["device"], row["sap_code"]]
        if row.get("cpu_n"):
            cpu.add_metric(labels + ["max"], row["cpu_max"])
            cpu.add_metric(labels + ["avg"], row["cpu_avg"])
        if row.get("mem_n"):
            mem.add_metric(labels + ["max"], row["mem_max"])
            mem.add_metric(labels + ["avg"], row["mem_avg"])

    hcpu = gauge(
        "faz_hub_cpu_percent",
        "Hub CPU percent over FAZ_PERF_WINDOW. Hubs match FAZ_HUB_ADOM_MATCH or FAZ_HUB_DEVICE_MATCH. Gauge.",
        ["adom", "device", "sap_code", "stat"],
    )
    hmem = gauge(
        "faz_hub_memory_percent",
        "Hub memory percent over FAZ_PERF_WINDOW. Gauge.",
        ["adom", "device", "sap_code", "stat"],
    )
    hsess = gauge(
        "faz_hub_sessions",
        "Hub session count (totalsession) over FAZ_PERF_WINDOW. stat is max or avg. Gauge.",
        ["adom", "device", "sap_code", "stat"],
    )
    for row in events.get("hubs") or []:
        labels = [row["adom"], row["device"], row["sap_code"]]
        if row.get("cpu_n"):
            hcpu.add_metric(labels + ["max"], row["cpu_max"])
            hcpu.add_metric(labels + ["avg"], row["cpu_avg"])
        if row.get("mem_n"):
            hmem.add_metric(labels + ["max"], row["mem_max"])
            hmem.add_metric(labels + ["avg"], row["mem_avg"])
        if row.get("sess_n"):
            hsess.add_metric(labels + ["max"], row["sess_max"])
            hsess.add_metric(labels + ["avg"], row["sess_avg"])

    lat = gauge(
        "faz_hub_sla_latency_ms",
        "Hub SD-WAN SLA latency in milliseconds over FAZ_EVENT_WINDOW. stat is max or avg. Gauge.",
        ["adom", "device", "sap_code", "member", "link", "stat"],
    )
    jit = gauge(
        "faz_hub_sla_jitter_ms",
        "Hub SD-WAN SLA jitter in milliseconds over FAZ_EVENT_WINDOW. stat is max or avg. Gauge.",
        ["adom", "device", "sap_code", "member", "link", "stat"],
    )
    loss = gauge(
        "faz_hub_sla_packetloss_percent",
        "Hub SD-WAN SLA packet loss as reported (percent) over FAZ_EVENT_WINDOW. stat is max or avg. Gauge.",
        ["adom", "device", "sap_code", "member", "link", "stat"],
    )
    for row in events.get("sla") or []:
        labels = [row["adom"], row["device"], row["sap_code"], row["member"], row["link"]]
        _pair(lat, labels, row.get("latency_max"), row.get("latency_avg"))
        _pair(jit, labels, row.get("jitter_max"), row.get("jitter_avg"))
        _pair(loss, labels, row.get("loss_max"), row.get("loss_avg"))

    return [avail, power, reboots, down, events_g, power_l, cpu, mem, hcpu, hmem, hsess, lat, jit, loss]


def _pair(fam, labels, maximum, average) -> None:
    if maximum is None and average is None:
        return
    if maximum is not None:
        fam.add_metric(labels + ["max"], maximum)
    if average is not None:
        fam.add_metric(labels + ["avg"], average)


def _render_counters(totals: dict) -> list:
    groups = {
        "availability": CounterMetricFamily(
            "faz_site_availability_seen",
            "Distinct availability state-change logs since process start. increase() over $__range is the dashboard-range count after the exporter has been up. It does not include logs from before process start.",
            labels=["adom", "device", "sap_code"],
        ),
        "power": CounterMetricFamily(
            "faz_site_power_seen",
            "Distinct power logs since process start. See faz_site_availability_seen.",
            labels=["adom", "device", "sap_code"],
        ),
        "reboot": CounterMetricFamily(
            "faz_site_reboot_seen",
            "Distinct reboot logs since process start. See faz_site_availability_seen.",
            labels=["adom", "device", "sap_code"],
        ),
    }
    for (kind, adom, device, sap), count in totals.items():
        fam = groups.get(kind)
        if fam is None or count <= 0:
            continue
        fam.add_metric([adom, device, sap], count)
    return list(groups.values())


def _render_fortiview(snapshot: dict) -> list:
    apps = gauge(
        "faz_fv_app_bytes",
        "Top applications by bytes over FAZ_FORTIVIEW_WINDOW. Gauge of that window (FortiView keeps about 7 days).",
        ["adom", "app", "category"],
    )
    ratio = gauge(
        "faz_fv_app_bytes_ratio",
        "Share of faz_fv_app_bytes within the returned top applications for that ADOM (not of all traffic).",
        ["adom", "app", "category"],
    )
    sources = gauge(
        "faz_fv_source_bytes",
        "Top sources by bytes over FAZ_FORTIVIEW_WINDOW. Gauge.",
        ["adom", "source"],
    )
    fileshare = gauge(
        "faz_fv_fileshare_bytes",
        "Top Storage.Backup / file-sharing applications by bytes over FAZ_FORTIVIEW_WINDOW. Gauge.",
        ["adom", "app"],
    )
    p2p_b = gauge(
        "faz_fv_p2p_user_bytes",
        "Top P2P users by bytes over FAZ_FORTIVIEW_WINDOW. Gauge.",
        ["adom", "user"],
    )
    p2p_s = gauge(
        "faz_fv_p2p_user_sessions",
        "Top P2P users by sessions over FAZ_FORTIVIEW_WINDOW. Gauge.",
        ["adom", "user"],
    )
    video_b = gauge(
        "faz_fv_video_bytes",
        "Top Video/Audio applications by bytes over FAZ_FORTIVIEW_WINDOW. Gauge.",
        ["adom", "app"],
    )
    video_s = gauge(
        "faz_fv_video_user_sessions",
        "Top Video/Audio users by sessions over FAZ_FORTIVIEW_WINDOW. Gauge.",
        ["adom", "user"],
    )
    share_users = gauge(
        "faz_fv_fileshare_user_bytes",
        "Top file-sharing users by bytes over FAZ_FORTIVIEW_WINDOW. Gauge. FortiView keeps about 7 days.",
        ["adom", "user"],
    )
    video_users_b = gauge(
        "faz_fv_video_user_bytes",
        "Top Video/Audio users by bytes over FAZ_FORTIVIEW_WINDOW. Gauge. FortiView keeps about 7 days.",
        ["adom", "user"],
    )
    via = gauge(
        "faz_report_via",
        "1 when this report was filled from FortiView or from the capped logsearch fallback.",
        ["adom", "report", "via"],
    )
    for row in snapshot.get("applications") or []:
        labels = [row["adom"], label(row["app"]), label(row.get("category") or "unknown")]
        apps.add_metric(labels, row["bytes"])
        ratio.add_metric(labels, row.get("ratio") or 0)
    for row in snapshot.get("sources") or []:
        sources.add_metric([row["adom"], label(row["source"])], row["bytes"])
    for row in snapshot.get("fileshare") or []:
        fileshare.add_metric([row["adom"], label(row["app"])], row["bytes"])
    for row in snapshot.get("fileshare_users") or []:
        share_users.add_metric([row["adom"], label(row["user"])], row["bytes"])
    for row in snapshot.get("p2p_bytes") or []:
        p2p_b.add_metric([row["adom"], label(row["user"])], row["bytes"])
    for row in snapshot.get("p2p_sessions") or []:
        p2p_s.add_metric([row["adom"], label(row["user"])], row["sessions"])
    for row in snapshot.get("video_apps") or []:
        video_b.add_metric([row["adom"], label(row["app"])], row["bytes"])
    for row in snapshot.get("video_users") or []:
        video_s.add_metric([row["adom"], label(row["user"])], row["sessions"])
    for row in snapshot.get("video_user_bytes") or []:
        video_users_b.add_metric([row["adom"], label(row["user"])], row["bytes"])
    for row in snapshot.get("via") or []:
        via.add_metric([row["adom"], row["report"], row["via"]], 1)
    return [apps, ratio, sources, fileshare, share_users, p2p_b, p2p_s, video_b, video_s, video_users_b, via]


def _render_util(rows: list[dict], via: str):
    util = gauge(
        "faz_link_util_percent",
        "Interface utilisation percent. direction is in or out, stat is max or avg. Gauge of the poll window. via is logs or fortiview.",
        ["adom", "device", "sap_code", "link", "member", "vendor", "direction", "stat", "via"],
    )
    for row in rows:
        labels = [row["adom"], row["device"], row["sap_code"], row.get("link") or "", row["member"], row["vendor"]]
        if row.get("in_n"):
            util.add_metric(labels + ["in", "max", via], row["in_max"])
            util.add_metric(labels + ["in", "avg", via], row["in_avg"])
        if row.get("out_n"):
            util.add_metric(labels + ["out", "max", via], row["out_max"])
            util.add_metric(labels + ["out", "avg", via], row["out_avg"])
    return util


def apply_query_success(fam, success: dict) -> None:
    for (adom, query), value in sorted(success.items()):
        fam.add_metric([adom, query], value)
