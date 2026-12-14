"""Month-to-date site and link accumulators.

FortiAnalyzer keeps about seven days of logs, and the exporter process can
restart. This store keeps the current month and the previous N months in
SQLite so Section 2 event counts and downtime survive both limits.

Site downtime from FortiManager `conn_status` is counted only inside operating
hours (`config/site_operating_hours.yaml`). Link downtime is paired from
FortiAnalyzer SD-WAN logs (and, when enabled, FortiManager health-check polls)
and is not clipped to shop hours. Times are local `PYOPS_TIMEZONE`
(default Africa/Johannesburg).
"""
from __future__ import annotations

import logging
import os
import re
import sqlite3
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional
from zoneinfo import ZoneInfo

from .config import env_float, env_int, env_str
from .fazreport import (
    _hit,
    blob,
    dedup_key,
    device_of,
    direction_of,
    interface_of,
    is_state_change,
    link_of,
    log_excluded,
    member_of,
    parse_event_time,
    prepare_log,
    sap_code,
)
from .sdwan import SdwanSpec, link_for_member, vendor_for_text
from .util import gauge, label

log = logging.getLogger("pyops.monthstate")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS site_cursor (
  adom TEXT NOT NULL,
  device TEXT NOT NULL,
  site TEXT NOT NULL,
  sap_code TEXT NOT NULL,
  site_type TEXT NOT NULL,
  up INTEGER NOT NULL,
  observed_at REAL NOT NULL,
  PRIMARY KEY (adom, device)
);
CREATE TABLE IF NOT EXISTS site_month (
  month TEXT NOT NULL,
  adom TEXT NOT NULL,
  device TEXT NOT NULL,
  site TEXT NOT NULL,
  sap_code TEXT NOT NULL,
  site_type TEXT NOT NULL,
  operating_minutes REAL NOT NULL DEFAULT 0,
  downtime_minutes REAL NOT NULL DEFAULT 0,
  down_events INTEGER NOT NULL DEFAULT 0,
  power_events INTEGER NOT NULL DEFAULT 0,
  reboots INTEGER NOT NULL DEFAULT 0,
  availability_events INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (month, adom, device)
);
CREATE TABLE IF NOT EXISTS link_cursor (
  adom TEXT NOT NULL,
  device TEXT NOT NULL,
  line TEXT NOT NULL,
  member TEXT NOT NULL,
  site TEXT NOT NULL,
  sap_code TEXT NOT NULL,
  vendor TEXT NOT NULL,
  kind TEXT NOT NULL,
  last_ts REAL NOT NULL,
  PRIMARY KEY (adom, device, line, member)
);
CREATE TABLE IF NOT EXISTS link_month (
  month TEXT NOT NULL,
  adom TEXT NOT NULL,
  device TEXT NOT NULL,
  line TEXT NOT NULL,
  member TEXT NOT NULL,
  site TEXT NOT NULL,
  sap_code TEXT NOT NULL,
  vendor TEXT NOT NULL,
  kind TEXT NOT NULL,
  downtime_minutes REAL NOT NULL DEFAULT 0,
  degradation_minutes REAL NOT NULL DEFAULT 0,
  down_events INTEGER NOT NULL DEFAULT 0,
  monitored_minutes REAL NOT NULL DEFAULT 0,
  PRIMARY KEY (month, adom, device, line, member)
);
CREATE TABLE IF NOT EXISTS link_open (
  adom TEXT NOT NULL,
  device TEXT NOT NULL,
  line TEXT NOT NULL,
  member TEXT NOT NULL,
  mode TEXT NOT NULL,
  since_ts REAL NOT NULL,
  accrued_until REAL NOT NULL,
  site TEXT NOT NULL,
  sap_code TEXT NOT NULL,
  vendor TEXT NOT NULL,
  kind TEXT NOT NULL,
  PRIMARY KEY (adom, device, line, member, mode)
);
CREATE TABLE IF NOT EXISTS inventory (
  month TEXT NOT NULL,
  adom TEXT NOT NULL,
  device TEXT NOT NULL,
  line TEXT NOT NULL,
  interface TEXT NOT NULL,
  vendor TEXT NOT NULL,
  kind TEXT NOT NULL,
  sap_code TEXT NOT NULL,
  PRIMARY KEY (month, adom, device, line, interface)
);
CREATE TABLE IF NOT EXISTS seen (
  dedup TEXT PRIMARY KEY,
  ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS switch_month (
  month TEXT NOT NULL,
  model TEXT NOT NULL,
  part_number TEXT NOT NULL,
  manufacturer TEXT NOT NULL,
  class TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (month, model, part_number)
);
CREATE TABLE IF NOT EXISTS switch_device (
  name TEXT PRIMARY KEY,
  serial TEXT NOT NULL,
  model TEXT NOT NULL,
  part_number TEXT NOT NULL,
  manufacturer TEXT NOT NULL,
  role TEXT NOT NULL,
  site TEXT NOT NULL,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS cisco_eox (
  pid TEXT PRIMARY KEY,
  end_of_sale REAL,
  end_of_vuln REAL,
  end_of_hw REAL,
  migration_pid TEXT NOT NULL DEFAULT '',
  fetched_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS cisco_coverage (
  serial TEXT PRIMARY KEY,
  device TEXT NOT NULL,
  model TEXT NOT NULL,
  pid TEXT NOT NULL,
  covered INTEGER NOT NULL,
  contract_end REAL,
  warranty_end REAL,
  fetched_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS wireless_pid (
  pid TEXT PRIMARY KEY,
  updated_at REAL NOT NULL
);
"""


def broadband_lte() -> tuple[set[str], set[str]]:
    from .config import env_list

    broadband = {item.lower() for item in env_list("FAZ_BROADBAND_LINKS", "bb1,bb2,BB-VSAT")}
    lte = {item.lower() for item in env_list("FAZ_LTE_LINKS", "LTE")}
    return broadband, lte


def report_timezone():
    name = env_str("PYOPS_TIMEZONE") or env_str("TZ") or env_str("FAZ_TIMEZONE", "Africa/Johannesburg")
    upper = name.upper().replace(" ", "")
    if upper in ("CAT", "SAST", "UTC+2", "UTC+02", "UTC+02:00", "GMT+2", "GMT+02:00"):
        return timezone(timedelta(hours=2))
    try:
        return ZoneInfo(name)
    except Exception:  # noqa: BLE001
        try:
            return ZoneInfo("Africa/Johannesburg")
        except Exception:  # noqa: BLE001
            return timezone(timedelta(hours=2))


def resolve_state_path() -> str:
    explicit = env_str("PYOPS_STATE_PATH")
    if explicit:
        return explicit
    default = "/data/pyops_state.db"
    parent = os.path.dirname(default) or "/"
    if os.path.isdir(parent) and os.access(parent, os.W_OK):
        return default
    return os.path.join(tempfile.gettempdir(), "pyops_state.db")


def month_of(ts: float, tz) -> str:
    local = datetime.fromtimestamp(ts, tz)
    return f"{local.year:04d}-{local.month:02d}"


def kept_months(now: float, tz, keep: int) -> list[str]:
    """Current local month plus the previous keep-1 months, newest last."""
    local = datetime.fromtimestamp(now, tz)
    year, month = local.year, local.month
    out = []
    n = max(1, keep)
    for _ in range(n):
        out.append(f"{year:04d}-{month:02d}")
        month -= 1
        if month == 0:
            month = 12
            year -= 1
    out.reverse()
    return out


def split_months(start: float, end: float, tz) -> list[tuple[str, float]]:
    """Split [start, end) into (YYYY-MM, seconds) on local month boundaries."""
    if end <= start:
        return []
    parts: list[tuple[str, float]] = []
    cursor = start
    while cursor < end - 1e-6:
        local = datetime.fromtimestamp(cursor, tz)
        if local.month == 12:
            nxt = datetime(local.year + 1, 1, 1, tzinfo=tz)
        else:
            nxt = datetime(local.year, local.month + 1, 1, tzinfo=tz)
        stop = min(end, nxt.timestamp())
        if stop > cursor:
            parts.append((f"{local.year:04d}-{local.month:02d}", stop - cursor))
        cursor = stop
    return parts


def parse_hhmm(text: str) -> Optional[int]:
    raw = str(text or "").strip()
    match = re.fullmatch(r"(\d{1,2}):(\d{2})", raw)
    if not match:
        return None
    hour, minute = int(match.group(1)), int(match.group(2))
    if hour == 24 and minute == 0:
        return 24 * 60
    if hour > 23 or minute > 59:
        return None
    return hour * 60 + minute


def spans_from_pair(open_s: str, close_s: str) -> list[tuple[int, int]]:
    """Minute-of-day windows. 00:00-24:00 is the whole day. 00:00-00:00 is closed.

    A close earlier than open wraps midnight (20:00-02:00).
    """
    start = parse_hhmm(open_s)
    end = parse_hhmm(close_s)
    if start is None or end is None:
        return [(0, 24 * 60)]
    if start == end:
        return [] if start == 0 else [(start, start)]
    if end > start:
        return [(start, end)]
    return [(start, 24 * 60), (0, end)]


def _day_key(day, holidays: set[str]) -> str:
    if day.isoformat() in holidays:
        return "holiday"
    if day.weekday() == 5:
        return "saturday"
    if day.weekday() == 6:
        return "sunday"
    return "weekday"


@dataclass
class HoursCalendar:
    default: dict = field(default_factory=dict)
    types: dict = field(default_factory=dict)
    overrides: dict = field(default_factory=dict)
    holidays: set[str] = field(default_factory=set)

    def spans(self, day, site_type: str, sap: str) -> list[tuple[int, int]]:
        key = _day_key(day, self.holidays)
        for source in (self.overrides.get(sap or ""), self.types.get(site_type or ""), self.default):
            if isinstance(source, dict) and key in source:
                pair = source[key]
                if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                    return spans_from_pair(str(pair[0]), str(pair[1]))
        return [(0, 24 * 60)]


def clip_operating_seconds(start: float, end: float, spans_for, tz) -> list[tuple[str, float]]:
    """Operating seconds inside [start, end), split by local month.

    `spans_for(date) -> [(start_minute, end_minute)]` uses that local date.
    """
    if end <= start:
        return []
    local_start = datetime.fromtimestamp(start, tz)
    local_end = datetime.fromtimestamp(end, tz)
    day = local_start.date()
    last = local_end.date()
    merged: dict[str, float] = {}
    while day <= last:
        for open_m, close_m in spans_for(day):
            win_start = datetime(day.year, day.month, day.day, tzinfo=tz) + timedelta(minutes=open_m)
            win_end = datetime(day.year, day.month, day.day, tzinfo=tz) + timedelta(minutes=close_m)
            seg_start = max(start, win_start.timestamp())
            seg_end = min(end, win_end.timestamp())
            for month, seconds in split_months(seg_start, seg_end, tz):
                merged[month] = merged.get(month, 0.0) + seconds
        day += timedelta(days=1)
    return sorted(merged.items())


def downtime_bucket(minutes: float) -> str:
    """Mutually exclusive buckets used by the original store-downtime report.

    zero | 0 < m < 30 | 30 <= m <= 240 | m > 240.
    """
    if minutes <= 0:
        return "zero"
    if minutes < 30:
        return "0_30"
    if minutes <= 240:
        return "30_240"
    return "gt_240"


def availability_percent(operating: float, downtime: float) -> Optional[float]:
    """100 * (operating - downtime) / operating, 3 decimals. None when operating is 0."""
    if operating <= 0:
        return None
    return round(100.0 * (operating - downtime) / operating, 3)


def link_availability_percent(monitored: float, downtime: float) -> Optional[float]:
    if monitored <= 0:
        return None
    return round(100.0 * max(0.0, monitored - downtime) / monitored, 3)


def link_experience_percent(monitored: float, downtime: float, degradation: float) -> Optional[float]:
    """(monitored - downtime - degradation) / monitored, clamped to 0..100."""
    if monitored <= 0:
        return None
    raw = monitored - downtime - degradation
    return round(100.0 * max(0.0, raw) / monitored, 3)


def pair_intervals(points: Iterable[tuple[float, str]], start: float, end: float) -> tuple[float, int, float]:
    """Pair down/up and sla_fail/sla_pass inside [start, end].

    Returns (downtime_seconds, down_events, degradation_seconds).
    An up or sla_pass with no open interval adds nothing. An interval still
    open at `end` runs until `end`. Repeated downs while already down do not
    start a second interval, but each down counts as an event.
    """
    ordered = sorted((ts, kind) for ts, kind in points if start <= ts <= end)
    down_at = None
    degrade_at = None
    down_s = 0.0
    degrade_s = 0.0
    downs = 0
    for ts, kind in ordered:
        if kind == "down":
            downs += 1
            if down_at is None:
                down_at = ts
        elif kind == "up" and down_at is not None:
            down_s += max(0.0, ts - down_at)
            down_at = None
        elif kind == "sla_fail":
            if degrade_at is None:
                degrade_at = ts
        elif kind == "sla_pass" and degrade_at is not None:
            degrade_s += max(0.0, ts - degrade_at)
            degrade_at = None
    if down_at is not None:
        down_s += max(0.0, end - down_at)
    if degrade_at is not None:
        degrade_s += max(0.0, end - degrade_at)
    return down_s, downs, degrade_s


def vendor_downtime_stats(downtime_minutes: list[float], qty: int) -> dict:
    """Average, max, and total downtime hours.

    Average divides by deployed links (`qty`) when that is positive, so links
    with no downtime pull the average down. Otherwise it divides by the number
    of links that recorded downtime.
    """
    hours = [m / 60.0 for m in downtime_minutes]
    total = sum(hours)
    maximum = max(hours) if hours else 0.0
    denom = qty if qty > 0 else len(hours)
    average = (total / denom) if denom else 0.0
    return {"avg": average, "max": maximum, "total": total}


@dataclass
class SiteTypes:
    rules: list[tuple[str, re.Pattern]] = field(default_factory=list)
    fallback: str = "Supermarket"

    def of(self, name: str) -> str:
        text = name or ""
        for type_name, cre in self.rules:
            if cre.search(text):
                return type_name
        return self.fallback


@dataclass
class SlaRules:
    default_percent: float = 99.5
    lines: dict = field(default_factory=dict)

    def threshold(self, line: str) -> float:
        if line in self.lines:
            return float(self.lines[line])
        folded = {str(k).lower(): v for k, v in self.lines.items()}
        if line.lower() in folded:
            return float(folded[line.lower()])
        return float(self.default_percent)

    def breach(self, line: str, percent: Optional[float]) -> int:
        if percent is None:
            return 0
        return 1 if percent < self.threshold(line) else 0


def _load_yaml(path: str) -> dict:
    if not path or not os.path.isfile(path):
        return {}
    try:
        import yaml
    except ImportError:
        log.warning("PyYAML is not installed; %s was not read", path)
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    except (OSError, Exception) as e:  # noqa: BLE001
        log.warning("config %s unreadable: %s", path, e)
        return {}
    return raw if isinstance(raw, dict) else {}


def resolve_config(env_name: str, filename: str) -> str:
    explicit = env_str(env_name)
    if explicit:
        return explicit
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "config", filename))
    for path in (f"/config/{filename}", repo, f"config/{filename}"):
        if os.path.isfile(path):
            return path
    return ""


def _parse_day_map(raw) -> dict:
    out = {}
    if not isinstance(raw, dict):
        return out
    for key in ("weekday", "saturday", "sunday", "holiday"):
        pair = raw.get(key)
        if isinstance(pair, (list, tuple)) and len(pair) >= 2:
            out[key] = [str(pair[0]), str(pair[1])]
    return out


def load_hours(path: str = "") -> HoursCalendar:
    raw = _load_yaml(path or resolve_config("PYOPS_OPERATING_HOURS", "site_operating_hours.yaml"))
    cal = HoursCalendar()
    cal.default = _parse_day_map(raw.get("default")) or {
        "weekday": ["00:00", "24:00"],
        "saturday": ["00:00", "24:00"],
        "sunday": ["00:00", "24:00"],
        "holiday": ["00:00", "24:00"],
    }
    types = raw.get("types") or {}
    if isinstance(types, dict):
        for name, body in types.items():
            parsed = _parse_day_map(body)
            if parsed:
                cal.types[str(name)] = parsed
    overrides = raw.get("overrides") or {}
    if isinstance(overrides, dict):
        for sap, body in overrides.items():
            parsed = _parse_day_map(body)
            if parsed:
                cal.overrides[str(sap).upper()] = parsed
    holidays = raw.get("holidays") or []
    if isinstance(holidays, list):
        cal.holidays = {str(item).strip() for item in holidays if str(item).strip()}
    return cal


def load_site_types(path: str = "") -> SiteTypes:
    raw = _load_yaml(path or resolve_config("PYOPS_SITE_TYPES", "site_types.yaml"))
    spec = SiteTypes(fallback=str(raw.get("fallback") or "Supermarket"))
    for item in raw.get("rules") or []:
        if not isinstance(item, dict) or not item.get("type") or not item.get("pattern"):
            continue
        try:
            spec.rules.append((str(item["type"]), re.compile(str(item["pattern"]), re.IGNORECASE)))
        except re.error as e:
            log.warning("site type %s pattern is not a regex (%s)", item.get("type"), e)
    if not spec.rules and not raw:
        spec.rules = _builtin_site_types()
    return spec


def _builtin_site_types() -> list[tuple[str, re.Pattern]]:
    pairs = [
        ("Clothing", r"cloth|clothing"),
        ("Express", r"express"),
        ("Hyper", r"hyper"),
        ("Family", r"family"),
        ("Market", r"mmarket|market"),
        ("Local", r"local"),
        ("Liquor", r"liquor"),
        ("DC/Hub", r"hub|\bdc\b|\bro\b"),
    ]
    return [(name, re.compile(pat, re.IGNORECASE)) for name, pat in pairs]


def load_sla(path: str = "") -> SlaRules:
    raw = _load_yaml(path or resolve_config("PYOPS_LINK_SLA", "link_sla.yaml"))
    default = env_float("LINK_SLA_AVAILABILITY_PERCENT", 99.5)
    if "default_availability_percent" in raw and not env_str("LINK_SLA_AVAILABILITY_PERCENT"):
        try:
            default = float(raw["default_availability_percent"])
        except (TypeError, ValueError):
            pass
    lines = {}
    body = raw.get("lines") or {}
    if isinstance(body, dict):
        for name, value in body.items():
            try:
                lines[str(name)] = float(value)
            except (TypeError, ValueError):
                log.warning("SLA line %s value %r is not a number", name, value)
    return SlaRules(default_percent=default, lines=lines)


def link_kind(line: str, broadband: set[str], lte: set[str]) -> str:
    folded = (line or "").lower()
    if not folded:
        return ""
    if folded in lte or folded == "lte":
        return "lte"
    if folded in broadband:
        return "broadband"
    if folded == "mpls":
        return "mpls"
    if folded == "vsat":
        return "vsat"
    if folded in ("bb-vsat", "bbvsat"):
        return "broadband"
    return "other"


_EXTENDER_IFACE = re.compile(r"fext|fxt|fortiextender", re.I)


def report_vendor(description: str, interface: str, line: str, spec: SdwanSpec, extender: bool = False) -> str:
    """Vendor from the FortiGate interface description.

    vendor_rules map that text onto the service-report name. An unmatched
    description is kept as written. An empty description is 'unknown', except
    LTE carried by a FortiExtender, which is 'Fortigate LTE'.
    """
    text = (description or "").strip()
    if text:
        return vendor_for_text(text, spec) or text
    blob = f"{interface or ''} {line or ''}"
    if extender or _EXTENDER_IFACE.search(blob):
        return "Fortigate LTE"
    return "unknown"


def link_action(row: dict, spec, text: str) -> str:
    """down, up, sla_fail, sla_pass, or '' for the monthly link store.

    SLA wording is degradation, not downtime. sdwan_down / sdwan_up come from
    config/faz_events.yaml because real SD-WAN log samples are not confirmed yet.
    """
    fail = _hit(getattr(spec, "sla_fail", []), text)
    passed = _hit(getattr(spec, "sla_pass", []), text)
    down = _hit(getattr(spec, "sdwan_down", []), text)
    up = _hit(getattr(spec, "sdwan_up", []), text)
    if fail and not down:
        return "sla_fail"
    if passed and not up and not fail:
        return "sla_pass"
    if down and not up:
        return "down"
    if up and not down:
        return "up"
    if fail or passed:
        return ""
    if is_state_change(row, spec, text):
        direction = direction_of(row, spec, text)
        if direction in ("down", "up"):
            return direction
    return ""


def is_ha_secondary(device: dict) -> bool:
    """True when this device record is an HA secondary, not the cluster primary.

    A FortiManager cluster record whose serial is the primary is kept. A
    secondary that is also registered on its own (role slave/secondary, or a
    higher prio than another member) is skipped so it is not a second site.
    """
    raw = device.get("ha_slave")
    if not isinstance(raw, list):
        role = str(device.get("ha_role") or device.get("role") or "").strip().lower()
        return role in ("slave", "secondary", "subordinate", "backup", "standby")
    serial = str(device.get("sn") or "").strip()
    if not serial:
        return False
    own_role = ""
    own_prio = None
    other_primary = False
    for member in raw:
        if not isinstance(member, dict):
            continue
        member_sn = str(member.get("sn") or member.get("serial") or "").strip()
        role = str(member.get("role") or member.get("ha_role") or "").strip().lower()
        role = role.replace("_", "").replace("-", "").replace(" ", "")
        prio = member.get("prio")
        if member_sn and member_sn == serial:
            own_role = role
            if isinstance(prio, int):
                own_prio = prio
        elif role in ("master", "primary", "active") or prio == 0:
            other_primary = True
    if own_role in ("slave", "secondary", "subordinate", "backup", "standby"):
        return True
    if own_role in ("master", "primary", "active"):
        return False
    if own_prio is not None and own_prio > 0 and other_primary:
        return True
    return False


class _NullStore:
    def observe_sites(self, *args, **kwargs):
        return None

    def set_inventory(self, *args, **kwargs):
        return None

    def ingest_logs(self, *args, **kwargs):
        return None

    def observe_health(self, *args, **kwargs):
        return None

    def snapshot_switches(self, *args, **kwargs):
        return None

    def switch_inventory(self):
        return []

    def switch_months(self):
        return []

    def save_eox(self, *args, **kwargs):
        return None

    def eox_rows(self):
        return []

    def save_coverage(self, *args, **kwargs):
        return None

    def coverage_rows(self):
        return []

    def snapshot_wireless_pids(self, *args, **kwargs):
        return None

    def wireless_pids(self):
        return []

    def refresh(self, now: float):
        return []


class StateStore:
    def __init__(self, path: str, tz=None, months: int = 3, max_gap: float = 1800):
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.path = path
        self.tz = tz or report_timezone()
        self.months = max(1, months)
        self.max_gap = max_gap
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=5000")
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _exec(self, sql: str, args=()):
        return self._db.execute(sql, args)

    def observe_sites(self, sites: list[dict], now: float, hours: Optional[HoursCalendar] = None, types: Optional[SiteTypes] = None) -> None:
        """Advance per-device operating and downtime from FortiManager conn_status.

        The first sighting only stores the cursor. Later polls add the time
        since the previous poll, clipped to operating hours and split on the
        month boundary. A gap longer than max_gap is not invented.
        """
        hours = hours or load_hours()
        types = types or load_site_types()
        with self._lock:
            for item in sites:
                if item.get("secondary"):
                    continue
                device = label(item.get("device") or item.get("name"))
                adom = label(item.get("adom") or "", "")
                if not device:
                    continue
                sap = sap_code(item.get("device") or item.get("name"))
                site = sap or device
                site_type = types.of(str(item.get("device") or item.get("name") or ""))
                up = 1 if item.get("up") else 0
                row = self._exec(
                    "SELECT up, observed_at FROM site_cursor WHERE adom=? AND device=?",
                    (adom, device),
                ).fetchone()
                if row is None:
                    self._exec(
                        "INSERT INTO site_cursor (adom, device, site, sap_code, site_type, up, observed_at) VALUES (?,?,?,?,?,?,?)",
                        (adom, device, site, sap, site_type, up, now),
                    )
                    continue
                prev_up, prev_at = int(row[0]), float(row[1])
                gap = now - prev_at
                self._exec(
                    "UPDATE site_cursor SET site=?, sap_code=?, site_type=?, up=?, observed_at=? WHERE adom=? AND device=?",
                    (site, sap, site_type, up, now, adom, device),
                )
                if gap <= 0 or gap > self.max_gap:
                    if prev_up and not up and gap > 0:
                        self._add_site(month_of(now, self.tz), adom, device, site, sap, site_type, down_events=1)
                    continue
                ident = (adom, device, site, sap, site_type)

                def spans_for(day, _ident=ident, _hours=hours):
                    return _hours.spans(day, _ident[4], _ident[3])

                for month, seconds in clip_operating_seconds(prev_at, now, spans_for, self.tz):
                    minutes = seconds / 60.0
                    self._add_site(
                        month, adom, device, site, sap, site_type,
                        operating_minutes=minutes,
                        downtime_minutes=(minutes if not prev_up else 0.0),
                    )
                if prev_up and not up:
                    self._add_site(month_of(now, self.tz), adom, device, site, sap, site_type, down_events=1)

    def set_inventory(self, links: list[dict], extenders: list[dict], spec: SdwanSpec, now: float, broadband: set[str], lte: set[str]) -> None:
        """Replace this month's deployed-link inventory. Older months stay as last seen."""
        month = month_of(now, self.tz)
        rows = []
        seen = set()
        devices_with_fgt_lte = set()
        for item in links:
            device = label(item.get("device"))
            adom = label(item.get("adom") or "", "")
            line = str(item.get("line") or "")
            interface = str(item.get("interface") or "")
            if not device or not line:
                continue
            vendor = str(item.get("vendor") or "").strip()
            if not vendor:
                vendor = report_vendor(
                    str(item.get("description") or ""),
                    interface,
                    line,
                    spec,
                    extender=bool(item.get("extender")),
                )
            kind = link_kind(line, broadband, lte)
            sap = sap_code(device) or str(item.get("sap_code") or "")
            key = (adom, device, line, interface or line)
            if key in seen:
                continue
            seen.add(key)
            rows.append((month, adom, device, line, interface or line, vendor, kind, sap, sap or device))
            if vendor == "Fortigate LTE":
                devices_with_fgt_lte.add((adom, device))
        for item in extenders:
            device = label(item.get("device") or "")
            adom = label(item.get("adom") or "", "")
            name = str(item.get("name") or item.get("extender") or "extender")
            if not device or (adom, device) in devices_with_fgt_lte:
                continue
            key = (adom, device, "LTE", name)
            if key in seen:
                continue
            seen.add(key)
            sap = sap_code(device)
            rows.append((month, adom, device, "LTE", name, "Fortigate LTE", "lte", sap, sap or device))
            devices_with_fgt_lte.add((adom, device))
        with self._lock:
            self._exec("DELETE FROM inventory WHERE month=?", (month,))
            if rows:
                self._db.executemany(
                    "INSERT INTO inventory (month, adom, device, line, interface, vendor, kind, sap_code) VALUES (?,?,?,?,?,?,?,?)",
                    [row[:8] for row in rows],
                )
                for month_v, adom, device, line, interface, vendor, kind, sap, site in rows:
                    self._ensure_link_cursor(adom, device, line, interface, site, sap, vendor, kind, now)
                    if vendor and vendor != "unknown":
                        self._exec(
                            """UPDATE link_month SET vendor=?
                               WHERE month=? AND adom=? AND device=? AND line=? AND member=?""",
                            (vendor, month_v, adom, device, line, interface),
                        )

    def ingest_logs(self, logs_by_adom: dict, inventory: dict, spec, sdwan: SdwanSpec, tz, broadband: set[str], lte: set[str], now: float) -> None:
        events = []
        for adom, logs in (logs_by_adom or {}).items():
            by_sn, names = inventory.get(adom) or ({}, set())
            seen_local = set()
            for row in logs or []:
                if not isinstance(row, dict):
                    continue
                row = prepare_log(row)
                if log_excluded(row, spec):
                    continue
                ts = parse_event_time(row, tz)
                if ts is None:
                    continue
                device = device_of(row, by_sn, names)
                if not device:
                    continue
                dedup = "|".join(str(part) for part in dedup_key(row, ts))[:500]
                if dedup in seen_local:
                    continue
                seen_local.add(dedup)
                text = blob(row)
                dev = label(device)
                sap = sap_code(device)
                site = sap or dev
                adom_l = label(adom, "")
                if _hit(spec.power, text):
                    events.append({"kind": "power", "ts": ts, "dedup": "power|" + dedup, "adom": adom_l, "device": dev, "sap": sap, "site": site})
                if _hit(spec.reboot, text):
                    events.append({"kind": "reboot", "ts": ts, "dedup": "reboot|" + dedup, "adom": adom_l, "device": dev, "sap": sap, "site": site})
                state = is_state_change(row, spec, text)
                avail = state or _hit(spec.device_down, text) or _hit(spec.device_up, text)
                if avail:
                    events.append({"kind": "availability", "ts": ts, "dedup": "avail|" + dedup, "adom": adom_l, "device": dev, "sap": sap, "site": site})
                action = link_action(row, spec, text)
                iface = interface_of(row)
                member = member_of(row, iface)
                line = link_of(iface, member, sdwan) if (iface or member) else ""
                if action and line and member:
                    desc = row.get("description") if isinstance(row.get("description"), str) else ""
                    vendor = report_vendor(desc, iface or member, line, sdwan)
                    events.append({
                        "kind": action, "ts": ts, "dedup": action + "|" + dedup,
                        "adom": adom_l, "device": dev, "sap": sap, "site": site,
                        "line": line, "member": label(member, ""), "vendor": vendor,
                        "link_kind": link_kind(line, broadband, lte),
                    })
        events.sort(key=lambda item: (item["ts"], item["dedup"]))
        types = load_site_types()
        with self._lock:
            for item in events:
                if self._seen(item["dedup"], item["ts"]):
                    continue
                month = month_of(item["ts"], self.tz)
                site_type = types.of(item["device"])
                if item["kind"] == "power":
                    self._add_site(month, item["adom"], item["device"], item["site"], item["sap"], site_type, power_events=1)
                elif item["kind"] == "reboot":
                    self._add_site(month, item["adom"], item["device"], item["site"], item["sap"], site_type, reboots=1)
                elif item["kind"] == "availability":
                    self._add_site(month, item["adom"], item["device"], item["site"], item["sap"], site_type, availability_events=1)
                else:
                    self._apply_link(item, item["kind"])
            self._tick_locked(now)
            self._purge_locked(now)

    def observe_health(self, device: str, adom: str, samples: list[dict], spec: SdwanSpec, now: float, broadband: set[str], lte: set[str]) -> None:
        """Point-in-time SD-WAN health. Already-open intervals are not counted twice."""
        dev = label(device)
        adom_l = label(adom, "")
        sap = sap_code(device)
        with self._lock:
            for sample in samples:
                iface = str(sample.get("interface") or "")
                if not iface:
                    continue
                line = link_for_member({"interface": iface, "zone": "", "comment": ""}, spec)
                if not line:
                    continue
                vendor = report_vendor("", iface, line, spec)
                kind = link_kind(line, broadband, lte)
                status = sample.get("status")
                action = "down" if status == "down" else "up" if status == "up" else ""
                base = {
                    "ts": now, "adom": adom_l, "device": dev, "sap": sap, "site": sap or dev,
                    "line": line, "member": label(iface, ""), "vendor": vendor, "link_kind": kind,
                }
                if action:
                    self._apply_link(base, action)
                sla = sample.get("sla_met")
                if sla is False:
                    self._apply_link(base, "sla_fail")
                elif sla is True:
                    self._apply_link(base, "sla_pass")

    def refresh(self, now: float) -> list:
        sla = load_sla()
        with self._lock:
            self._tick_locked(now)
            self._purge_locked(now)
            return self._families_locked(now, sla)

    def _seen(self, dedup: str, ts: float) -> bool:
        row = self._exec("SELECT 1 FROM seen WHERE dedup=?", (dedup,)).fetchone()
        if row:
            return True
        self._exec("INSERT INTO seen (dedup, ts) VALUES (?,?)", (dedup, ts))
        return False

    def _add_site(self, month, adom, device, site, sap, site_type, **deltas) -> None:
        self._exec(
            """INSERT INTO site_month (month, adom, device, site, sap_code, site_type)
               VALUES (?,?,?,?,?,?)
               ON CONFLICT(month, adom, device) DO UPDATE SET
                 site=excluded.site, sap_code=excluded.sap_code, site_type=excluded.site_type""",
            (month, adom, device, site, sap, site_type),
        )
        sets = []
        args = []
        for column, amount in deltas.items():
            if not amount:
                continue
            sets.append(f"{column}={column}+?")
            args.append(amount)
        if sets:
            args.extend([month, adom, device])
            self._exec(f"UPDATE site_month SET {', '.join(sets)} WHERE month=? AND adom=? AND device=?", args)

    def _ensure_link_cursor(self, adom, device, line, member, site, sap, vendor, kind, now: float) -> None:
        self._exec(
            """INSERT INTO link_cursor (adom, device, line, member, site, sap_code, vendor, kind, last_ts)
               VALUES (?,?,?,?,?,?,?,?,?)
               ON CONFLICT(adom, device, line, member) DO UPDATE SET
                 vendor=CASE WHEN excluded.vendor NOT IN ('', 'unknown') THEN excluded.vendor ELSE link_cursor.vendor END,
                 kind=excluded.kind, site=excluded.site, sap_code=excluded.sap_code""",
            (adom, device, line, member, site, sap, vendor, kind, now),
        )

    def _apply_link(self, item: dict, action: str) -> None:
        adom, device, line, member = item["adom"], item["device"], item["line"], item["member"]
        vendor, kind = item["vendor"], item["link_kind"]
        site, sap, ts = item["site"], item["sap"], float(item["ts"])
        self._ensure_link_cursor(adom, device, line, member, site, sap, vendor, kind, ts)
        mode = "down" if action in ("down", "up") else "degrade"
        closing = action in ("up", "sla_pass")
        opening = action in ("down", "sla_fail")
        row = self._exec(
            "SELECT since_ts, accrued_until FROM link_open WHERE adom=? AND device=? AND line=? AND member=? AND mode=?",
            (adom, device, line, member, mode),
        ).fetchone()
        if opening:
            if row is None:
                self._exec(
                    """INSERT INTO link_open (adom, device, line, member, mode, since_ts, accrued_until, site, sap_code, vendor, kind)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (adom, device, line, member, mode, ts, ts, site, sap, vendor, kind),
                )
                if action == "down":
                    self._add_link(month_of(ts, self.tz), adom, device, line, member, site, sap, vendor, kind, down_events=1)
        elif closing and row is not None:
            self._accrue_open(adom, device, line, member, mode, float(row[1]), ts, site, sap, vendor, kind)
            self._exec(
                "DELETE FROM link_open WHERE adom=? AND device=? AND line=? AND member=? AND mode=?",
                (adom, device, line, member, mode),
            )

    def _accrue_open(self, adom, device, line, member, mode, start, end, site, sap, vendor, kind) -> None:
        column = "downtime_minutes" if mode == "down" else "degradation_minutes"
        for month, seconds in split_months(start, end, self.tz):
            self._add_link(month, adom, device, line, member, site, sap, vendor, kind, **{column: seconds / 60.0})

    def _add_link(self, month, adom, device, line, member, site, sap, vendor, kind, **deltas) -> None:
        self._exec(
            """INSERT INTO link_month (month, adom, device, line, member, site, sap_code, vendor, kind)
               VALUES (?,?,?,?,?,?,?,?,?)
               ON CONFLICT(month, adom, device, line, member) DO UPDATE SET
                 vendor=CASE WHEN excluded.vendor NOT IN ('', 'unknown') THEN excluded.vendor ELSE link_month.vendor END,
                 kind=excluded.kind, site=excluded.site, sap_code=excluded.sap_code""",
            (month, adom, device, line, member, site, sap, vendor, kind),
        )
        sets = []
        args = []
        for column, amount in deltas.items():
            if not amount:
                continue
            sets.append(f"{column}={column}+?")
            args.append(amount)
        if sets:
            args.extend([month, adom, device, line, member])
            self._exec(
                f"UPDATE link_month SET {', '.join(sets)} WHERE month=? AND adom=? AND device=? AND line=? AND member=?",
                args,
            )

    def _tick_locked(self, now: float) -> None:
        for adom, device, line, member, site, sap, vendor, kind, last_ts in self._exec(
            "SELECT adom, device, line, member, site, sap_code, vendor, kind, last_ts FROM link_cursor"
        ):
            gap = now - float(last_ts)
            if 0 < gap <= self.max_gap:
                for month, seconds in split_months(float(last_ts), now, self.tz):
                    self._add_link(month, adom, device, line, member, site, sap, vendor, kind, monitored_minutes=seconds / 60.0)
            if gap > 0:
                self._exec(
                    "UPDATE link_cursor SET last_ts=? WHERE adom=? AND device=? AND line=? AND member=?",
                    (now, adom, device, line, member),
                )
        opens = list(self._exec(
            "SELECT adom, device, line, member, mode, accrued_until, site, sap_code, vendor, kind FROM link_open"
        ))
        for adom, device, line, member, mode, accrued, site, sap, vendor, kind in opens:
            gap = now - float(accrued)
            if gap > self.max_gap:
                self._exec(
                    "UPDATE link_open SET accrued_until=? WHERE adom=? AND device=? AND line=? AND member=? AND mode=?",
                    (now, adom, device, line, member, mode),
                )
                continue
            if gap > 0:
                self._accrue_open(adom, device, line, member, mode, float(accrued), now, site, sap, vendor, kind)
                self._exec(
                    "UPDATE link_open SET accrued_until=? WHERE adom=? AND device=? AND line=? AND member=? AND mode=?",
                    (now, adom, device, line, member, mode),
                )

    def _purge_locked(self, now: float) -> None:
        keep = kept_months(now, self.tz, self.months)
        marks = ",".join("?" for _ in keep)
        for table in ("site_month", "link_month", "inventory", "switch_month"):
            self._exec(f"DELETE FROM {table} WHERE month NOT IN ({marks})", keep)
        oldest = keep[0]
        year, month = int(oldest[:4]), int(oldest[5:7])
        start = datetime(year, month, 1, tzinfo=self.tz).timestamp()
        self._exec("DELETE FROM seen WHERE ts < ?", (start,))

    def _families_locked(self, now: float, sla: SlaRules) -> list:
        keep = kept_months(now, self.tz, self.months)
        fams = []
        month_g = gauge("pyops_state_month", "1 for each month still stored (YYYY-MM, Africa/Johannesburg)", ["month"])
        for month in keep:
            month_g.add_metric([month], 1)
        fams.append(month_g)

        site_rows = list(self._exec(
            """SELECT month, adom, device, site, sap_code, site_type, operating_minutes, downtime_minutes,
                      down_events, power_events, reboots, availability_events
               FROM site_month WHERE month IN ({})""".format(",".join("?" * len(keep))),
            keep,
        ))
        labels = ["month", "site", "sap_code", "site_type", "adom", "device"]
        op_g = gauge("pyops_site_operating_minutes", "Operating minutes inside configured hours this month", labels)
        down_g = gauge("pyops_site_downtime_minutes", "Downtime minutes inside operating hours this month (FMG conn_status down)", labels)
        dev_g = gauge("pyops_site_down_events", "Times the site transitioned to down this month", labels)
        pow_g = gauge("pyops_site_power_events", "Power logs accumulated this month", labels)
        reb_g = gauge("pyops_site_reboots", "Reboot logs accumulated this month", labels)
        av_g = gauge("pyops_site_availability_events", "Availability state-change logs accumulated this month (event count)", labels)
        pct_g = gauge("pyops_site_availability_percent", "100*(operating-downtime)/operating for this site-month, 3 decimals", labels)
        by_type: dict[tuple, list] = {}
        bucket_counts: dict[tuple, int] = {}
        month_op: dict[str, float] = {}
        month_down: dict[str, float] = {}
        for month, adom, device, site, sap, site_type, operating, downtime, downs, power, reboots, avail in site_rows:
            labs = [month, site, sap or "", site_type, adom, device]
            op_g.add_metric(labs, operating)
            down_g.add_metric(labs, downtime)
            dev_g.add_metric(labs, downs)
            pow_g.add_metric(labs, power)
            reb_g.add_metric(labs, reboots)
            av_g.add_metric(labs, avail)
            pct = availability_percent(operating, downtime)
            if pct is not None:
                pct_g.add_metric(labs, pct)
                month_op[month] = month_op.get(month, 0.0) + operating
                month_down[month] = month_down.get(month, 0.0) + downtime
                slot = by_type.setdefault((month, site_type), [0, 0.0, 0.0])
                slot[0] += 1
                slot[1] += operating
                slot[2] += downtime
                bucket = downtime_bucket(downtime)
                bucket_counts[(month, bucket)] = bucket_counts.get((month, bucket), 0) + 1
        fams.extend([op_g, down_g, dev_g, pow_g, reb_g, av_g, pct_g])

        m_op = gauge("pyops_month_site_operating_minutes", "Sum of operating minutes for sites with operating time", ["month"])
        m_down = gauge("pyops_month_site_downtime_minutes", "Sum of downtime minutes for sites with operating time", ["month"])
        m_pct = gauge("pyops_month_site_availability_percent", "100*(sum operating - sum downtime)/sum operating, 3 decimals", ["month"])
        for month, operating in sorted(month_op.items()):
            m_op.add_metric([month], operating)
            m_down.add_metric([month], month_down.get(month, 0.0))
            pct = availability_percent(operating, month_down.get(month, 0.0))
            if pct is not None:
                m_pct.add_metric([month], pct)
        t_sites = gauge("pyops_site_type_sites", "Sites with operating minutes, by site type", ["month", "site_type"])
        t_op = gauge("pyops_site_type_operating_minutes", "Operating minutes by site type", ["month", "site_type"])
        t_down = gauge("pyops_site_type_downtime_minutes", "Downtime minutes by site type", ["month", "site_type"])
        t_pct = gauge("pyops_site_type_availability_percent", "Availability percent by site type", ["month", "site_type"])
        for (month, site_type), (count, operating, downtime) in sorted(by_type.items()):
            t_sites.add_metric([month, site_type], count)
            t_op.add_metric([month, site_type], operating)
            t_down.add_metric([month, site_type], downtime)
            pct = availability_percent(operating, downtime)
            if pct is not None:
                t_pct.add_metric([month, site_type], pct)
        buckets = gauge("pyops_site_downtime_bucket_sites", "Sites with operating time in this downtime bucket", ["month", "bucket"])
        for (month, bucket), count in sorted(bucket_counts.items()):
            buckets.add_metric([month, bucket], count)
        fams.extend([m_op, m_down, m_pct, t_sites, t_op, t_down, t_pct, buckets])

        power_by = {(r[0], r[1], r[2]): r[9] for r in site_rows}

        link_rows = list(self._exec(
            """SELECT month, adom, device, line, member, site, sap_code, vendor, kind,
                      downtime_minutes, degradation_minutes, down_events, monitored_minutes
               FROM link_month WHERE month IN ({})""".format(",".join("?" * len(keep))),
            keep,
        ))
        llabels = ["month", "site", "device", "line", "member", "vendor", "kind", "adom"]
        l_down = gauge("pyops_link_downtime_minutes", "Link downtime minutes this month", llabels)
        l_deg = gauge("pyops_link_degradation_minutes", "Link SLA-degradation minutes this month", llabels)
        l_ev = gauge("pyops_link_down_events", "Link down events this month", llabels)
        l_mon = gauge("pyops_link_monitored_minutes", "Minutes the link was monitored this month", llabels)
        l_av = gauge("pyops_link_availability_percent", "100*(monitored-downtime)/monitored", llabels)
        l_ex = gauge("pyops_link_experience_percent", "100*(monitored-downtime-degradation)/monitored, clamped at 0", llabels)
        l_sla = gauge("pyops_link_sla_breach", "1 when link availability is below the configured SLA", llabels)
        l_pow = gauge("pyops_link_power_events", "Device power events this month, copied onto the link", llabels)
        per_link_av: dict[str, list] = {}
        breaches: dict[str, int] = {}
        vendor_minutes: dict[tuple, list] = {}
        vendor_events: dict[tuple, int] = {}
        for month, adom, device, line, member, site, sap, vendor, kind, downtime, degrade, events, monitored in link_rows:
            labs = [month, site, device, line, member, vendor or "unknown", kind or "other", adom]
            l_down.add_metric(labs, downtime)
            l_deg.add_metric(labs, degrade)
            l_ev.add_metric(labs, events)
            l_mon.add_metric(labs, monitored)
            avail = link_availability_percent(monitored, downtime)
            exper = link_experience_percent(monitored, downtime, degrade)
            if avail is not None:
                l_av.add_metric(labs, avail)
                per_link_av.setdefault(month, []).append(avail)
            if exper is not None:
                l_ex.add_metric(labs, exper)
            breach = sla.breach(line, avail)
            l_sla.add_metric(labs, breach)
            breaches[month] = breaches.get(month, 0) + breach
            l_pow.add_metric(labs, power_by.get((month, adom, device), 0))
            vendor_minutes.setdefault((month, vendor or "unknown"), []).append(downtime)
            vendor_events[(month, vendor or "unknown")] = vendor_events.get((month, vendor or "unknown"), 0) + int(events)
        fams.extend([l_down, l_deg, l_ev, l_mon, l_av, l_ex, l_sla, l_pow])

        avg_g = gauge("pyops_month_link_availability_percent", "Unweighted average of per-link availability percents", ["month"])
        for month, values in sorted(per_link_av.items()):
            if values:
                avg_g.add_metric([month], round(sum(values) / len(values), 3))
        br_g = gauge("pyops_month_links_sla_breach", "Links whose availability is below the SLA this month", ["month"])
        for month, count in sorted(breaches.items()):
            br_g.add_metric([month], count)
        fams.extend([avg_g, br_g])

        inv = list(self._exec(
            "SELECT month, vendor FROM inventory WHERE month IN ({})".format(",".join("?" * len(keep))),
            keep,
        ))
        qty: dict[tuple, int] = {}
        for month, vendor in inv:
            key = (month, vendor or "unknown")
            qty[key] = qty.get(key, 0) + 1
        vendors = set(qty) | set(vendor_events) | set(vendor_minutes)
        q_g = gauge("pyops_vendor_links", "SD-WAN member links deployed for this vendor (FMG inventory)", ["month", "vendor"])
        e_g = gauge("pyops_vendor_events", "Link down events for this vendor this month", ["month", "vendor"])
        a_g = gauge("pyops_vendor_downtime_hours_avg", "Average link downtime hours (total / links deployed)", ["month", "vendor"])
        x_g = gauge("pyops_vendor_downtime_hours_max", "Maximum single-link downtime hours", ["month", "vendor"])
        t_g = gauge("pyops_vendor_downtime_hours_total", "Sum of link downtime hours", ["month", "vendor"])
        for month, vendor in sorted(vendors):
            stats = vendor_downtime_stats(vendor_minutes.get((month, vendor), []), qty.get((month, vendor), 0))
            q_g.add_metric([month, vendor], qty.get((month, vendor), 0))
            e_g.add_metric([month, vendor], vendor_events.get((month, vendor), 0))
            a_g.add_metric([month, vendor], round(stats["avg"], 4))
            x_g.add_metric([month, vendor], round(stats["max"], 4))
            t_g.add_metric([month, vendor], round(stats["total"], 4))
        fams.extend([q_g, e_g, a_g, x_g, t_g])
        return fams

    def snapshot_switches(self, devices: list[dict], now: float) -> None:
        """Replace the current switch inventory and this month's last-seen counts."""
        month = month_of(now, self.tz)
        with self._lock:
            self._exec("DELETE FROM switch_device")
            device_rows = []
            counts: dict[tuple, int] = {}
            for dev in devices:
                name = label(dev.get("name"))
                if not name:
                    continue
                model = label(dev.get("model") or "unknown")
                part = label(dev.get("part_number") or model)
                manu = label(dev.get("manufacturer") or "", "")
                role = label(dev.get("role") or "", "")
                site = label(dev.get("site") or "", "")
                serial = str(dev.get("serial") or "").strip()
                cls = str(dev.get("class") or "other")
                device_rows.append((name, serial, model, part, manu, role, site, now))
                key = (model, part, manu, cls)
                counts[key] = counts.get(key, 0) + 1
            if device_rows:
                self._db.executemany(
                    """INSERT INTO switch_device
                       (name, serial, model, part_number, manufacturer, role, site, updated_at)
                       VALUES (?,?,?,?,?,?,?,?)""",
                    device_rows,
                )
            self._exec("DELETE FROM switch_month WHERE month=?", (month,))
            if counts:
                self._db.executemany(
                    """INSERT INTO switch_month (month, model, part_number, manufacturer, class, count)
                       VALUES (?,?,?,?,?,?)""",
                    [(month, model, part, manu, cls, n) for (model, part, manu, cls), n in counts.items()],
                )

    def switch_inventory(self) -> list[dict]:
        with self._lock:
            rows = self._exec(
                "SELECT name, serial, model, part_number, manufacturer, role, site FROM switch_device"
            ).fetchall()
        return [
            {"name": n, "serial": sn, "model": model, "part_number": part, "manufacturer": manu, "role": role, "site": site}
            for n, sn, model, part, manu, role, site in rows
        ]

    def switch_months(self) -> list[tuple]:
        with self._lock:
            return list(self._exec(
                "SELECT month, model, part_number, manufacturer, class, count FROM switch_month"
            ))

    def save_eox(self, records: list[dict], now: float) -> None:
        with self._lock:
            for rec in records:
                pid = str(rec.get("pid") or "").strip()
                if not pid:
                    continue
                self._exec(
                    """INSERT INTO cisco_eox (pid, end_of_sale, end_of_vuln, end_of_hw, migration_pid, fetched_at)
                       VALUES (?,?,?,?,?,?)
                       ON CONFLICT(pid) DO UPDATE SET
                         end_of_sale=excluded.end_of_sale,
                         end_of_vuln=excluded.end_of_vuln,
                         end_of_hw=excluded.end_of_hw,
                         migration_pid=excluded.migration_pid,
                         fetched_at=excluded.fetched_at""",
                    (pid, rec.get("end_of_sale"), rec.get("end_of_vuln"), rec.get("end_of_hw"), str(rec.get("migration_pid") or ""), now),
                )

    def eox_rows(self) -> list[dict]:
        with self._lock:
            rows = list(self._exec(
                "SELECT pid, end_of_sale, end_of_vuln, end_of_hw, migration_pid, fetched_at FROM cisco_eox"
            ))
        return [
            {"pid": pid, "end_of_sale": sale, "end_of_vuln": vuln, "end_of_hw": hw, "migration_pid": mig, "fetched_at": fetched}
            for pid, sale, vuln, hw, mig, fetched in rows
        ]

    def save_coverage(self, records: list[dict], now: float) -> None:
        with self._lock:
            for rec in records:
                serial = str(rec.get("serial") or "").strip().upper()
                if not serial:
                    continue
                self._exec(
                    """INSERT INTO cisco_coverage
                       (serial, device, model, pid, covered, contract_end, warranty_end, fetched_at)
                       VALUES (?,?,?,?,?,?,?,?)
                       ON CONFLICT(serial) DO UPDATE SET
                         device=excluded.device, model=excluded.model, pid=excluded.pid,
                         covered=excluded.covered, contract_end=excluded.contract_end,
                         warranty_end=excluded.warranty_end, fetched_at=excluded.fetched_at""",
                    (
                        serial, label(rec.get("device") or "", ""), label(rec.get("model") or "", ""),
                        label(rec.get("pid") or "", ""), 1 if rec.get("covered") else 0,
                        rec.get("contract_end"), rec.get("warranty_end"), now,
                    ),
                )

    def coverage_rows(self) -> list[dict]:
        with self._lock:
            rows = list(self._exec(
                "SELECT serial, device, model, pid, covered, contract_end, warranty_end, fetched_at FROM cisco_coverage"
            ))
        return [
            {
                "serial": serial, "device": device, "model": model, "pid": pid,
                "covered": bool(covered), "contract_end": contract, "warranty_end": warranty, "fetched_at": fetched,
            }
            for serial, device, model, pid, covered, contract, warranty, fetched in rows
        ]

    def snapshot_wireless_pids(self, pids: list[str], now: float) -> None:
        """Replace the WLC and AP model PIDs the Cisco EoX lookup should query."""
        clean = []
        seen = set()
        for pid in pids or []:
            text = str(pid or "").strip()
            if not text or text.lower() == "unknown" or text in seen:
                continue
            seen.add(text)
            clean.append(text)
        with self._lock:
            self._exec("DELETE FROM wireless_pid")
            if clean:
                self._db.executemany(
                    "INSERT INTO wireless_pid (pid, updated_at) VALUES (?, ?)",
                    [(pid, now) for pid in clean],
                )

    def wireless_pids(self) -> list[str]:
        with self._lock:
            rows = self._exec("SELECT pid FROM wireless_pid ORDER BY pid").fetchall()
        return [pid for (pid,) in rows]


_stores: dict = {}
_stores_lock = threading.Lock()


def get_store(shared: Optional[dict] = None):
    """Process-wide store. A failed open becomes a no-op so collectors still publish."""
    if shared is not None and shared.get("month_state") is not None:
        return shared["month_state"]
    with _stores_lock:
        store = _stores.get("main")
        if store is None:
            try:
                store = StateStore(
                    resolve_state_path(),
                    tz=report_timezone(),
                    months=max(1, env_int("PYOPS_STATE_MONTHS", 4)),
                    max_gap=float(env_int("PYOPS_OBSERVE_MAX_GAP_SECONDS", 1800)),
                )
            except Exception as e:  # noqa: BLE001
                log.warning("month state store unavailable: %s", e)
                store = _NullStore()
            _stores["main"] = store
        if shared is not None:
            shared["month_state"] = store
        return store
