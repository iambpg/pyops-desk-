"""FortiManager - JSON-RPC, read-only 'get' calls.

  POST {FMG_URL}/jsonrpc  exec /sys/login/user   (session) - or API token
  get /sys/status
  get /dvmdb/adom
  get /dvmdb/adom/<adom>/device
      fields: name, ip, sn, conn_status, conf_status, db_status, os_ver, mr, patch,
              platform_str, platform_id, ha_mode, ha_slave

FortiExtenders (get only). An ADOM-wide table is used when it actually returns
extender rows; otherwise each FortiGate is queried:

  /pm/config/adom/<adom>/obj/extension-controller/extender
  /pm/config/adom/<adom>/obj/extender-controller/extender
  /dvmdb/adom/<adom>/extender
  /pm/config/device/<dev>/vdom/root/extension-controller/extender   (7.2+)
  /pm/config/device/<dev>/vdom/root/extender-controller/extender    (older)
"""
from __future__ import annotations

import logging
import os
import re
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..base import Collector
from ..config import env_bool, env_int, env_list, env_str, env_verify, require
from ..fortirpc import FortiRpc
from ..http import ApiError, Client
from ..monthstate import broadband_lte, get_store, is_ha_secondary, report_vendor
from ..sdwan import (
    derive_template_status,
    format_links,
    layout_label,
    link_for_member,
    load_pattern_names,
    load_sdwan_spec,
    normalize_install_status,
    pattern_name,
)
from ..util import gauge, label, sap_code

log = logging.getLogger(__name__)

CONN = {0: "unknown", 1: "up", 2: "down"}
CONF = {0: "unknown", 1: "insync", 2: "outofsync"}
# Legacy name used by fmg_device_db_modified. FMG 7.6 calls this value "mod".
DB = {0: "nomod", 1: "modified"}
# FMG 7.6 dvmdb device schema (same integers the collector already uses):
# conn_status 0 unknown, 1 up, 2 down
# conf_status 0 unknown, 1 insync, 2 outofsync
# db_status 0 nomod, 1 mod
DB_SYNC = {0: "nomod", 1: "mod"}
_MISSING = ("invalid url", "object does not exist", "object not found", "entry not found", "code -3", "code -6", "code -5")
SDWAN_MEMBER_URLS = (
    "/pm/config/device/{device}/vdom/root/system/sdwan/members",
    "/pm/config/device/{device}/vdom/root/system/virtual-wan-link/members",
)
INTERFACE_URLS = (
    "/pm/config/device/{device}/global/system/interface",
    "/pm/config/device/{device}/vdom/root/system/interface",
)

# ha_mode is an int on get (0 standalone, 1 AP, 2 AA) and sometimes a string.
_STANDALONE_HA = {"", "0", "standalone", "unknown"}

# Drop built-in product ADOMs when the operator did not set FMG_ADOM_MATCH
# and did not set FMG_ADOM_EXCLUDE. Anchored so "root" does not match "root-lab".
DEFAULT_ADOM_EXCLUDE = (
    r"^(root|rootp|global|others|fortianalyzer|fortiauthenticator|forticache|"
    r"forticarrier|fortiddos|fortideceptor|fortifirewall|fortimail|fortimanager|"
    r"fortinac|fortiproxy|fortisandbox|fortiweb|fortiap|fortiswitch|syslog|"
    r"unmanaged_devices)$"
)

# Serial prefix -> model name used on the owner's spreadsheet.
# FX201E... is an FXT201E, FXE11F... is an FXTE11F, FXE21F... is an FXTE21F.
DEFAULT_EXTENDER_PREFIXES = (
    ("FX201E", "FXT201E"),
    ("FXE11F", "FXTE11F"),
    ("FXE21F", "FXTE21F"),
)

# Keep these in sync with scripts/probe_endpoints.py (fortimanager-extenders).
ADOM_EXTENDER_URLS = (
    "/pm/config/adom/{adom}/obj/extension-controller/extender",
    "/pm/config/adom/{adom}/obj/extender-controller/extender",
    "/dvmdb/adom/{adom}/extender",
)
DEVICE_EXTENDER_URLS = (
    "/pm/config/device/{device}/vdom/root/extension-controller/extender",
    "/pm/config/device/{device}/vdom/root/extender-controller/extender",
)

DEVICE_FIELDS = [
    "name", "ip", "sn", "conn_status", "conf_status", "db_status",
    "os_ver", "mr", "patch", "platform_str", "platform_id", "ha_mode", "ha_slave",
]


def decode(v, mapping: dict) -> str:
    """FMG returns ints (or sometimes strings) for status fields."""
    if isinstance(v, int):
        return mapping.get(v, str(v))
    if isinstance(v, str):
        s = v.strip().lower().replace("_", "").replace(" ", "")
        return {"insync": "insync", "outofsync": "outofsync", "up": "up", "down": "down"}.get(s, s or "unknown")
    return "unknown"


def status_text(value, codes: dict, words: dict | None = None) -> tuple[str, str]:
    """Return (human, raw) for an FMG status. raw is empty when the value is a known code."""
    words = words or {}
    if isinstance(value, bool) or value is None:
        return "unknown", "" if value is None else str(value)
    if isinstance(value, int):
        if value in codes:
            return codes[value], ""
        return "unknown", str(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return "unknown", ""
        if text.lstrip("-").isdigit():
            return status_text(int(text), codes, words)
        key = text.lower().replace("_", "").replace("-", "").replace(" ", "")
        mapped = {k.lower().replace("_", "").replace("-", "").replace(" ", ""): v for k, v in {**codes, **words}.items() if isinstance(k, str)}
        # codes keys are ints; words carry string aliases such as modified -> mod
        aliases = {k.lower().replace("_", "").replace("-", "").replace(" ", ""): v for k, v in words.items()}
        for human in codes.values():
            aliases.setdefault(str(human).lower().replace("_", "").replace("-", "").replace(" ", ""), human)
        if key in aliases:
            return aliases[key], ""
        if key in mapped:
            return mapped[key], ""
        return "unknown", text
    return "unknown", str(value)


def detail_interval() -> int:
    """Shared extender and SD-WAN refresh. FMG_DEVICE_DETAIL_INTERVAL, else FMG_EXTENDER_INTERVAL, else 1800.

    The floor is 60s, same as basic device polling.
    """
    if env_str("FMG_DEVICE_DETAIL_INTERVAL"):
        return max(60, env_int("FMG_DEVICE_DETAIL_INTERVAL", 1800))
    if env_str("FMG_EXTENDER_INTERVAL"):
        return max(60, env_int("FMG_EXTENDER_INTERVAL", 1800))
    return 1800


def detail_workers() -> int:
    if env_str("FMG_DEVICE_DETAIL_WORKERS"):
        return max(1, env_int("FMG_DEVICE_DETAIL_WORKERS", 8))
    if env_str("FMG_EXTENDER_WORKERS"):
        return max(1, env_int("FMG_EXTENDER_WORKERS", 8))
    return 8


def _compile(pattern: str, setting: str):
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as e:
        log.error("%s %r is not a valid regex (%s); ignoring it", setting, pattern, e)
        return None


def select_adoms(names: list[str]) -> list[str]:
    """Resolve which ADOMs to monitor.

    FMG_ADOMS is an explicit comma list (exact name). FMG_ADOM_MATCH is a
    case-insensitive regex applied with re.search. If both are set, the union
    is kept. If neither is set, every ADOM returned by /dvmdb/adom is eligible.

    FMG_ADOM_EXCLUDE, when set, is a case-insensitive regex dropped from that
    set. When it is unset and FMG_ADOM_MATCH is unset, built-in ADOMs (root,
    rootp, Global, others, FortiAnalyzer, ...) are excluded. An empty
    FMG_ADOM_EXCLUDE disables that default. Names listed in FMG_ADOMS are kept
    even when they match the default exclude.
    """
    explicit = env_list("FMG_ADOMS")
    match_raw = env_str("FMG_ADOM_MATCH")
    exclude_set = "FMG_ADOM_EXCLUDE" in os.environ
    exclude_raw = os.environ.get("FMG_ADOM_EXCLUDE", "") if exclude_set else None

    matcher = _compile(match_raw, "FMG_ADOM_MATCH") if match_raw else None
    match_active = matcher is not None
    explicit_set = set(explicit)

    if explicit or match_active:
        picked = []
        for name in names:
            hit = name in explicit_set or (matcher is not None and matcher.search(name) is not None)
            if hit:
                picked.append(name)
    else:
        picked = list(names)

    exclude = None
    exclude_is_default = False
    if exclude_raw is None:
        if not match_active:
            exclude = DEFAULT_ADOM_EXCLUDE
            exclude_is_default = True
    else:
        text = exclude_raw.strip()
        if text:
            exclude = text

    if exclude:
        ex = _compile(exclude, "FMG_ADOM_EXCLUDE")
        if ex is not None:
            kept = []
            for name in picked:
                if exclude_is_default and name in explicit_set:
                    kept.append(name)
                    continue
                if ex.search(name):
                    continue
                kept.append(name)
            picked = kept

    log.info("fmg ADOMs selected (%d): %s", len(picked), ", ".join(picked) if picked else "(none)")
    return picked


def device_model(d: dict) -> str:
    """Model from platform_str, then platform_id, then 'unknown'."""
    ps = d.get("platform_str")
    if isinstance(ps, str) and ps.strip():
        return ps.strip()
    pid = d.get("platform_id")
    if pid is not None and str(pid).strip() != "":
        return str(pid).strip()
    return "unknown"


def version_label(d: dict) -> str:
    """os_ver, extended with mr and patch when FMG sends them as integers."""
    os_ver = d.get("os_ver")
    if os_ver is None or (isinstance(os_ver, str) and not str(os_ver).strip()):
        return "unknown"
    if isinstance(os_ver, str) and not os_ver.strip().lstrip("-").isdigit():
        return os_ver.strip()
    text = str(os_ver).strip()
    mr = d.get("mr")
    patch = d.get("patch")
    if isinstance(mr, int) and mr >= 0:
        text = f"{text}.{mr}"
        if isinstance(patch, int) and patch >= 0:
            text = f"{text}.{patch}"
    return text


def _member_model(member: dict, parent: str) -> str:
    for key in ("platform_str", "platform", "model"):
        v = member.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return parent


def is_ha(mode, slaves: list) -> bool:
    if slaves:
        return True
    if isinstance(mode, int):
        return mode not in (0,)
    if mode is None:
        return False
    return str(mode).strip().lower() not in _STANDALONE_HA


def physical_models(device: dict) -> tuple[bool, list[str]]:
    """Return (is_ha, model of each physical unit).

    A standalone device contributes its own model once.
    An HA cluster contributes every ha_slave entry (each with its own platform
    when FMG sent one) plus the managed device itself when its serial is not
    already in ha_slave. ha_slave on 7.x usually lists the primary and the
    secondaries; older payloads sometimes list secondaries only.
    """
    parent = device_model(device)
    raw = device.get("ha_slave")
    slaves = [s for s in raw if isinstance(s, dict)] if isinstance(raw, list) else []
    ha = is_ha(device.get("ha_mode"), slaves)
    if not ha:
        return False, [parent]
    models = []
    seen_sn = set()
    for member in slaves:
        models.append(_member_model(member, parent))
        sn = str(member.get("sn") or "").strip()
        if sn:
            seen_sn.add(sn)
    parent_sn = str(device.get("sn") or "").strip()
    if parent_sn and parent_sn not in seen_sn:
        models.append(parent)
    elif not models:
        models.append(parent)
    return True, models


def load_extender_prefixes() -> list[tuple[str, str]]:
    """Built-in serial prefixes, extended by FMG_EXTENDER_MODEL_MAP.

    File lines are `PREFIX MODEL` or `PREFIX=MODEL`. '#' starts a comment.
    Later entries override the same prefix. Longest prefix wins at match time.
    """
    mapping = {prefix: model for prefix, model in DEFAULT_EXTENDER_PREFIXES}
    path = env_str("FMG_EXTENDER_MODEL_MAP")
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                for raw in fh:
                    line = raw.split("#", 1)[0].strip()
                    if not line:
                        continue
                    if "=" in line:
                        prefix, model = line.split("=", 1)
                    else:
                        parts = line.split()
                        if len(parts) != 2:
                            log.warning("fmg extender model map: skipping %r", line)
                            continue
                        prefix, model = parts
                    prefix, model = prefix.strip().upper(), model.strip()
                    if prefix and model:
                        mapping[prefix] = model
        except OSError as e:
            log.warning("fmg extender model map %s unreadable: %s", path, e)
    return sorted(mapping.items(), key=lambda kv: len(kv[0]), reverse=True)


def match_prefix(value: str, prefixes: list[tuple[str, str]]) -> str:
    if not value:
        return ""
    up = value.upper()
    for prefix, model in prefixes:
        if up.startswith(prefix):
            return model
    return ""


def extender_serial(row: dict) -> str:
    """FortiOS stores the FortiExtender serial in `id` (string)."""
    for key in ("sn", "serial", "serial-number", "id"):
        v = row.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def extender_model(row: dict, serial: str, prefixes: list[tuple[str, str]]) -> str:
    for key in ("model", "platform_str", "ext-model", "ext_model"):
        v = row.get(key)
        if isinstance(v, str) and v.strip():
            return match_prefix(v.strip(), prefixes) or v.strip()
    mapped = match_prefix(serial, prefixes)
    if mapped:
        return mapped
    for key in ("ext-name", "ext_name", "name"):
        v = row.get(key)
        if isinstance(v, str) and v.strip():
            mapped = match_prefix(v.strip(), prefixes)
            if mapped:
                return mapped
    return "unknown"


def extender_status(row: dict) -> str:
    for key in ("conn-status", "conn_status", "modem-status", "status", "authorized"):
        v = row.get(key)
        if v is None or v == "":
            continue
        return str(v).strip()
    return "unknown"


def extender_name(row: dict, serial: str) -> str:
    for key in ("ext-name", "ext_name", "name"):
        v = row.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return serial or "unknown"


def extender_parent(row: dict, parent: str) -> str:
    if parent:
        return parent
    scope = row.get("_scope") or row.get("scope member") or row.get("scope")
    if isinstance(scope, list):
        for item in scope:
            if isinstance(item, dict):
                name = item.get("name") or item.get("device")
                if isinstance(name, str) and name.strip():
                    return name.strip()
    for key in ("device", "dev-name", "fortigate"):
        v = row.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return "unknown"


def looks_like_extender(row) -> bool:
    """True for a managed FortiExtender row, false for profile/template objects.

    ADOM object tables such as extender-profile share a nearby URL and return
    code 0 with rows that are not units. Those rows are ignored so the collector
    falls through to the per-device inventory.
    """
    if not isinstance(row, dict):
        return False
    serial = extender_serial(row)
    if serial.upper().startswith("FX"):
        return True
    for key in ("ext-name", "ext_name", "authorized", "device-id", "device_id"):
        if row.get(key) not in (None, ""):
            return True
    return False


def parse_extender(row: dict, adom: str, parent: str, prefixes: list[tuple[str, str]]) -> dict:
    serial = extender_serial(row)
    return {
        "adom": adom,
        "device": label(extender_parent(row, parent)),
        "extender": label(extender_name(row, serial)),
        "serial": label(serial, ""),
        "model": label(extender_model(row, serial, prefixes)),
        "status": label(extender_status(row)),
    }


def _as_rows(data) -> list:
    if data is None:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    return []


def rpc_get_kind(rpc: FortiRpc, url: str, **extra) -> tuple[list, str]:
    """GET a table. kind is ok, missing (unknown URL / no such object), or error."""
    try:
        data = rpc.get(url, **extra) if extra else rpc.get(url)
    except ApiError as e:
        msg = str(e).lower()
        if any(mark in msg for mark in _MISSING):
            log.debug("fmg get %s missing: %s", url, e)
            return [], "missing"
        if extra.get("fields"):
            retry = {k: v for k, v in extra.items() if k != "fields"}
            log.debug("fmg get %s with fields failed (%s); retrying without fields", url, e)
            return rpc_get_kind(rpc, url, **retry)
        log.warning("fmg get %s failed: %s", url, e)
        return [], "error"
    return _as_rows(data), "ok"


def rpc_get_list(rpc: FortiRpc, url: str, **extra) -> tuple[list, bool]:
    """GET a table. (rows, True) on success, including an empty table. ([], False) on error."""
    rows, kind = rpc_get_kind(rpc, url, **extra)
    return rows, kind == "ok"


def _scope_entries(row: dict) -> list[dict]:
    raw = None
    for key in ("scope member", "scope-member", "scope_member"):
        if key in row:
            raw = row.get(key)
            break
    if raw is None:
        return []
    if isinstance(raw, dict):
        raw = [raw]
    out = []
    if not isinstance(raw, list):
        return out
    for item in raw:
        if isinstance(item, str) and item.strip():
            out.append({"name": item.strip(), "status": ""})
        elif isinstance(item, dict):
            name = item.get("name") or item.get("device")
            if not name:
                continue
            status = ""
            for key in ("status", "install-status", "install_status", "state", "sync-status", "conf_status"):
                if item.get(key) not in (None, ""):
                    status = normalize_install_status(item.get(key))
                    break
            out.append({"name": str(name).strip(), "status": status})
    return out


def _named_rows(rows: list) -> tuple[list[tuple[str, dict]], list[str]]:
    """(name, scope entry) pairs, and template/package names that did not include a scope field."""
    found = []
    missing_scope = []
    for row in rows:
        if not isinstance(row, dict) or not row.get("name"):
            continue
        name = str(row["name"])
        if any(key in row for key in ("scope member", "scope-member", "scope_member")):
            for entry in _scope_entries(row):
                found.append((name, entry))
        else:
            missing_scope.append(name)
    return found, missing_scope


def member_interface(member: dict) -> str:
    value = member.get("interface")
    if isinstance(value, dict):
        return str(value.get("name") or "").strip()
    if isinstance(value, list):
        return str(value[0]).strip() if value else ""
    return str(value or "").strip()


def fetch_sdwan_members(rpc: FortiRpc, device: str) -> tuple[list, str]:
    """Return (member rows, ok|absent|error). Both URLs missing means the device has no SD-WAN table."""
    if not device or "/" in device:
        return [], "error"
    saw_error = False
    for tmpl in SDWAN_MEMBER_URLS:
        rows, kind = rpc_get_kind(
            rpc, tmpl.format(device=device), fields=["interface", "zone", "comment"]
        )
        if kind == "ok":
            return [r for r in rows if isinstance(r, dict)], "ok"
        if kind == "error":
            saw_error = True
    return [], "error" if saw_error else "absent"


def parse_sdwan_health(payload) -> list[dict]:
    """FortiGate monitor virtual-wan/health-check body -> interface status rows.

    Each row is {interface, status: up|down, sla_met: True|False|None}.
    Read-only. Unknown shapes return an empty list.
    """
    found = []

    def walk(node, key_name=""):
        if isinstance(node, list):
            for item in node:
                walk(item, key_name)
            return
        if not isinstance(node, dict):
            return
        status = node.get("status")
        if isinstance(status, str) and key_name and status.lower() in ("up", "down", "error", "dead", "alive"):
            sla = node.get("sla_targets_met", node.get("sla_targets"))
            met = None
            if isinstance(sla, list) and sla:
                flags = []
                for item in sla:
                    if isinstance(item, bool):
                        flags.append(item)
                    elif isinstance(item, (int, float)) or (isinstance(item, str) and item.strip().lstrip("-").isdigit()):
                        flags.append(int(item) == 1)
                if flags:
                    met = all(flags)
            found.append({
                "interface": key_name,
                "status": "down" if status.lower() in ("down", "error", "dead") else "up",
                "sla_met": met,
            })
            return
        for key, value in node.items():
            if key in ("status", "http_status", "serial", "version", "action"):
                continue
            if isinstance(value, (dict, list)):
                walk(value, str(key))

    walk(payload)
    return found


def fetch_sdwan_health(rpc: FortiRpc, device: str) -> list[dict]:
    """Read-only proxy get of the FortiGate SD-WAN health-check monitor API."""
    if not device or "/" in device:
        return []
    result = rpc.call(
        "exec",
        "/sys/proxy/json",
        data={
            "action": "get",
            "resource": "/api/v2/monitor/virtual-wan/health-check",
            "target": [f"device/{device}"],
        },
    )
    data = result.get("data") if isinstance(result, dict) else None
    return parse_sdwan_health(data if data is not None else result)


def fetch_interface_vendors(rpc: FortiRpc, device: str) -> dict[str, str]:
    """interface name -> description text. Alias is not the vendor source.

    An interface with an empty description is stored as "" so the caller can
    label it unknown (or Fortigate LTE for a FortiExtender).
    """
    for tmpl in INTERFACE_URLS:
        rows, kind = rpc_get_kind(
            rpc, tmpl.format(device=device), fields=["name", "alias", "description"]
        )
        if kind != "ok":
            continue
        vendors = {}
        for row in rows:
            if not isinstance(row, dict) or not row.get("name"):
                continue
            desc = row.get("description")
            text = desc.strip() if isinstance(desc, str) else ""
            vendors[str(row["name"]).strip()] = text
        if vendors:
            return vendors
    return {}


def fetch_wanprof(rpc: FortiRpc, adom: str) -> tuple[list[tuple[str, dict]], str]:
    url = f"/pm/wanprof/adom/{adom}"
    rows, kind = rpc_get_kind(rpc, url, option=["scope member"])
    if kind != "ok":
        rows, kind = rpc_get_kind(rpc, url, option="scope member")
    if kind != "ok":
        return [], kind
    found, missing = _named_rows(rows)
    for name in missing:
        one, one_kind = rpc_get_kind(rpc, f"{url}/{name}", option=["scope member"])
        if one_kind != "ok":
            continue
        for row in one:
            if isinstance(row, dict):
                row = dict(row)
                row.setdefault("name", name)
                for entry in _scope_entries(row):
                    found.append((name, entry))
    return found, "ok"


def fetch_packages(rpc: FortiRpc, adom: str) -> tuple[list[dict], str]:
    """Policy package install status, one ADOM-wide get when the table exists."""
    url = f"/pm/pkg/adom/{adom}"
    rows, kind = rpc_get_kind(rpc, url, option=["scope member"])
    if kind != "ok":
        rows, kind = rpc_get_kind(rpc, f"/pm/config/adom/{adom}/_package/status")
        if kind != "ok":
            return [], kind
        return _package_status_rows(rows, ""), "ok"
    found, _missing = _named_rows(rows)
    parsed = []
    for package, entry in found:
        parsed.append({"package": package, "device": entry["name"], "status": entry["status"] or "unknown"})
    if parsed:
        return parsed, "ok"
    srows, skind = rpc_get_kind(rpc, f"/pm/config/adom/{adom}/_package/status")
    if skind == "ok":
        return _package_status_rows(srows, ""), "ok"
    return [], "ok"


def _package_status_rows(rows: list, default_package: str) -> list[dict]:
    out = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        device = row.get("name") or row.get("device") or row.get("dev")
        package = row.get("package") or row.get("pkg") or default_package or "unknown"
        status = ""
        for key in ("status", "install-status", "install_status", "state"):
            if row.get(key) not in (None, ""):
                status = normalize_install_status(row.get(key)) or "unknown"
                break
        if device:
            out.append({"package": str(package), "device": str(device), "status": status or "unknown"})
    return out


def fetch_device_extenders(rpc: FortiRpc, device: str) -> tuple[list, bool]:
    """Per-FortiGate extender table. 7.2+ path first; older name only if that URL errors."""
    if not device or "/" in device:
        log.warning("fmg extender skip unusable device name %r", device)
        return [], False
    for tmpl in DEVICE_EXTENDER_URLS:
        rows, ok = rpc_get_list(rpc, tmpl.format(device=device))
        if ok:
            return [r for r in rows if isinstance(r, dict)], True
    return [], False


def fetch_adom_extenders(rpc: FortiRpc, adom: str) -> tuple[list, bool]:
    """First ADOM-wide candidate that returns extender-shaped rows.

    The bool is True when a candidate URL responded (even with an empty or
    profile-shaped table). Callers still query each FortiGate unless rows
    were returned.
    """
    if not adom or "/" in adom:
        return [], False
    saw_ok = False
    for tmpl in ADOM_EXTENDER_URLS:
        rows, ok = rpc_get_list(rpc, tmpl.format(adom=adom))
        if not ok:
            continue
        saw_ok = True
        usable = [r for r in rows if looks_like_extender(r)]
        if usable:
            return usable, True
    return [], saw_ok


class FortiManagerCollector(Collector):
    name = "fortimanager"
    prefix = "FMG"
    default_interval = 300

    def __init__(self, shared: dict):
        super().__init__(shared)
        # Basic device status can be polled down to 60s. Availability events are only that precise.
        self.interval = max(60, env_int(f"{self.prefix}_INTERVAL", self.default_interval))
        self._detail_at = 0.0
        self._ext_rows: list[dict] = []
        self._ext_ok = 1
        self._sdwan_devices: list[dict] = []
        self._sdwan_templates: list[dict] = []
        self._sdwan_packages: list[dict] = []
        self._sdwan_tmpl_ok = 1
        self._sdwan_mem_ok = 1
        self._sdwan_pkg_ok = 1

    def collect(self) -> list:
        url = env_str("FMG_URL")
        token = env_str("FMG_API_TOKEN")
        if not url:
            require("FMG", "URL")
        user, pw = env_str("FMG_USERNAME"), env_str("FMG_PASSWORD")
        if not token and not (user and pw):
            require("FMG", "USERNAME", "PASSWORD")
        client = Client(
            url,
            verify=env_verify("FMG_VERIFY_SSL", False),
            timeout=env_int("EXPORTER_HTTP_TIMEOUT", 20),
            headers={"Content-Type": "application/json"},
        )
        extenders_on = env_bool("FMG_EXTENDERS_ENABLED", True)
        sdwan_on = env_bool("FMG_SDWAN_ENABLED", True)
        fams = []
        with FortiRpc(client, user, pw, token) as rpc:
            info = gauge("fmg_system_info", "FortiManager system info", ["version", "hostname", "serial"])
            try:
                st = rpc.get("/sys/status") or {}
                info.add_metric([label(st.get("Version")), label(st.get("Hostname")), label(st.get("Serial Number"))], 1)
            except ApiError as e:
                log.warning("fmg /sys/status failed: %s", e)
            fams.append(info)

            adoms = rpc.get("/dvmdb/adom", fields=["name", "state"]) or []
            discovered = [a.get("name") for a in adoms if isinstance(a, dict) and a.get("name")]
            names = select_adoms(discovered)
            adom_total = gauge("fmg_adoms_total", "ADOMs monitored")
            adom_total.add_metric([], len(names))
            fams.append(adom_total)

            per_adom = gauge("fmg_adom_devices", "Managed devices per ADOM", ["adom"])
            summary = gauge("fmg_devices", "Managed devices by connection and config-sync status", ["adom", "conn_status", "conf_status"])
            conn = gauge("fmg_device_connected", "1 if device connection status is up", ["adom", "device", "ip", "serial", "sap_code"])
            sync = gauge("fmg_device_config_in_sync", "1 if device config status is in sync", ["adom", "device", "ip", "serial"])
            modified = gauge("fmg_device_db_modified", "1 if the FMG device DB has unsynced local modifications", ["adom", "device"])
            insync_g = gauge("fmg_adom_devices_insync", "Managed devices whose conf_status is insync", ["adom"])
            up_info = gauge(
                "fmg_device_up_info",
                "1 if the managed device connection status is up",
                ["adom", "device", "sap_code", "model"],
            )
            sync_status = gauge(
                "fmg_device_sync_status",
                "Managed device connection, config-sync, and device-DB status",
                ["adom", "device", "model", "conn_status", "conf_status", "db_status", "raw_conf", "sap_code"],
            )
            sync_counts_g = gauge(
                "fmg_sync_status_devices",
                "Managed devices by connection, config-sync, and device-DB status",
                ["adom", "conn_status", "conf_status", "db_status"],
            )
            adom_ok = gauge("fmg_adom_query_success", "1 if the per-ADOM device query worked", ["adom"])
            by_model = gauge(
                "fmg_devices_by_model",
                "Managed device records per model (an HA cluster counts as one)",
                ["adom", "model"],
            )
            ha_by_model = gauge(
                "fmg_ha_members_by_model",
                "HA cluster members per model (primary plus each secondary)",
                ["adom", "model"],
            )
            units_by_model = gauge(
                "fmg_units_by_model",
                "Physical units per model (standalone devices plus every HA member)",
                ["adom", "model"],
            )
            dev_info = gauge(
                "fmg_device_info",
                "Managed device identity. serial is the dvmdb sn field. model is platform_str (the platform).",
                ["adom", "device", "serial", "model", "os_ver", "sap_code"],
            )
            devices_by_adom: dict[str, list[str]] = {}
            failed_adoms: set[str] = set()
            model_counts: Counter = Counter()
            ha_counts: Counter = Counter()
            unit_counts: Counter = Counter()
            sync_counts: Counter = Counter()
            device_state: list[dict] = []
            for adom in names:
                try:
                    devs = rpc.get(f"/dvmdb/adom/{adom}/device", fields=DEVICE_FIELDS) or []
                except ApiError as e:
                    log.warning("fmg adom %s devices failed: %s", adom, e)
                    adom_ok.add_metric([adom], 0)
                    failed_adoms.add(adom)
                    devices_by_adom[adom] = []
                    continue
                adom_ok.add_metric([adom], 1)
                counts = Counter()
                seen = set()
                dev_names = []
                insync_n = 0
                for d in devs:
                    if not isinstance(d, dict):
                        continue
                    cs, fs = decode(d.get("conn_status"), CONN), decode(d.get("conf_status"), CONF)
                    counts[(cs, fs)] += 1
                    dev = label(d.get("name"))
                    key = (dev, label(d.get("sn"), ""))
                    if key in seen:
                        continue
                    seen.add(key)
                    sap = sap_code(d.get("name"))
                    model = device_model(d)
                    conf_h, raw_conf = status_text(d.get("conf_status"), CONF)
                    db_h, _db_raw = status_text(d.get("db_status"), DB_SYNC, {"modified": "mod"})
                    conn.add_metric([adom, dev, label(d.get("ip")), label(d.get("sn"), ""), sap], 1 if cs == "up" else 0)
                    sync.add_metric([adom, dev, label(d.get("ip")), label(d.get("sn"), "")], 1 if fs == "insync" else 0)
                    modified.add_metric([adom, dev], 1 if decode(d.get("db_status"), DB) == "modified" else 0)
                    up_info.add_metric([adom, dev, sap, label(model)], 1 if cs == "up" else 0)
                    sync_status.add_metric([adom, dev, label(model), cs, conf_h, db_h, raw_conf, sap], 1)
                    sync_counts[(adom, cs, conf_h, db_h)] += 1
                    if conf_h == "insync":
                        insync_n += 1
                    model_counts[(adom, model)] += 1
                    ha, members = physical_models(d)
                    for member_model in members:
                        unit_counts[(adom, member_model)] += 1
                        if ha:
                            ha_counts[(adom, member_model)] += 1
                    dev_info.add_metric(
                        [adom, dev, label(d.get("sn"), ""), label(model), label(version_label(d)), sap], 1
                    )
                    raw_name = str(d.get("name") or "")
                    if raw_name and "/" not in raw_name:
                        dev_names.append(raw_name)
                        device_state.append({
                            "adom": adom, "name": raw_name, "model": model, "sap": sap,
                            "conf": conf_h, "db": db_h,
                            "up": cs == "up", "secondary": is_ha_secondary(d),
                        })
                devices_by_adom[adom] = dev_names
                insync_g.add_metric([adom], insync_n)
                per_adom.add_metric([adom], len(devs))
                for (cs, fs), n in sorted(counts.items()):
                    summary.add_metric([adom, cs, fs], n)
            for (adom, model), n in sorted(model_counts.items()):
                by_model.add_metric([adom, model], n)
            for (adom, model), n in sorted(ha_counts.items()):
                ha_by_model.add_metric([adom, model], n)
            for (adom, model), n in sorted(unit_counts.items()):
                units_by_model.add_metric([adom, model], n)
            for (adom, cs, conf_h, db_h), n in sorted(sync_counts.items()):
                sync_counts_g.add_metric([adom, cs, conf_h, db_h], n)
            fams.extend([
                per_adom, insync_g, summary, conn, sync, modified, up_info, sync_status, sync_counts_g,
                adom_ok, by_model, ha_by_model, units_by_model, dev_info,
            ])
            try:
                get_store(self.shared).observe_sites(
                    [
                        {
                            "device": item["name"], "adom": item["adom"],
                            "up": item.get("up"), "secondary": item.get("secondary"),
                        }
                        for item in device_state
                    ],
                    time.time(),
                )
            except Exception as e:  # noqa: BLE001 - availability must not drop device metrics
                log.warning("fmg site availability observe failed: %s", e)

            if (extenders_on or sdwan_on) and self._detail_due():
                try:
                    detail = self._refresh_detail(rpc, devices_by_adom, failed_adoms, device_state, extenders_on, sdwan_on)
                    self._detail_at = time.monotonic()
                    if extenders_on:
                        self._ext_rows = detail["ext_rows"]
                        self._ext_ok = detail["ext_ok"]
                    if sdwan_on:
                        self._sdwan_devices = detail["devices"]
                        self._sdwan_templates = detail["templates"]
                        self._sdwan_packages = detail["packages"]
                        self._sdwan_tmpl_ok = detail["tmpl_ok"]
                        self._sdwan_mem_ok = detail["mem_ok"]
                        self._sdwan_pkg_ok = detail["pkg_ok"]
                except Exception as e:  # noqa: BLE001 - detail errors must not drop device metrics
                    log.warning("fmg device detail refresh failed: %s", e)
                    if extenders_on:
                        self._ext_ok = 0
                    if sdwan_on:
                        self._sdwan_tmpl_ok = 0
                        self._sdwan_mem_ok = 0
                        self._sdwan_pkg_ok = 0
        fams.extend(self._detail_families(extenders_on, sdwan_on))
        if self._sdwan_devices or self._ext_rows:
            try:
                links = []
                for row in self._sdwan_devices:
                    for link_row in row.get("link_rows") or []:
                        links.append({
                            "adom": link_row.get("adom") or row.get("adom"),
                            "device": link_row.get("device") or row.get("device"),
                            "line": link_row.get("link"),
                            "interface": link_row.get("interface"),
                            "description": link_row.get("description") or "",
                            "vendor": link_row.get("vendor") or "",
                            "sap_code": link_row.get("sap_code") or row.get("sap_code") or "",
                        })
                extenders = [
                    {"adom": row["adom"], "device": row["device"], "name": row["extender"]}
                    for row in self._ext_rows
                ]
                broadband, lte = broadband_lte()
                get_store(self.shared).set_inventory(
                    links, extenders, load_sdwan_spec(), time.time(), broadband, lte,
                )
            except Exception as e:  # noqa: BLE001
                log.warning("fmg link inventory store failed: %s", e)
        return fams

    def _detail_due(self) -> bool:
        return self._detail_at == 0.0 or (time.monotonic() - self._detail_at) >= detail_interval()

    def _refresh_detail(self, rpc, devices_by_adom, failed_adoms, device_state, extenders_on, sdwan_on) -> dict:
        prefixes = load_extender_prefixes()
        spec = load_sdwan_spec() if sdwan_on else None
        ext_rows: list[dict] = []
        ext_ok = 1
        ext_pending: set[tuple[str, str]] = set()
        adom_wide: list[str] = []
        if extenders_on:
            for adom, devs in devices_by_adom.items():
                found, _saw = fetch_adom_extenders(rpc, adom)
                if found:
                    adom_wide.append(adom)
                    for item in found:
                        ext_rows.append(parse_extender(item, adom, "", prefixes))
                    continue
                if adom in failed_adoms:
                    ext_ok = 0
                    log.warning("fmg extenders: adom %s device list failed and no ADOM-wide extender table", adom)
                    continue
                for dev in devs:
                    ext_pending.add((adom, dev))

        templates: list[dict] = []
        packages: list[dict] = []
        tmpl_ok = 1
        pkg_ok = 1
        assigned: dict[tuple[str, str], list[tuple[str, str]]] = {}
        if sdwan_on:
            by_name = {(d["adom"], d["name"]): d for d in device_state}
            for adom in devices_by_adom:
                found, kind = fetch_wanprof(rpc, adom)
                if kind != "ok":
                    tmpl_ok = 0
                    log.warning("fmg sdwan templates: adom %s query failed", adom)
                else:
                    for template, entry in found:
                        dev = by_name.get((adom, entry["name"]))
                        explicit = entry["status"]
                        if explicit:
                            status = explicit
                        elif dev:
                            status = derive_template_status(dev["conf"], dev["db"])
                        else:
                            status = "pending"
                        templates.append({
                            "adom": adom, "device": label(entry["name"]), "template": label(template), "status": label(status),
                        })
                        assigned.setdefault((adom, entry["name"]), []).append((template, status))
                pkgs, pkind = fetch_packages(rpc, adom)
                if pkind != "ok":
                    pkg_ok = 0
                    log.warning("fmg packages: adom %s query failed", adom)
                else:
                    for item in pkgs:
                        packages.append({
                            "adom": adom,
                            "device": label(item["device"]),
                            "package": label(item["package"]),
                            "status": label(item["status"] or "unknown"),
                        })

        sdwan_pending = set()
        if sdwan_on:
            for adom, devs in devices_by_adom.items():
                if adom in failed_adoms:
                    continue
                for dev in devs:
                    sdwan_pending.add((adom, dev))

        pending = ext_pending | sdwan_pending
        mem_fail = 0
        member_rows: dict[tuple[str, str], tuple[list, str, dict]] = {}
        if pending:
            state_by = {(d["adom"], d["name"]): d for d in device_state}

            def one(adom, dev):
                return fetch_one_device(
                    rpc, dev, (adom, dev) in ext_pending, (adom, dev) in sdwan_pending
                )

            with ThreadPoolExecutor(max_workers=detail_workers()) as pool:
                futures = {pool.submit(one, adom, dev): (adom, dev) for adom, dev in pending}
                for fut in as_completed(futures):
                    adom, dev = futures[fut]
                    try:
                        ext_part, ext_part_ok, members, mem_state, vendors = fut.result()
                    except Exception as e:  # noqa: BLE001
                        log.warning("fmg device detail %s/%s failed: %s", adom, dev, e)
                        if (adom, dev) in ext_pending:
                            ext_ok = 0
                        if (adom, dev) in sdwan_pending:
                            mem_fail += 1
                        continue
                    if (adom, dev) in ext_pending:
                        if ext_part_ok:
                            for item in ext_part:
                                ext_rows.append(parse_extender(item, adom, dev, prefixes))
                        else:
                            ext_ok = 0
                            log.warning("fmg extenders: %s/%s query failed", adom, dev)
                    if (adom, dev) in sdwan_pending:
                        if mem_state == "error":
                            mem_fail += 1
                            log.warning("fmg sdwan members: %s/%s query failed", adom, dev)
                        else:
                            member_rows[(adom, dev)] = (members, mem_state, vendors)

        devices_out = []
        if sdwan_on and spec is not None:
            state_by = {(d["adom"], d["name"]): d for d in device_state}
            for (adom, dev), (members, mem_state, vendors) in member_rows.items():
                if mem_state != "ok":
                    continue
                meta = state_by.get((adom, dev), {})
                model = meta.get("model", "unknown")
                sap = meta.get("sap", sap_code(dev))
                templates_for = [name for name, _status in assigned.get((adom, dev), [])]
                detected = []
                link_rows = []
                for member in members:
                    link = link_for_member(member, spec)
                    iface = member_interface(member)
                    if link and link not in detected:
                        detected.append(link)
                    if not link:
                        continue
                    desc = vendors.get(iface, "")
                    if iface and not desc:
                        for key, value in vendors.items():
                            if key.lower() == iface.lower():
                                desc = value
                                break
                    vendor = report_vendor(desc, iface, link, spec)
                    link_rows.append({
                        "adom": adom, "device": label(dev), "sap_code": sap, "link": link,
                        "interface": label(iface, ""), "description": desc,
                        "vendor": label(vendor, "unknown"),
                    })
                link_set = set(detected)
                links = format_links(link_set)
                pattern = pattern_name(model, link_set, templates_for, spec)
                devices_out.append({
                    "adom": adom, "device": label(dev), "model": label(model), "sap_code": sap,
                    "links": links, "pattern": pattern, "link_rows": link_rows,
                })
        if mem_fail:
            mem_ok = 0
        else:
            mem_ok = 1
        if sdwan_on and env_bool("FMG_SDWAN_HEALTH_ENABLED", False) and spec is not None:
            self._store_health(rpc, devices_out, spec)
        log.info(
            "fmg detail: extenders %d (adom-wide %s); sdwan devices %d; template failures=%s member failures=%d",
            len(ext_rows), ",".join(adom_wide) if adom_wide else "(none)", len(devices_out), tmpl_ok == 0, mem_fail,
        )
        return {
            "ext_rows": ext_rows, "ext_ok": ext_ok, "devices": devices_out,
            "templates": templates, "packages": packages,
            "tmpl_ok": tmpl_ok, "mem_ok": mem_ok, "pkg_ok": pkg_ok,
        }

    def _store_health(self, rpc, devices_out, spec) -> None:
        """Optional read-only FortiGate health-check. Off unless FMG_SDWAN_HEALTH_ENABLED=true."""
        names = []
        for row in devices_out:
            dev = row.get("device")
            if dev:
                names.append((row.get("adom") or "", dev))
        if not names:
            return
        workers = max(1, env_int("FMG_SDWAN_HEALTH_WORKERS", detail_workers()))
        broadband, lte = broadband_lte()
        store = get_store(self.shared)

        def one(adom, dev):
            return adom, dev, fetch_sdwan_health(rpc, dev)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(one, adom, dev): (adom, dev) for adom, dev in names}
            for fut in as_completed(futures):
                adom, dev = futures[fut]
                try:
                    adom, dev, samples = fut.result()
                except Exception as e:  # noqa: BLE001
                    log.warning("fmg sdwan health %s/%s failed: %s", adom, dev, e)
                    continue
                try:
                    store.observe_health(dev, adom, samples, spec, time.time(), broadband, lte)
                except Exception as e:  # noqa: BLE001
                    log.warning("fmg sdwan health store %s/%s failed: %s", adom, dev, e)

    def _detail_families(self, extenders_on: bool, sdwan_on: bool) -> list:
        fams = []
        qok = gauge("fmg_query_success", "1 if the FortiManager sub-query worked", ["query"])
        used = False
        if extenders_on:
            by_model = gauge("fmg_extenders_by_model", "Managed FortiExtenders per model", ["adom", "model"])
            info = gauge(
                "fmg_extender_info", "Managed FortiExtender identity",
                ["adom", "device", "extender", "serial", "model", "status"],
            )
            counts: Counter = Counter()
            seen = set()
            for row in self._ext_rows:
                counts[(row["adom"], row["model"])] += 1
                key = (row["adom"], row["device"], row["extender"], row["serial"], row["model"], row["status"])
                if key in seen:
                    continue
                seen.add(key)
                info.add_metric([row["adom"], row["device"], row["extender"], row["serial"], row["model"], row["status"]], 1)
            for (adom, model), n in sorted(counts.items()):
                by_model.add_metric([adom, model], n)
            qok.add_metric(["extenders"], self._ext_ok)
            fams.extend([by_model, info])
            used = True
        if sdwan_on:
            pattern_g = gauge(
                "fmg_device_sdwan_pattern",
                "SD-WAN pattern label for a device (unclassified when no pattern matches)",
                ["adom", "device", "model", "pattern", "links"],
            )
            pattern_counts: Counter = Counter()
            combo_counts: Counter = Counter()
            combo_links: dict[tuple, set] = {}
            link_g = gauge(
                "fmg_device_sdwan_link",
                "SD-WAN member link. vendor is the interface description, mapped through sdwan_patterns vendor_rules",
                ["adom", "device", "sap_code", "link", "interface", "vendor"],
            )
            tmpl_g = gauge("fmg_device_sdwan_template", "SD-WAN template assignment", ["adom", "device", "template"])
            tmpl_status_g = gauge(
                "fmg_device_sdwan_template_status",
                "SD-WAN template install/sync status for a device",
                ["adom", "device", "template", "status"],
            )
            pkg_g = gauge(
                "fmg_device_package_status",
                "Policy package install status for a device",
                ["adom", "device", "package", "status"],
            )
            tmpl_counts: Counter = Counter()
            tmpl_status_counts: Counter = Counter()
            seen_link = set()
            seen_tmpl = set()
            seen_status = set()
            seen_pkg = set()
            for row in self._sdwan_devices:
                pattern_g.add_metric([row["adom"], row["device"], row["model"], row["pattern"], row["links"] or ""], 1)
                pattern_counts[(row["adom"], row["pattern"], row["model"])] += 1
                combo_counts[(row["adom"], row["model"], row["links"] or "")] += 1
                combo_links.setdefault((row["adom"], row["model"], row["links"] or ""), set())
                for link_row in row["link_rows"]:
                    combo_links[(row["adom"], row["model"], row["links"] or "")].add(link_row["link"])
                    key = (
                        link_row["adom"], link_row["device"], link_row["sap_code"], link_row["link"],
                        link_row["interface"], link_row["vendor"],
                    )
                    if key in seen_link:
                        continue
                    seen_link.add(key)
                    link_g.add_metric(list(key), 1)
            layout_counts: Counter = Counter()
            names = load_pattern_names()
            spec = load_sdwan_spec()
            for row in self._sdwan_devices:
                link_set = {part for part in (row.get("links") or "").split(",") if part}
                named = layout_label(row.get("model") or "", link_set, spec, names)
                layout_counts[(row["adom"], named, row["model"], row.get("links") or "")] += 1
            layout_g = gauge(
                "fmg_sdwan_layout_devices",
                "Devices by SD-WAN pattern size (config/sdwan_pattern_names.yaml, else the raw link set)",
                ["adom", "pattern", "model", "links"],
            )
            for (adom, pattern, model, links), n in sorted(layout_counts.items()):
                layout_g.add_metric([adom, pattern, model, links], n)
            combo_g = gauge(
                "fmg_sdwan_link_combo_devices",
                "Devices with this detected SD-WAN link combination",
                ["adom", "model", "links"],
            )
            combo_link_g = gauge(
                "fmg_sdwan_link_combo_link",
                "1 when a detected link combination includes this link",
                ["adom", "model", "links", "link"],
            )
            pattern_n = gauge(
                "fmg_sdwan_pattern_devices",
                "Devices per optional SD-WAN pattern label",
                ["adom", "pattern", "model"],
            )
            for (adom, model, links), n in sorted(combo_counts.items()):
                combo_g.add_metric([adom, model, links], n)
                for link in sorted(combo_links.get((adom, model, links), ())):
                    combo_link_g.add_metric([adom, model, links, link], 1)
            for (adom, pattern, model), n in sorted(pattern_counts.items()):
                pattern_n.add_metric([adom, pattern, model], n)
            for row in self._sdwan_templates:
                key = (row["adom"], row["device"], row["template"])
                if key not in seen_tmpl:
                    seen_tmpl.add(key)
                    tmpl_g.add_metric([row["adom"], row["device"], row["template"]], 1)
                    tmpl_counts[(row["adom"], row["template"])] += 1
                skey = (row["adom"], row["device"], row["template"], row["status"])
                if skey not in seen_status:
                    seen_status.add(skey)
                    tmpl_status_g.add_metric([row["adom"], row["device"], row["template"], row["status"]], 1)
                    tmpl_status_counts[(row["adom"], row["template"], row["status"])] += 1
            tmpl_n = gauge("fmg_sdwan_template_devices", "Devices assigned to an SD-WAN template", ["adom", "template"])
            tmpl_status_n = gauge(
                "fmg_sdwan_template_status_devices",
                "Devices by SD-WAN template and install/sync status",
                ["adom", "template", "status"],
            )
            for (adom, template), n in sorted(tmpl_counts.items()):
                tmpl_n.add_metric([adom, template], n)
            for (adom, template, status), n in sorted(tmpl_status_counts.items()):
                tmpl_status_n.add_metric([adom, template, status], n)
            for row in self._sdwan_packages:
                key = (row["adom"], row["device"], row["package"], row["status"])
                if key in seen_pkg:
                    continue
                seen_pkg.add(key)
                pkg_g.add_metric([row["adom"], row["device"], row["package"], row["status"]], 1)
            qok.add_metric(["sdwan_templates"], self._sdwan_tmpl_ok)
            qok.add_metric(["sdwan_members"], self._sdwan_mem_ok)
            qok.add_metric(["packages"], self._sdwan_pkg_ok)
            fams.extend([
                pattern_g, pattern_n, layout_g, combo_g, combo_link_g, link_g, tmpl_g, tmpl_n, tmpl_status_g, tmpl_status_n, pkg_g,
            ])
            used = True
        if used:
            fams.append(qok)
        return fams


def fetch_one_device(rpc, device, want_ext, want_sdwan):
    ext_rows, ext_ok = ([], True)
    members, mem_state, vendors = [], "absent", {}
    if want_ext:
        ext_rows, ext_ok = fetch_device_extenders(rpc, device)
    if want_sdwan:
        members, mem_state = fetch_sdwan_members(rpc, device)
        if mem_state == "ok" and members:
            try:
                vendors = fetch_interface_vendors(rpc, device)
            except Exception as e:  # noqa: BLE001
                log.warning("fmg interfaces %s failed: %s", device, e)
    return ext_rows, ext_ok, members, mem_state, vendors
