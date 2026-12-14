"""WLC targets from NetBox, plus an optional YAML override list.

Read-only GET /api/dcim/devices/?role=<WLC_ROLE>&status=active. The device
name is the hostname label. primary_ip4 is the SNMP target, with the prefix
removed. DNS inside Docker has failed before, so an address without an IP is
not polled unless config/wlc_targets.yaml supplies one.
"""
from __future__ import annotations

import logging
import os
from urllib.parse import quote

from .config import env_str
from .http import ApiError

log = logging.getLogger(__name__)


def host_from_address(value) -> str:
    """'10.1.2.3/24' or a NetBox IP object -> '10.1.2.3'."""
    if isinstance(value, dict):
        value = value.get("address") or value.get("display") or ""
    text = str(value or "").strip()
    if not text:
        return ""
    return text.split("/", 1)[0].strip()


def _active(row: dict) -> bool:
    status = row.get("status")
    if isinstance(status, dict):
        value = str(status.get("value") or status.get("label") or "").lower()
        return not value or value == "active"
    if isinstance(status, str) and status.lower() not in ("", "active"):
        return False
    return True


def wlc_from_netbox(row: dict) -> dict | None:
    """One device object -> {name, ip}. ip is empty when primary_ip4 is missing."""
    if not isinstance(row, dict) or not _active(row):
        return None
    name = str(row.get("name") or "").strip()
    if not name:
        return None
    return {"name": name, "ip": host_from_address(row.get("primary_ip4"))}


def _http_status(exc: BaseException) -> int | None:
    code = getattr(exc, "status_code", None)
    if isinstance(code, int):
        return code
    text = str(exc)
    if text.startswith("HTTP ") and len(text) >= 8 and text[5:8].isdigit():
        try:
            return int(text[5:8])
        except ValueError:
            return None
    return None


def fetch_wlc_targets(get_json, role: str, site: str = "", tenant: str = "") -> list[dict]:
    """Paginate the role. HTTP 400 is logged and returns no devices. Other errors raise.

    get_json(path) -> response object, same contract as the NetBox switch collector.
    """
    role = (role or "wireless-controller").strip() or "wireless-controller"
    params = ["status=active", "limit=200", f"role={quote(role)}"]
    if site:
        params.append(f"site={quote(site)}")
    if tenant:
        params.append(f"tenant={quote(tenant)}")
    path = "/api/dcim/devices/?" + "&".join(params)
    devices = []
    seen = set()
    while path:
        try:
            body = get_json(path)
        except ApiError as exc:
            if _http_status(exc) == 400:
                log.warning("netbox role %s returned HTTP 400, skipping: %s", role, exc)
                return []
            raise
        if not isinstance(body, dict):
            break
        for row in body.get("results") or []:
            parsed = wlc_from_netbox(row)
            if not parsed or parsed["name"] in seen:
                continue
            seen.add(parsed["name"])
            devices.append(parsed)
        nxt = body.get("next")
        path = nxt if isinstance(nxt, str) and nxt else ""
    return devices


def resolve_wlc_targets_path() -> str:
    explicit = env_str("WLC_TARGETS_FILE")
    if explicit:
        return explicit
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "config", "wlc_targets.yaml"))
    for path in ("/config/wlc_targets.yaml", repo, "config/wlc_targets.yaml"):
        if os.path.isfile(path):
            return path
    return ""


def load_wlc_target_file(path: str = "") -> list[dict]:
    """YAML list of {name, ip}. A missing file is an empty list, not an error."""
    path = path or resolve_wlc_targets_path()
    if not path or not os.path.isfile(path):
        return []
    try:
        import yaml
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    except (OSError, Exception) as exc:  # noqa: BLE001
        log.warning("wlc targets %s unreadable: %s", path, exc)
        return []
    rows = raw.get("targets") if isinstance(raw, dict) else raw
    if rows is None:
        return []
    if not isinstance(rows, list):
        log.warning("wlc targets %s: targets is not a list", path)
        return []
    out = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        ip = host_from_address(item.get("ip") or item.get("address") or "")
        if not name or not ip:
            log.warning("wlc targets skipped an entry with no name or ip")
            continue
        out.append({"name": name, "ip": ip})
    return out


def merge_targets(netbox: list[dict], extra: list[dict]) -> list[dict]:
    """YAML replaces the IP of the same name and appends names NetBox did not return.

    Devices that still have no IP are dropped.
    """
    out: list[dict] = []
    index: dict[str, int] = {}
    for row in netbox or []:
        name = str(row.get("name") or "").strip()
        if not name or name in index:
            continue
        index[name] = len(out)
        out.append({"name": name, "ip": host_from_address(row.get("ip") or "")})
    for row in extra or []:
        name = str(row.get("name") or "").strip()
        ip = host_from_address(row.get("ip") or "")
        if not name or not ip:
            continue
        if name in index:
            out[index[name]]["ip"] = ip
        else:
            index[name] = len(out)
            out.append({"name": name, "ip": ip})
    return [row for row in out if row.get("ip")]
