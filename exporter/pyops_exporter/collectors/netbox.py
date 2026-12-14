"""NetBox switch inventory. Read-only GET /api/dcim/devices/."""
from __future__ import annotations

import logging
import time
from collections import Counter
from typing import Callable, Optional

from ..base import Collector
from ..config import env_bool, env_int, env_list, env_str, env_verify, require
from ..http import ApiError, Client
from ..lifecycle import announced_sale_pids, has_announced_sale, load_lifecycle
from ..monthstate import get_store
from ..util import gauge, label

log = logging.getLogger(__name__)

# Device-role slugs that exist for switches. "switch" is not a NetBox role.
DEFAULT_SWITCH_ROLES = ("access-switch", "core-switch")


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


def device_from_netbox(row: dict) -> Optional[dict]:
    """One NetBox device object -> a switch row, or None when it is not active."""
    if not isinstance(row, dict):
        return None
    status = row.get("status")
    if isinstance(status, dict):
        value = str(status.get("value") or status.get("label") or "").lower()
        if value and value != "active":
            return None
    elif isinstance(status, str) and status.lower() not in ("", "active"):
        return None
    dtype = row.get("device_type") or {}
    if not isinstance(dtype, dict):
        dtype = {}
    manu = dtype.get("manufacturer") or {}
    manufacturer = manu.get("name") if isinstance(manu, dict) else str(manu or "")
    role = row.get("role") or row.get("device_role") or {}
    role_slug = role.get("slug") if isinstance(role, dict) else str(role or "")
    site = row.get("site") or {}
    site_name = site.get("name") if isinstance(site, dict) else ""
    part = str(dtype.get("part_number") or "").strip()
    type_model = str(dtype.get("model") or "").strip()
    display = part or type_model or "unknown"
    name = str(row.get("name") or "").strip()
    if not name:
        return None
    return {
        "name": name,
        "serial": str(row.get("serial") or "").strip(),
        "model": display,
        "part_number": part or display,
        "manufacturer": manufacturer or "",
        "role": role_slug or "",
        "site": site_name or "",
    }


def fetch_switches(get_json: Callable, roles: list[str], site: str, tenant: str) -> tuple[list[dict], list[str]]:
    """Paginate /api/dcim/devices/. get_json(path) -> response object.

    A role that returns HTTP 400 is skipped. Other errors still abort.
    Returns (devices, role slugs that actually appeared).
    """
    devices = []
    seen = set()
    found_roles = []
    role_list = roles or list(DEFAULT_SWITCH_ROLES)
    for role in role_list:
        params = ["status=active", "limit=200", f"role={role}"]
        if site:
            params.append(f"site={site}")
        if tenant:
            params.append(f"tenant={tenant}")
        path = "/api/dcim/devices/?" + "&".join(params)
        while path:
            try:
                body = get_json(path)
            except ApiError as exc:
                if _http_status(exc) == 400:
                    log.warning("netbox role %s returned HTTP 400, skipping: %s", role, exc)
                    break
                raise
            if not isinstance(body, dict):
                break
            for row in body.get("results") or []:
                parsed = device_from_netbox(row)
                if not parsed or parsed["name"] in seen:
                    continue
                seen.add(parsed["name"])
                devices.append(parsed)
                if parsed["role"] and parsed["role"] not in found_roles:
                    found_roles.append(parsed["role"])
            nxt = body.get("next")
            if isinstance(nxt, str) and nxt:
                path = nxt
            else:
                path = ""
    return devices, found_roles


class NetBoxCollector(Collector):
    name = "netbox"
    prefix = "NETBOX"
    default_interval = 3600

    def collect(self) -> list:
        url = env_str("NETBOX_URL")
        token = env_str("NETBOX_TOKEN")
        if not url or not token:
            require("NETBOX", "URL", "TOKEN")
        roles = env_list("NETBOX_SWITCH_ROLES", ",".join(DEFAULT_SWITCH_ROLES))
        site = env_str("NETBOX_SITE")
        tenant = env_str("NETBOX_TENANT")
        verify = env_verify("NETBOX_VERIFY_SSL", False)
        timeout = env_int("EXPORTER_HTTP_TIMEOUT", 20)
        client = Client(
            url,
            verify=verify,
            timeout=timeout,
            headers={"Authorization": f"Token {token}", "Accept": "application/json"},
        )

        def get_json(path: str):
            return client.get_json(path)

        try:
            devices, found_roles = fetch_switches(get_json, roles, site, tenant)
        except ApiError:
            raise
        store = get_store(self.shared)
        lifecycle = load_lifecycle()
        announced = announced_sale_pids(store.eox_rows(), env_bool("CISCO_API_ENABLED"))
        for dev in devices:
            dev["class"] = lifecycle.classify(
                dev["part_number"],
                dev["model"],
                announced_eos=has_announced_sale(dev["part_number"], dev["model"], announced),
            )
        now = time.time()
        store.snapshot_switches(devices, now)

        by_model = gauge(
            "netbox_switches_by_model",
            "Active NetBox switches grouped by part number (model name when the part number is empty)",
            ["model", "part_number", "manufacturer"],
        )
        counts: Counter = Counter()
        for dev in devices:
            counts[(dev["model"], dev["part_number"], dev["manufacturer"] or "unknown")] += 1
        for (model, part, manu), n in sorted(counts.items()):
            by_model.add_metric([model, part, manu], n)
        roles_g = gauge("netbox_switch_role_devices", "Active switches by NetBox device-role slug", ["role"])
        role_counts: Counter = Counter()
        for dev in devices:
            role_counts[dev["role"] or "unknown"] += 1
        for role, n in sorted(role_counts.items()):
            roles_g.add_metric([role], n)
        total = gauge("netbox_switches_total", "Active switches returned for the configured roles")
        total.add_metric([], len(devices))
        log.info("netbox switches %d roles %s", len(devices), ",".join(found_roles) or "(none)")
        return [by_model, roles_g, total]
