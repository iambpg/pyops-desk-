"""Cisco Support APIs for NetBox switches and WLC/AP model PIDs.

Disabled unless CISCO_API_ENABLED=true. Results are cached in the month store
so a restart does not query Cisco again until CISCO_API_INTERVAL (default 1 day).
"""
from __future__ import annotations

import logging
import time

import requests

from ..base import Collector
from ..ciscoapi import (
    DEFAULT_API_BASE,
    DEFAULT_TOKEN_URL,
    EOX_BATCH,
    SN_BATCH,
    chunks,
    coverage_url,
    eox_url,
    fetch_token,
    get_json,
    parse_coverage_records,
    parse_eox_records,
)
from ..config import env_int, env_str, env_verify, require
from ..http import ApiError
from ..monthstate import get_store
from ..util import gauge

log = logging.getLogger(__name__)


def product_ids(switches: list[dict], wireless_pids: list[str]) -> list[str]:
    """Switch part numbers plus WLC and AP model PIDs. Unknown is not a PID."""
    found = set()
    for dev in switches or []:
        pid = str(dev.get("part_number") or "").strip()
        if pid and pid.lower() != "unknown":
            found.add(pid)
    for pid in wireless_pids or []:
        text = str(pid or "").strip()
        if text and text.lower() != "unknown":
            found.add(text)
    return sorted(found)


class CiscoAssetsCollector(Collector):
    name = "cisco_api"
    prefix = "CISCO_API"
    default_interval = 86400

    def __init__(self, shared: dict):
        super().__init__(shared)
        self.interval = max(60, env_int("CISCO_API_INTERVAL", self.default_interval))
        self._token = ""
        self._token_exp = 0.0

    def collect(self) -> list:
        cfg = require("CISCO_API", "CLIENT_ID", "CLIENT_SECRET")
        verify = env_verify("CISCO_API_VERIFY_SSL", True)
        timeout = env_int("EXPORTER_HTTP_TIMEOUT", 30)
        token_url = env_str("CISCO_API_TOKEN_URL", DEFAULT_TOKEN_URL)
        base = env_str("CISCO_API_BASE", DEFAULT_API_BASE)
        store = get_store(self.shared)
        inventory = store.switch_inventory()
        now = time.time()
        fresh_after = now - self.interval
        pids = product_ids(inventory, store.wireless_pids())
        serials = [dev for dev in inventory if dev.get("serial")]
        cached_eox = {row["pid"]: row for row in store.eox_rows()}
        cached_cov = {row["serial"]: row for row in store.coverage_rows()}
        stale_pids = [pid for pid in pids if cached_eox.get(pid, {}).get("fetched_at", 0) < fresh_after]
        stale_serials = [dev for dev in serials if cached_cov.get(dev["serial"].upper(), {}).get("fetched_at", 0) < fresh_after]

        session = requests.Session()
        session.verify = verify
        if verify is False:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        qok = gauge("cisco_api_query_success", "1 if this Cisco Support query succeeded", ["query"])
        if stale_pids or stale_serials:
            token = self._token_cached(session, cfg, token_url, timeout, now)
            headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
            if stale_pids:
                try:
                    self._pull_eox(session, base, headers, timeout, stale_pids, store, now)
                    qok.add_metric(["eox"], 1)
                except ApiError as e:
                    log.warning("cisco eox by product id failed: %s", e)
                    qok.add_metric(["eox"], 0)
                    if not cached_eox:
                        raise
            if stale_serials:
                try:
                    self._pull_coverage(session, base, headers, timeout, stale_serials, store, now)
                    qok.add_metric(["sn2info"], 1)
                except ApiError as e:
                    log.warning("cisco serial coverage failed: %s", e)
                    qok.add_metric(["sn2info"], 0)
                    if not cached_cov:
                        raise
        else:
            qok.add_metric(["eox"], 1 if pids else 0)
            qok.add_metric(["sn2info"], 1 if serials else 0)
        return [qok]

    def _token_cached(self, session, cfg, token_url, timeout, now: float) -> str:
        if self._token and now < self._token_exp - 60:
            return self._token
        token, exp = fetch_token(session, cfg["CLIENT_ID"], cfg["CLIENT_SECRET"], token_url, timeout)
        self._token = token
        self._token_exp = exp
        return token

    def _pull_eox(self, session, base, headers, timeout, pids, store, now: float) -> None:
        found = []
        for batch in chunks(pids, EOX_BATCH):
            body = get_json(session, eox_url(base, batch), headers, timeout)
            found.extend(parse_eox_records(body))
            time.sleep(env_int("CISCO_API_PAUSE_MS", 400) / 1000.0)
        known = {row["pid"] for row in found}
        for pid in pids:
            if pid not in known:
                found.append({
                    "pid": pid, "end_of_sale": None, "end_of_vuln": None, "end_of_hw": None, "migration_pid": "",
                })
        store.save_eox(found, now)

    def _pull_coverage(self, session, base, headers, timeout, devices, store, now: float) -> None:
        by_serial = {dev["serial"].upper(): dev for dev in devices}
        records = []
        for batch in chunks(list(by_serial), SN_BATCH):
            body = get_json(session, coverage_url(base, batch), headers, timeout)
            for rec in parse_coverage_records(body):
                dev = by_serial.get(rec["serial"], {})
                rec["device"] = dev.get("name") or ""
                rec["model"] = dev.get("model") or ""
                if not rec.get("pid"):
                    rec["pid"] = dev.get("part_number") or ""
                records.append(rec)
            time.sleep(env_int("CISCO_API_PAUSE_MS", 400) / 1000.0)
        store.save_coverage(records, now)
