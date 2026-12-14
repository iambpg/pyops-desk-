"""Cisco WLC inventory over read-only SNMP.

NetBox supplies the controllers (role WLC_ROLE, default wireless-controller).
config/wlc_targets.yaml can replace an IP or add a controller. Each controller
is bulk-walked on its own deadline so one slow WLC cannot stall the others.
WLC and AP model PIDs are stored for the existing Cisco EoX lookup.
"""
from __future__ import annotations

import asyncio
import logging
import time

from ..base import Collector
from ..config import ConfigError, env_bool, env_float, env_int, env_str, env_verify, require
from ..http import Client
from ..lifecycle import announced_sale_pids, load_wireless_lifecycle
from ..monthstate import get_store
from ..wlcsnmp import poll_targets
from ..wlcparse import eox_pids, families_from_samples
from ..wlctargets import fetch_wlc_targets, load_wlc_target_file, merge_targets

log = logging.getLogger(__name__)


def snmp_config() -> dict:
    version = env_str("WLC_SNMP_VERSION", "2c").lower()
    cfg = {
        "version": version,
        "community": "",
        "v3_user": env_str("WLC_SNMP_V3_USER"),
        "v3_auth_proto": env_str("WLC_SNMP_V3_AUTH_PROTO"),
        "v3_auth_pass": env_str("WLC_SNMP_V3_AUTH_PASS"),
        "v3_priv_proto": env_str("WLC_SNMP_V3_PRIV_PROTO"),
        "v3_priv_pass": env_str("WLC_SNMP_V3_PRIV_PASS"),
        "timeout": max(1.0, env_float("WLC_SNMP_TIMEOUT", 5)),
        "retries": max(0, env_int("WLC_SNMP_RETRIES", 1)),
        "max_repetitions": min(50, max(1, env_int("WLC_SNMP_MAX_REPETITIONS", 10))),
        "controller_timeout": max(30, env_int("WLC_CONTROLLER_TIMEOUT", 600)),
        "max_parallel": max(1, env_int("WLC_MAX_PARALLEL", 4)),
        "port": 161,
    }
    if version in {"3", "v3"}:
        if not cfg["v3_user"]:
            raise ConfigError("missing required settings: WLC_SNMP_V3_USER")
        cfg["version"] = "3"
        return cfg
    if version not in {"2", "2c", "v2", "v2c"}:
        raise ConfigError("WLC_SNMP_VERSION must be 2c or 3")
    cfg["version"] = "2c"
    cfg["community"] = env_str("WLC_SNMP_COMMUNITY")
    if not cfg["community"]:
        require("WLC", "SNMP_COMMUNITY")
    return cfg


class WlcCollector(Collector):
    name = "wlc"
    prefix = "WLC"
    default_interval = 900

    def collect(self) -> list:
        cfg = snmp_config()
        targets = self._targets()
        if not targets:
            log.warning("wlc: no targets (NetBox role %s and wlc_targets.yaml)", env_str("WLC_ROLE", "wireless-controller"))
            return []
        samples = asyncio.run(poll_targets(targets, cfg))
        for sample in samples:
            if sample.error:
                log.warning("wlc %s %s failed: %s", sample.name, sample.ip, sample.error)
            else:
                log.info(
                    "wlc %s aps=%d ssids=%d clients=%d in %.1fs",
                    sample.name, len(sample.aps), len(sample.ssids), sample.client_count, sample.duration,
                )
        store = get_store(self.shared)
        pids = eox_pids(samples)
        if pids or any(sample.success for sample in samples):
            store.snapshot_wireless_pids(pids, time.time())
        lifecycle = load_wireless_lifecycle()
        announced = announced_sale_pids(store.eox_rows(), env_bool("CISCO_API_ENABLED"))
        return families_from_samples(samples, lifecycle, announced)

    def _targets(self) -> list[dict]:
        extra = load_wlc_target_file()
        url = env_str("NETBOX_URL")
        token = env_str("NETBOX_TOKEN")
        netbox: list[dict] = []
        if url and token:
            verify = env_verify("NETBOX_VERIFY_SSL", False)
            timeout = env_int("EXPORTER_HTTP_TIMEOUT", 20)
            client = Client(
                url,
                verify=verify,
                timeout=timeout,
                headers={"Authorization": f"Token {token}", "Accept": "application/json"},
            )
            netbox = fetch_wlc_targets(
                client.get_json,
                env_str("WLC_ROLE", "wireless-controller"),
                env_str("NETBOX_SITE"),
                env_str("NETBOX_TENANT"),
            )
        elif not extra:
            log.warning("wlc: NETBOX_URL and NETBOX_TOKEN are unset and wlc_targets.yaml is empty")
        merged = merge_targets(netbox, extra)
        log.info("wlc targets %d", len(merged))
        return merged
