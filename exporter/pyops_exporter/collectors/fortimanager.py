"""FortiManager - JSON-RPC, read-only 'get' calls.

  POST {FMG_URL}/jsonrpc  exec /sys/login/user   (session) - or API token
  get /sys/status
  get /dvmdb/adom
  get /dvmdb/adom/<adom>/device   (fields: name, ip, sn, conn_status, conf_status, db_status, ...)
"""
from __future__ import annotations

import logging
from collections import Counter

from ..base import Collector
from ..config import env_int, env_list, env_str, env_verify, require
from ..fortirpc import FortiRpc
from ..http import ApiError, Client
from ..util import gauge, label

log = logging.getLogger(__name__)

CONN = {0: "unknown", 1: "up", 2: "down"}
CONF = {0: "unknown", 1: "insync", 2: "outofsync"}
DB = {0: "nomod", 1: "modified"}


def decode(v, mapping: dict) -> str:
    """FMG returns ints (or sometimes strings) for status fields."""
    if isinstance(v, int):
        return mapping.get(v, str(v))
    if isinstance(v, str):
        s = v.strip().lower().replace("_", "").replace(" ", "")
        return {"insync": "insync", "outofsync": "outofsync", "up": "up", "down": "down"}.get(s, s or "unknown")
    return "unknown"


class FortiManagerCollector(Collector):
    name = "fortimanager"
    prefix = "FMG"
    default_interval = 300

    def collect(self) -> list:
        url = env_str("FMG_URL")
        token = env_str("FMG_API_TOKEN")
        if not url:
            require("FMG", "URL")
        user, pw = env_str("FMG_USERNAME"), env_str("FMG_PASSWORD")
        if not token and not (user and pw):
            require("FMG", "USERNAME", "PASSWORD")
        client = Client(url, verify=env_verify("FMG_VERIFY_SSL", False), timeout=env_int("EXPORTER_HTTP_TIMEOUT", 20), headers={"Content-Type": "application/json"})
        wanted = set(env_list("FMG_ADOMS"))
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
            names = [a.get("name") for a in adoms if isinstance(a, dict) and a.get("name")]
            if wanted:
                names = [n for n in names if n in wanted]
            adom_total = gauge("fmg_adoms_total", "ADOMs monitored")
            adom_total.add_metric([], len(names))
            fams.append(adom_total)

            per_adom = gauge("fmg_adom_devices", "Managed devices per ADOM", ["adom"])
            summary = gauge("fmg_devices", "Managed devices by connection and config-sync status", ["adom", "conn_status", "conf_status"])
            conn = gauge("fmg_device_connected", "1 if device connection status is up", ["adom", "device", "ip", "serial"])
            sync = gauge("fmg_device_config_in_sync", "1 if device config status is in sync", ["adom", "device", "ip", "serial"])
            modified = gauge("fmg_device_db_modified", "1 if the FMG device DB has unsynced local modifications", ["adom", "device"])
            adom_ok = gauge("fmg_adom_query_success", "1 if the per-ADOM device query worked", ["adom"])
            fields = ["name", "ip", "sn", "conn_status", "conf_status", "db_status", "os_ver", "platform_str"]
            for adom in names:
                try:
                    devs = rpc.get(f"/dvmdb/adom/{adom}/device", fields=fields) or []
                except ApiError as e:
                    log.warning("fmg adom %s devices failed: %s", adom, e)
                    adom_ok.add_metric([adom], 0)
                    continue
                adom_ok.add_metric([adom], 1)
                counts = Counter()
                seen = set()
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
                    labels = [adom, dev, label(d.get("ip")), label(d.get("sn"), "")]
                    conn.add_metric(labels, 1 if cs == "up" else 0)
                    sync.add_metric(labels, 1 if fs == "insync" else 0)
                    modified.add_metric([adom, dev], 1 if decode(d.get("db_status"), DB) == "modified" else 0)
                per_adom.add_metric([adom], len(devs))
                for (cs, fs), n in sorted(counts.items()):
                    summary.add_metric([adom, cs, fs], n)
            fams.extend([per_adom, summary, conn, sync, modified, adom_ok])
        return fams
