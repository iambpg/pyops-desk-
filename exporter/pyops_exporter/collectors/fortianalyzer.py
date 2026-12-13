"""FortiAnalyzer - JSON-RPC, read-only 'get' calls.

  get /sys/status
  get /dvmdb/adom
  get /dvmdb/adom/<adom>/device
  best-effort: disk usage and log receive rate from FAZ_STATS_URLS (see README: these paths
  differ between FortiAnalyzer versions - run scripts/probe_endpoints.py faz and adjust).
"""
from __future__ import annotations

import logging
from typing import Any, Iterator

from ..base import Collector
from ..config import env_int, env_list, env_str, env_verify, require
from ..fortirpc import FortiRpc
from ..http import ApiError, Client
from ..util import gauge, label, to_float

log = logging.getLogger(__name__)


def flatten(obj: Any, prefix: str = "") -> Iterator[tuple[str, Any]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from flatten(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:20]):
            yield from flatten(v, f"{prefix}[{i}]")
    else:
        yield prefix.lower(), obj


def find_number(flat: list[tuple[str, Any]], *needles: str):
    """First numeric value whose key contains ALL needles."""
    for k, v in flat:
        if all(n in k for n in needles):
            f = to_float(v)
            if f is not None:
                return f
    return None


class FortiAnalyzerCollector(Collector):
    name = "fortianalyzer"
    prefix = "FAZ"
    default_interval = 300

    def collect(self) -> list:
        url = env_str("FAZ_URL")
        token = env_str("FAZ_API_TOKEN")
        if not url:
            require("FAZ", "URL")
        user, pw = env_str("FAZ_USERNAME"), env_str("FAZ_PASSWORD")
        if not token and not (user and pw):
            require("FAZ", "USERNAME", "PASSWORD")
        client = Client(url, verify=env_verify("FAZ_VERIFY_SSL", False), timeout=env_int("EXPORTER_HTTP_TIMEOUT", 20), headers={"Content-Type": "application/json"})
        fams = []
        with FortiRpc(client, user, pw, token) as rpc:
            info = gauge("faz_system_info", "FortiAnalyzer system info", ["version", "hostname", "serial"])
            st = rpc.get("/sys/status") or {}
            info.add_metric([label(st.get("Version")), label(st.get("Hostname")), label(st.get("Serial Number"))], 1)
            fams.append(info)

            qok = gauge("faz_query_success", "1 if the FAZ sub-query worked", ["query"])
            fams.append(qok)
            try:
                adoms = rpc.get("/dvmdb/adom", fields=["name"]) or []
                names = [a["name"] for a in adoms if isinstance(a, dict) and a.get("name")]
                per_adom = gauge("faz_adom_devices", "Registered devices per ADOM", ["adom"])
                total = 0
                for adom in names:
                    try:
                        devs = rpc.get(f"/dvmdb/adom/{adom}/device", fields=["name"]) or []
                        per_adom.add_metric([adom], len(devs))
                        total += len(devs)
                    except ApiError as e:
                        log.warning("faz adom %s devices failed: %s", adom, e)
                dev_total = gauge("faz_devices_total", "Registered devices (sum over ADOMs)")
                dev_total.add_metric([], total)
                adom_total = gauge("faz_adoms_total", "ADOM count")
                adom_total.add_metric([], len(names))
                fams.extend([per_adom, dev_total, adom_total])
                qok.add_metric(["devices"], 1)
            except ApiError as e:
                log.warning("faz devices failed: %s", e)
                qok.add_metric(["devices"], 0)

            # Best-effort stats (disk, log rate)
            disk_ratio = disk_used = disk_total = log_rate = None
            for path in env_list("FAZ_STATS_URLS", "/cli/global/system/performance,/sys/status"):
                try:
                    data = rpc.get(path)
                except ApiError as e:
                    log.debug("faz stats %s failed: %s", path, e)
                    continue
                flat = list(flatten(data))
                disk_used = disk_used if disk_used is not None else find_number(flat, "disk", "used")
                disk_total = disk_total if disk_total is not None else find_number(flat, "disk", "total")
                disk_ratio = disk_ratio if disk_ratio is not None else find_number(flat, "disk", "usage")
                log_rate = log_rate if log_rate is not None else (find_number(flat, "log", "rate") or find_number(flat, "receive", "rate"))
            found = gauge("faz_stats_available", "1 if disk/log-rate stats could be read from the FAZ_STATS_URLS endpoints")
            found.add_metric([], 1 if any(x is not None for x in (disk_ratio, disk_used, log_rate)) else 0)
            fams.append(found)
            if disk_ratio is None and disk_used is not None and disk_total:
                disk_ratio = 100.0 * disk_used / disk_total
            if disk_ratio is not None:
                g = gauge("faz_disk_usage_ratio", "Disk usage 0..1")
                g.add_metric([], disk_ratio / 100.0 if disk_ratio > 1.0 else disk_ratio)
                fams.append(g)
            if disk_used is not None:
                g = gauge("faz_disk_used_raw", "Disk used (unit as reported by FAZ)")
                g.add_metric([], disk_used)
                fams.append(g)
            if disk_total is not None:
                g = gauge("faz_disk_total_raw", "Disk total (unit as reported by FAZ)")
                g.add_metric([], disk_total)
                fams.append(g)
            if log_rate is not None:
                g = gauge("faz_log_receive_rate", "Log receive rate (logs/sec as reported by FAZ)")
                g.add_metric([], log_rate)
                fams.append(g)
        return fams
