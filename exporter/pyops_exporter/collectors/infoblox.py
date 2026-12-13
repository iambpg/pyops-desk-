"""Infoblox NIOS WAPI - read-only GETs.

Endpoints used (verify WAPI version; set INFOBLOX_WAPI_VERSION):
  GET /wapi/vX/member?_return_fields=host_name,node_info
  GET /wapi/vX/range?_return_fields=...,dhcp_utilization,dynamic_hosts,static_hosts,total_hosts
Paging uses _paging=1&_return_as_object=1&_max_results=... and next_page_id.
"""
from __future__ import annotations

import logging

from ..base import Collector
from ..config import env_int, env_str, env_verify, require
from ..http import ApiError, Client
from ..util import gauge, label, to_float

log = logging.getLogger(__name__)


class InfobloxCollector(Collector):
    name = "infoblox"
    prefix = "INFOBLOX"
    default_interval = 300

    def _get_all(self, c: Client, auth, obj: str, fields: str, extra: dict | None = None, cap: int = 20000) -> list[dict]:
        params = {"_return_fields": fields, "_paging": 1, "_return_as_object": 1, "_max_results": 1000}
        if extra:
            params.update(extra)
        out: list[dict] = []
        while True:
            data = c.get_json(f"/wapi/{self.ver}/{obj}", params=params, auth=auth)
            if isinstance(data, dict) and "result" in data:
                out.extend(r for r in data["result"] if isinstance(r, dict))
                nxt = data.get("next_page_id")
                if nxt and len(out) < cap:
                    params = {"_page_id": nxt, "_return_as_object": 1}
                    continue
            elif isinstance(data, list):
                out.extend(r for r in data if isinstance(r, dict))
            break
        return out

    def collect(self) -> list:
        cfg = require("INFOBLOX", "URL", "USERNAME", "PASSWORD")
        self.ver = env_str("INFOBLOX_WAPI_VERSION", "v2.12")
        auth = (cfg["USERNAME"], cfg["PASSWORD"])
        c = Client(cfg["URL"], verify=env_verify("INFOBLOX_VERIFY_SSL", False), timeout=env_int("EXPORTER_HTTP_TIMEOUT", 20) + 20)
        qok = gauge("infoblox_query_success", "1 if the Infoblox sub-query worked", ["query"])
        fams = [qok]
        any_ok = False

        # --- grid members / services ---
        try:
            members = self._get_all(c, auth, "member", "host_name,node_info")
            working = gauge("infoblox_member_service_working", "1 if the service status is WORKING (worst node of an HA pair)", ["member", "service"])
            status = gauge("infoblox_member_service_status_info", "Service status as a label", ["member", "service", "status"])
            cnt = gauge("infoblox_members_total", "Grid members")
            agg: dict[tuple, str] = {}
            for m in members:
                host = label(m.get("host_name"))
                for node in m.get("node_info") or []:
                    for s in (node.get("service_status") or []):
                        svc, st = label(s.get("service")), label(s.get("status"), "UNKNOWN").upper()
                        prev = agg.get((host, svc))
                        # keep the "worst" status across HA nodes
                        if prev is None or (prev == "WORKING" and st != "WORKING"):
                            agg[(host, svc)] = st
            for (host, svc), st in sorted(agg.items()):
                working.add_metric([host, svc], 1 if st == "WORKING" else 0)
                status.add_metric([host, svc, st], 1)
            cnt.add_metric([], len(members))
            fams.extend([working, status, cnt])
            qok.add_metric(["members"], 1)
            any_ok = True
        except ApiError as e:
            log.warning("infoblox members failed: %s", e)
            qok.add_metric(["members"], 0)

        # --- DHCP ranges ---
        try:
            ranges = self._get_all(
                c, auth, "range",
                "network,network_view,start_addr,end_addr,name,disable,dhcp_utilization,dynamic_hosts,static_hosts,total_hosts",
            )
            max_ranges = env_int("INFOBLOX_MAX_RANGES", 2000)
            rows = []
            for r in ranges:
                util = to_float(r.get("dhcp_utilization"))  # permille 0..1000
                if util is None:
                    continue
                rows.append((util / 1000.0, r))
            rows.sort(key=lambda x: x[0], reverse=True)
            truncated = len(rows) > max_ranges
            util_g = gauge("infoblox_dhcp_range_utilization_ratio", "DHCP range utilisation 0..1", ["network_view", "network", "range"])
            dyn_g = gauge("infoblox_dhcp_range_dynamic_hosts", "Dynamic leases in range", ["network_view", "network", "range"])
            tot_g = gauge("infoblox_dhcp_range_total_hosts", "Total addresses in range", ["network_view", "network", "range"])
            seen = set()
            for ratio, r in rows[:max_ranges]:
                labels = [label(r.get("network_view"), "default"), label(r.get("network")), f"{label(r.get('start_addr'))}-{label(r.get('end_addr'))}"]
                if tuple(labels) in seen:
                    continue
                seen.add(tuple(labels))
                util_g.add_metric(labels, ratio)
                d, t = to_float(r.get("dynamic_hosts")), to_float(r.get("total_hosts"))
                if d is not None:
                    dyn_g.add_metric(labels, d)
                if t is not None:
                    tot_g.add_metric(labels, t)
            n_g = gauge("infoblox_dhcp_ranges_total", "DHCP ranges returned with utilisation data")
            n_g.add_metric([], len(rows))
            hi_g = gauge("infoblox_dhcp_ranges_above_utilization", "Number of ranges above the given utilisation percentage", ["threshold_percent"])
            for thr in (80, 90, 95):
                hi_g.add_metric([str(thr)], sum(1 for ratio, _ in rows if ratio * 100 >= thr))
            tr_g = gauge("infoblox_dhcp_ranges_truncated", "1 if per-range series were capped by INFOBLOX_MAX_RANGES")
            tr_g.add_metric([], 1 if truncated else 0)
            fams.extend([util_g, dyn_g, tot_g, n_g, hi_g, tr_g])
            qok.add_metric(["dhcp_ranges"], 1)
            any_ok = True
        except ApiError as e:
            log.warning("infoblox ranges failed: %s", e)
            qok.add_metric(["dhcp_ranges"], 0)

        if not any_ok:
            raise ApiError("all Infoblox queries failed (check INFOBLOX_URL, WAPI version, credentials)")
        return fams
