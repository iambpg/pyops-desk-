"""Cisco DNA Center (Catalyst Center) - Intent API, read-only (GET only; token via POST /auth/token).

Endpoints used (verify against your DNAC version, see README 'API details to verify'):
  POST /dna/system/api/v1/auth/token                 (basic auth -> {"Token": "..."})
  GET  /dna/intent/api/v1/network-device?offset=&limit=
  GET  /dna/intent/api/v1/site-health
"""
from __future__ import annotations

import logging
from collections import Counter

from ..base import Collector
from ..config import env_bool, env_int, env_str, env_verify, require
from ..http import ApiError, Client
from ..util import gauge, label, to_float

log = logging.getLogger(__name__)


class DnacCollector(Collector):
    name = "dnac"
    prefix = "DNAC"
    default_interval = 300

    def _client(self) -> Client:
        cfg = require("DNAC", "URL", "USERNAME", "PASSWORD")
        c = Client(
            cfg["URL"],
            verify=env_verify("DNAC_VERIFY_SSL", False),
            timeout=env_int("EXPORTER_HTTP_TIMEOUT", 20),
            headers={"Accept": "application/json"},
        )
        data = c.post_json("/dna/system/api/v1/auth/token", auth=(cfg["USERNAME"], cfg["PASSWORD"]))
        token = data.get("Token") if isinstance(data, dict) else None
        if not token:
            raise ApiError("DNAC auth response had no Token field")
        c.session.headers["X-Auth-Token"] = token
        return c

    def _devices(self, c: Client) -> list[dict]:
        out: list[dict] = []
        limit = 500
        for page in range(100):  # hard cap = 50k devices
            data = c.get_json("/dna/intent/api/v1/network-device", params={"offset": 1 + page * limit, "limit": limit})
            rows = data.get("response", []) if isinstance(data, dict) else []
            out.extend(r for r in rows if isinstance(r, dict))
            if len(rows) < limit:
                break
        return out

    def collect(self) -> list:
        c = self._client()
        devices = self._devices(c)

        by_state = Counter()
        detail = {}
        serials: dict[str, dict] = {}
        for d in devices:
            reach = label(d.get("reachabilityStatus"), "Unknown")
            fam = label(d.get("family"), "Unknown")
            by_state[(reach, fam)] += 1
            host = label(d.get("hostname"))
            ip = label(d.get("managementIpAddress"))
            serial = label(d.get("serialNumber"), "")
            key = (host, ip, serial)
            detail[key] = (
                1 if reach.lower() == "reachable" else 0,
                label(d.get("role")),
                label(d.get("softwareVersion")),
                fam,
            )
            # stacks list several serials comma-separated
            for s in [x.strip().upper() for x in serial.split(",") if x.strip()]:
                serials.setdefault(s, {"hostname": host, "ip": ip, "pid": label(d.get("platformId"), "")})
        self.shared["dnac_serials"] = serials

        fams = []
        total = gauge("dnac_devices_total", "Devices in DNAC inventory")
        total.add_metric([], len(devices))
        fams.append(total)

        g = gauge("dnac_devices", "DNAC devices by reachability and family", ["reachability", "family"])
        for (reach, fam), n in sorted(by_state.items()):
            g.add_metric([reach, fam], n)
        fams.append(g)

        if env_bool("DNAC_DEVICE_DETAIL", True):
            r = gauge("dnac_device_reachable", "1 if device reachable in DNAC", ["hostname", "mgmt_ip", "serial", "role", "sw_version", "family"])
            for (host, ip, serial), (up, role, ver, fam) in detail.items():
                r.add_metric([host, ip, serial, role, ver, fam], up)
            fams.append(r)

        # Site health (optional: a failure here must not fail the whole collection)
        ok = gauge("dnac_site_health_query_success", "1 if /site-health query worked")
        score = gauge("dnac_site_health_score", "Average network health score per site (0-100)", ["site", "site_type"])
        sdev = gauge("dnac_site_devices", "Network devices per site (from site-health)", ["site", "site_type"])
        try:
            sh = c.get_json("/dna/intent/api/v1/site-health")
            rows = sh.get("response", []) if isinstance(sh, dict) else []
            seen = set()
            for s in rows:
                if not isinstance(s, dict):
                    continue
                site, stype = label(s.get("siteName")), label(s.get("siteType"))
                if (site, stype) in seen:
                    continue
                seen.add((site, stype))
                hv = to_float(s.get("networkHealthAverage"))
                nd = to_float(s.get("numberOfNetworkDevice"))
                if hv is not None:
                    score.add_metric([site, stype], hv)
                if nd is not None:
                    sdev.add_metric([site, stype], nd)
            ok.add_metric([], 1)
        except ApiError as e:
            log.warning("dnac site-health failed: %s", e)
            ok.add_metric([], 0)
        fams.extend([ok, score, sdev])
        return fams
