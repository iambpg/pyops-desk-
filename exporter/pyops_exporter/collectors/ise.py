"""Cisco ISE - read-only.

Endpoints used (verify per ISE version):
  GET {ISE_URL}/admin/API/mnt/Session/ActiveCount      (MnT, XML)  -> <sessionCount><count>N</count></sessionCount>
  GET {ISE_URL}/admin/API/mnt/Session/PostureCount     (MnT, XML)
  GET {ISE_URL}/api/v1/deployment/node                 (OpenAPI, ISE 3.1+, JSON) -> nodeStatus
  GET {ISE_ERS_URL}/ers/config/endpoint?size=1         (ERS, optional)  -> SearchResult.total
"""
from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET

from ..base import Collector
from ..config import env_int, env_str, env_verify, require
from ..http import ApiError, Client
from ..util import gauge, label

log = logging.getLogger(__name__)


def parse_count_xml(text: str):
    """Return the integer inside <count>..</count> (or the first integer in the document)."""
    try:
        root = ET.fromstring(text)
        node = root.find(".//count")
        raw = node.text if node is not None else "".join(root.itertext())
    except ET.ParseError:
        raw = text
    m = re.search(r"\d+", raw or "")
    if not m:
        raise ApiError(f"could not find a count in ISE response: {(text or '')[:120]!r}")
    return int(m.group(0))


class IseCollector(Collector):
    name = "ise"
    prefix = "ISE"
    default_interval = 120

    def collect(self) -> list:
        cfg = require("ISE", "URL", "USERNAME", "PASSWORD")
        verify = env_verify("ISE_VERIFY_SSL", False)
        timeout = env_int("EXPORTER_HTTP_TIMEOUT", 20)
        auth = (cfg["USERNAME"], cfg["PASSWORD"])
        c = Client(cfg["URL"], verify=verify, timeout=timeout)
        qok = gauge("ise_query_success", "1 if the ISE sub-query worked", ["query"])
        fams = [qok]
        any_ok = False

        def mnt_count(path: str, metric: str, doc: str, query: str):
            nonlocal any_ok
            try:
                resp = c.request("GET", path, auth=auth, headers={"Accept": "application/xml"})
                g = gauge(metric, doc)
                g.add_metric([], parse_count_xml(resp.text))
                fams.append(g)
                qok.add_metric([query], 1)
                any_ok = True
            except ApiError as e:
                log.warning("ise %s failed: %s", query, e)
                qok.add_metric([query], 0)

        mnt_count("/admin/API/mnt/Session/ActiveCount", "ise_active_sessions", "Active RADIUS sessions (MnT)", "mnt_active_count")
        mnt_count("/admin/API/mnt/Session/PostureCount", "ise_posture_sessions", "Posture-assessed sessions (MnT)", "mnt_posture_count")

        # Deployment nodes (OpenAPI)
        try:
            data = c.get_json("/api/v1/deployment/node", auth=auth, headers={"Accept": "application/json"})
            nodes = data.get("response", []) if isinstance(data, dict) else []
            up = gauge("ise_node_connected", "1 if the ISE node status is Connected", ["hostname", "ip", "roles", "services"])
            total = gauge("ise_nodes_total", "ISE deployment nodes")
            seen = set()
            for n in nodes:
                if not isinstance(n, dict):
                    continue
                host = label(n.get("hostname") or n.get("fqdn"))
                if host in seen:
                    continue
                seen.add(host)
                roles = ",".join(n.get("roles") or []) or "unknown"
                svcs = ",".join(n.get("services") or []) or "none"
                status = str(n.get("nodeStatus", "")).lower()
                up.add_metric([host, label(n.get("ipAddress")), roles, svcs], 1 if status == "connected" else 0)
            total.add_metric([], len(seen))
            fams.extend([up, total])
            qok.add_metric(["openapi_nodes"], 1)
            any_ok = True
        except ApiError as e:
            log.warning("ise openapi nodes failed: %s", e)
            qok.add_metric(["openapi_nodes"], 0)

        # Optional ERS endpoint count
        ers = env_str("ISE_ERS_URL")
        if ers:
            try:
                ec = Client(ers, verify=verify, timeout=timeout)
                data = ec.get_json("/ers/config/endpoint", params={"size": 1}, auth=auth, headers={"Accept": "application/json"})
                total_ep = data.get("SearchResult", {}).get("total")
                g = gauge("ise_endpoints_total", "Registered endpoints (ERS)")
                g.add_metric([], float(total_ep))
                fams.append(g)
                qok.add_metric(["ers_endpoint_total"], 1)
                any_ok = True
            except (ApiError, TypeError, ValueError) as e:
                log.warning("ise ers endpoint count failed: %s", e)
                qok.add_metric(["ers_endpoint_total"], 0)

        if not any_ok:
            raise ApiError("all ISE queries failed (check ISE_URL, credentials, and that MnT/OpenAPI are enabled)")
        return fams
