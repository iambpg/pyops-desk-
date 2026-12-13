"""Offline tests: every collector against canned API responses (no network, no devices).

Run:  cd exporter && python -m unittest discover -s tests -v
The canned payloads encode our ASSUMPTIONS about each API - see README 'API details to verify'.
"""
import json
import os
import sys
import unittest
from collections import Counter
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from prometheus_client import generate_latest  # noqa: E402
from prometheus_client.parser import text_string_to_metric_families  # noqa: E402

from pyops_exporter.main import build  # noqa: E402


class Resp:
    def __init__(self, body, status=200):
        self.status_code = status
        self._body = body
        self.text = body if isinstance(body, str) else json.dumps(body)
        self.headers = {}

    def json(self):
        if isinstance(self._body, str):
            raise ValueError("not json")
        return self._body


def router(method, url, **kw):
    # ---- DNAC
    if url.endswith("/dna/system/api/v1/auth/token"):
        return Resp({"Token": "t"})
    if "/network-device" in url:
        rows = [
            {"hostname": "sw1", "managementIpAddress": "10.0.0.1", "serialNumber": "FOC1111AAAA", "family": "Switches and Hubs", "reachabilityStatus": "Reachable", "role": "ACCESS", "softwareVersion": "17.9", "platformId": "C9300-48P"},
            {"hostname": "ap1", "managementIpAddress": "10.0.0.2", "serialNumber": "FJC2222BBBB,FJC3333CCCC", "family": "Unified AP", "reachabilityStatus": "Unreachable"},
        ]
        return Resp({"response": rows if kw["params"]["offset"] == 1 else []})
    if url.endswith("/site-health"):
        return Resp({"response": [{"siteName": "Global/ZA/JHB", "siteType": "area", "networkHealthAverage": 88, "numberOfNetworkDevice": 2}]})
    # ---- ISE
    if url.endswith("/Session/ActiveCount"):
        return Resp("<sessionCount><count>1234</count></sessionCount>")
    if url.endswith("/Session/PostureCount"):
        return Resp("<sessionCount><count>7</count></sessionCount>")
    if url.endswith("/api/v1/deployment/node"):
        return Resp({"response": [{"hostname": "ise-pan", "ipAddress": "10.1.1.1", "roles": ["Standalone"], "services": ["Session"], "nodeStatus": "Connected"}]})
    if "/ers/config/endpoint" in url:
        return Resp({"SearchResult": {"total": 4321}})
    # ---- Infoblox
    if "/wapi/" in url and url.endswith("/member"):
        return Resp({"result": [{"host_name": "gm.local", "node_info": [{"service_status": [{"service": "DHCP", "status": "WORKING"}, {"service": "DNS", "status": "FAILED"}]}]}]})
    if "/wapi/" in url and url.endswith("/range"):
        return Resp({"result": [
            {"network": "10.5.0.0/24", "network_view": "default", "start_addr": "10.5.0.10", "end_addr": "10.5.0.200", "dhcp_utilization": 912, "dynamic_hosts": 170, "total_hosts": 191},
            {"network": "10.6.0.0/24", "start_addr": "10.6.0.10", "end_addr": "10.6.0.50", "dhcp_utilization": 100, "dynamic_hosts": 4, "total_hosts": 41},
        ]})
    # ---- FortiManager / FortiAnalyzer
    if url.endswith("/jsonrpc"):
        req = kw["json"]["params"][0]
        u = req["url"]
        ok = {"status": {"code": 0, "message": "OK"}, "url": u}
        if u == "/sys/login/user":
            return Resp({"result": [ok], "session": "SID"})
        if u == "/sys/logout":
            return Resp({"result": [ok]})
        if u == "/sys/status":
            return Resp({"result": [dict(ok, data={"Version": "v7.4.3", "Hostname": "box", "Serial Number": "FMG-VM0001"})]})
        if u == "/dvmdb/adom":
            return Resp({"result": [dict(ok, data=[{"name": "root"}, {"name": "PnP"}])]})
        if u.endswith("/device"):
            data = [
                {"name": "fgt1", "ip": "10.9.0.1", "sn": "FGT1", "conn_status": 1, "conf_status": 1, "db_status": 0},
                {"name": "fgt2", "ip": "10.9.0.2", "sn": "FGT2", "conn_status": 2, "conf_status": 2, "db_status": 1},
            ] if "PnP" in u else []
            return Resp({"result": [dict(ok, data=data)]})
        if u == "/cli/global/system/performance":
            return Resp({"result": [dict(ok, data={"Hard Disk": {"disk_used": 600, "disk_total": 1000}, "log_receive_rate": 150})]})
        return Resp({"result": [{"status": {"code": -6, "message": "Invalid url"}, "url": u}]})
    # ---- Cisco
    if "token" in url:
        return Resp({"access_token": "tok", "expires_in": 3600})
    if "sn2info" in url:
        return Resp({"serial_numbers": [
            {"sr_no": "FOC1111AAAA", "is_covered": "YES", "coverage_end_date": "2099-01-31", "warranty_end_date": "2030-01-31", "base_pid_list": [{"base_pid": "C9300-48P"}]},
            {"sr_no": "FJC2222BBBB", "is_covered": "NO", "coverage_end_date": ""},
        ]})
    if "EOXBySerialNumber" in url:
        return Resp({"EOXRecord": [
            {"EOXInputValue": "FOC1111AAAA", "EOLProductID": "C9300-48P", "EndOfSaleDate": {"value": "2030-05-01", "dateFormat": "YYYY-MM-DD"}, "LastDateOfSupport": {"value": "2035-05-31"}},
            {"EOXInputValue": "FJC2222BBBB", "EOXError": {"ErrorID": "SSA_ERR_026"}},
        ]})
    return Resp("not found", 404)


ENV = {
    "EXPORTER_HTTP_TIMEOUT": "5",
    "DNAC_ENABLED": "true", "DNAC_URL": "https://10.0.0.5", "DNAC_USERNAME": "u", "DNAC_PASSWORD": "p",
    "ISE_ENABLED": "true", "ISE_URL": "https://10.1.1.1", "ISE_ERS_URL": "https://10.1.1.1:9060", "ISE_USERNAME": "u", "ISE_PASSWORD": "p",
    "INFOBLOX_ENABLED": "true", "INFOBLOX_URL": "https://10.2.2.2", "INFOBLOX_USERNAME": "u", "INFOBLOX_PASSWORD": "p",
    "FMG_ENABLED": "true", "FMG_URL": "https://197.98.193.232", "FMG_USERNAME": "bonginkosi.gama", "FMG_PASSWORD": "p",
    "FAZ_ENABLED": "true", "FAZ_URL": "https://10.3.3.3", "FAZ_USERNAME": "u", "FAZ_PASSWORD": "p",
    "CISCO_ENABLED": "true", "CISCO_CLIENT_ID": "id", "CISCO_CLIENT_SECRET": "s", "CISCO_CALL_PAUSE_MS": "0",
    "CISCO_SERIALS_FILE": "/nonexistent",
}


class AllCollectors(unittest.TestCase):
    def run_all(self):
        with mock.patch.dict(os.environ, ENV, clear=False), mock.patch("requests.Session.request", side_effect=lambda m, u, **kw: router(m, u, **kw)):
            engine, registry = build()
            for c in engine.collectors:
                c.initial_delay = 0
            engine.run_all_once()
            return engine, generate_latest(registry).decode()

    def test_all_sources_parse_and_unique_series(self):
        engine, text = self.run_all()
        for name, st in engine.states.items():
            self.assertEqual(st.up, 1, f"{name} failed: {st.last_error}")
        seen = Counter()
        names = set()
        for fam in text_string_to_metric_families(text):
            for s in fam.samples:
                seen[(s.name, tuple(sorted(s.labels.items())))] += 1
                names.add(s.name)
        dupes = [k for k, v in seen.items() if v > 1]
        self.assertFalse(dupes, f"duplicate series: {dupes[:3]}")
        for expected in (
            "dnac_devices", "dnac_site_health_score", "ise_active_sessions", "ise_node_connected", "ise_endpoints_total",
            "infoblox_dhcp_range_utilization_ratio", "infoblox_member_service_working", "fmg_devices", "fmg_device_config_in_sync",
            "faz_adom_devices", "faz_disk_usage_ratio", "faz_log_receive_rate", "cisco_support_days_to_coverage_expiry",
            "cisco_eox_last_date_of_support_timestamp_seconds", "pyops_collector_last_success_timestamp_seconds",
        ):
            self.assertIn(expected, names)
        self.assertIn('ise_active_sessions 1234.0', text)
        self.assertIn('infoblox_dhcp_range_utilization_ratio{network="10.5.0.0/24",network_view="default",range="10.5.0.10-10.5.0.200"} 0.912', text)
        self.assertIn('fmg_devices{adom="PnP",conf_status="outofsync",conn_status="down"} 1.0', text)
        # stack serials split into separate serials fed to Cisco API
        self.assertIn('serial="FOC1111AAAA"', text)

    def test_failure_is_contained(self):
        def bad(m, u, **kw):
            return Resp("boom", 500)
        env = dict(ENV, ISE_ENABLED="false", INFOBLOX_ENABLED="false", FMG_ENABLED="false", FAZ_ENABLED="false", CISCO_ENABLED="false")
        with mock.patch.dict(os.environ, env, clear=False), mock.patch("requests.Session.request", side_effect=bad):
            engine, registry = build()
            engine.run_all_once()
            text = generate_latest(registry).decode()
        self.assertIn('pyops_collector_up{source="dnac"} 0.0', text)
        self.assertIn('pyops_collector_errors_total{source="dnac"} 1.0', text)

    def test_missing_config_reports_error(self):
        env = {k: "" for k in ENV}
        env["FMG_ENABLED"] = "true"
        with mock.patch.dict(os.environ, env, clear=False):
            engine, registry = build()
            engine.run_all_once()
        self.assertIn("missing required settings", engine.states["fortimanager"].last_error)


if __name__ == "__main__":
    unittest.main()
