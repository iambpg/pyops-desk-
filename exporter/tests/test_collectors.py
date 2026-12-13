"""Offline tests: every collector against canned API responses (no network, no devices).

Run:  cd exporter && python -m unittest discover -s tests -v
The canned payloads encode our ASSUMPTIONS about each API - see README 'API details to verify'.
"""
import json
import os
import sys
import tempfile
import unittest
from collections import Counter
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from prometheus_client import generate_latest  # noqa: E402
from prometheus_client.parser import text_string_to_metric_families  # noqa: E402

from pyops_exporter.collectors.fortimanager import (  # noqa: E402
    extender_model,
    load_extender_prefixes,
    looks_like_extender,
    match_prefix,
    parse_extender,
    physical_models,
    sap_code,
    select_adoms,
)
from pyops_exporter.sdwan import derive_template_status, format_links, link_for_member, load_sdwan_spec, pattern_name  # noqa: E402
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


def sample(text, name, **labels):
    """Return the sample value for an exact label set, or None if it is absent."""
    for fam in text_string_to_metric_families(text):
        for s in fam.samples:
            if s.name == name and s.labels == labels:
                return s.value
    return None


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
    "FAZ_BACKGROUND": "false", "FAZ_REPORTS_INLINE": "false",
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
        for collector in engine.collectors:
            st = engine.states[collector.name]
            if collector.enabled:
                self.assertEqual(st.up, 1, f"{collector.name} failed: {st.last_error}")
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
        # Canned devices have no platform_str. Extender URLs are unknown to this router, so the
        # extender query fails visibly and the rest of the FortiManager collect still succeeds.
        self.assertEqual(sample(text, "fmg_devices_by_model", adom="PnP", model="unknown"), 2.0)
        self.assertEqual(sample(text, "fmg_units_by_model", adom="PnP", model="unknown"), 2.0)
        self.assertEqual(
            sample(text, "fmg_device_info", adom="PnP", device="fgt1", serial="FGT1", model="unknown", os_ver="unknown", sap_code=""),
            1.0,
        )
        self.assertEqual(sample(text, "fmg_query_success", query="extenders"), 0.0)
        self.assertEqual(sample(text, "fmg_adom_devices_insync", adom="PnP"), 1.0)
        self.assertEqual(sample(text, "fmg_device_up_info", adom="PnP", device="fgt1", sap_code="", model="unknown"), 1.0)
        self.assertEqual(sample(text, "fmg_device_up_info", adom="PnP", device="fgt2", sap_code="", model="unknown"), 0.0)
        self.assertIsNone(sample(text, "fmg_ha_members_by_model", adom="PnP", model="unknown"))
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


def _fmg_env(**extra):
    env = {
        "EXPORTER_HTTP_TIMEOUT": "5",
        "DNAC_ENABLED": "false",
        "ISE_ENABLED": "false",
        "INFOBLOX_ENABLED": "false",
        "FAZ_ENABLED": "false",
        "CISCO_ENABLED": "false",
        "FMG_ENABLED": "true",
        "FMG_URL": "https://197.98.193.232",
        "FMG_USERNAME": "u",
        "FMG_PASSWORD": "p",
        "FMG_ADOMS": "",
        "FMG_ADOM_MATCH": "pnp",
        "FMG_EXTENDERS_ENABLED": "true",
        "FMG_EXTENDER_INTERVAL": "1800",
        "FMG_EXTENDER_WORKERS": "2",
    }
    env.update(extra)
    return env


def _rpc_ok(url, data):
    return Resp({"result": [{"status": {"code": 0, "message": "OK"}, "url": url, "data": data}], "session": "SID"})


def _rpc_bad(url):
    return Resp({"result": [{"status": {"code": -6, "message": "Invalid url"}, "url": url}]})


class FortiManagerModels(unittest.TestCase):
    def test_adom_selection_union_match_and_default_exclude(self):
        names = ["root", "rootp", "Global", "others", "FortiAnalyzer", "pnp-sa", "PnP-eu", "lab-1"]
        with mock.patch.dict(os.environ, {"FMG_ADOMS": "", "FMG_ADOM_MATCH": ""}, clear=False):
            os.environ.pop("FMG_ADOM_EXCLUDE", None)
            with self.assertLogs("pyops_exporter.collectors.fortimanager", level="INFO") as logs:
                picked = select_adoms(names)
        self.assertEqual(picked, ["pnp-sa", "PnP-eu", "lab-1"])
        self.assertTrue(any("pnp-sa" in line and "lab-1" in line for line in logs.output))

        with mock.patch.dict(os.environ, {"FMG_ADOMS": "lab-1,root", "FMG_ADOM_MATCH": "pnp"}, clear=False):
            os.environ.pop("FMG_ADOM_EXCLUDE", None)
            union = select_adoms(names)
        self.assertEqual(union, ["root", "pnp-sa", "PnP-eu", "lab-1"])

        with mock.patch.dict(os.environ, {"FMG_ADOMS": "root", "FMG_ADOM_MATCH": ""}, clear=False):
            os.environ.pop("FMG_ADOM_EXCLUDE", None)
            explicit_root = select_adoms(names)
        self.assertEqual(explicit_root, ["root"])

        with mock.patch.dict(
            os.environ, {"FMG_ADOMS": "", "FMG_ADOM_MATCH": "pnp", "FMG_ADOM_EXCLUDE": "eu"}, clear=False
        ):
            excluded = select_adoms(names)
        self.assertEqual(excluded, ["pnp-sa"])

        with mock.patch.dict(
            os.environ, {"FMG_ADOMS": "", "FMG_ADOM_MATCH": "", "FMG_ADOM_EXCLUDE": ""}, clear=False
        ):
            kept = select_adoms(["root", "pnp-sa"])
        self.assertEqual(kept, ["root", "pnp-sa"])

        with mock.patch.dict(os.environ, {"FMG_ADOMS": "", "FMG_ADOM_MATCH": "["}, clear=False):
            os.environ.pop("FMG_ADOM_EXCLUDE", None)
            fallback = select_adoms(["root", "pnp-sa"])
        self.assertEqual(fallback, ["pnp-sa"])

    def test_prefix_map_and_ha_member_models(self):
        self.assertEqual(physical_models({"platform_str": "FortiGate-40F", "ha_mode": 0, "sn": "A"}), (False, ["FortiGate-40F"]))
        ha_both = {
            "platform_str": "FortiGate-60F",
            "sn": "PRI",
            "ha_mode": 1,
            "ha_slave": [
                {"sn": "PRI", "role": "master", "platform_str": "FortiGate-60F"},
                {"sn": "SEC", "role": "slave", "platform_str": "FortiGate-60E"},
            ],
        }
        self.assertEqual(physical_models(ha_both), (True, ["FortiGate-60F", "FortiGate-60E"]))
        ha_secondary_only = {
            "platform_str": "FortiGate-100F",
            "sn": "PRI",
            "ha_mode": "AP",
            "ha_slave": [{"sn": "SEC", "role": "slave"}],
        }
        self.assertEqual(physical_models(ha_secondary_only), (True, ["FortiGate-100F", "FortiGate-100F"]))
        self.assertEqual(physical_models({"platform_id": 15, "ha_mode": "standalone"}), (False, ["15"]))

        with mock.patch.dict(os.environ, {"FMG_EXTENDER_MODEL_MAP": ""}, clear=False):
            prefixes = load_extender_prefixes()
        self.assertEqual(match_prefix("FX201E0001", prefixes), "FXT201E")
        self.assertEqual(match_prefix("fxe11f999", prefixes), "FXTE11F")
        self.assertEqual(extender_model({"model": "FXTE21F"}, "FXE21F0001", prefixes), "FXTE21F")
        parsed = parse_extender({"id": "FXE21F0001", "ext-name": "branch"}, "pnp-sa", "edge", prefixes)
        self.assertEqual(parsed["model"], "FXTE21F")
        self.assertEqual(parsed["extender"], "branch")
        self.assertFalse(looks_like_extender({"id": 1, "name": "wan-prof", "extension": "wan-extension"}))
        self.assertTrue(looks_like_extender({"id": "FX201E1", "authorized": "enable"}))

        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as fh:
            fh.write("# comment\nFX201E FXT-OVERRIDE\nFX9999=CustomExt\n")
            path = fh.name
        try:
            with mock.patch.dict(os.environ, {"FMG_EXTENDER_MODEL_MAP": path}, clear=False):
                custom = load_extender_prefixes()
            self.assertEqual(match_prefix("FX201EABC", custom), "FXT-OVERRIDE")
            self.assertEqual(match_prefix("FXE11FABC", custom), "FXTE11F")
            self.assertEqual(match_prefix("FX9999ZZ", custom), "CustomExt")
        finally:
            os.unlink(path)

    def test_sap_code_patterns_and_interval_floor(self):
        self.assertEqual(sap_code("ce36-ferndalemall-cloth-gp-jhb"), "CE36")
        self.assertEqual(sap_code("CE36-site"), "CE36")
        self.assertEqual(sap_code("edge-40"), "")
        self.assertEqual(sap_code("pnp-sa-gw"), "")
        path = os.path.join(os.path.dirname(__file__), "..", "..", "config", "sdwan_patterns.yaml")
        spec = load_sdwan_spec(path)
        ntt = next(p for p in spec.patterns if p.name == "Small - ntt vsat")
        self.assertEqual(ntt.links, frozenset({"bb1", "bb2", "VSAT"}))
        self.assertEqual(link_for_member({"interface": "ntt-vsat", "zone": "", "comment": ""}, spec), "BB-VSAT")
        self.assertEqual(link_for_member({"interface": "vsat1"}, spec), "VSAT")
        self.assertEqual(format_links({"LTE", "bb2", "bb1"}), "bb1,bb2,LTE")
        self.assertEqual(pattern_name("FortiGate-40F", {"bb1", "LTE"}, [], spec), "Extra Small")
        self.assertEqual(derive_template_status("insync", "nomod"), "synchronized")
        self.assertEqual(derive_template_status("insync", "mod"), "modified")
        self.assertEqual(derive_template_status("outofsync", "nomod"), "out of sync")
        with mock.patch.dict(os.environ, {"FMG_ENABLED": "false", "FMG_INTERVAL": "60"}, clear=False):
            engine, _registry = build()
            fmg = next(c for c in engine.collectors if c.name == "fortimanager")
            self.assertEqual(fmg.interval, 60)
        with mock.patch.dict(os.environ, {"FMG_ENABLED": "false", "FMG_INTERVAL": "15"}, clear=False):
            engine, _registry = build()
            fmg = next(c for c in engine.collectors if c.name == "fortimanager")
            self.assertEqual(fmg.interval, 60)

    def test_live_shape_counts_ha_members_and_extenders(self):
        calls = []

        def fmg_router(method, url, **kw):
            if not url.endswith("/jsonrpc"):
                return Resp("no", 404)
            u = kw["json"]["params"][0]["url"]
            calls.append(u)
            if u == "/sys/login/user":
                return _rpc_ok(u, {})
            if u == "/sys/logout":
                return _rpc_ok(u, {})
            if u == "/sys/status":
                return _rpc_ok(u, {"Version": "v7.6.8", "Hostname": "fmg", "Serial Number": "FMGVM"})
            if u == "/dvmdb/adom":
                return _rpc_ok(u, [
                    {"name": "root"}, {"name": "FortiAnalyzer"}, {"name": "pnp-sa"},
                    {"name": "pnp-eu"}, {"name": "lab-1"},
                ])
            if u == "/dvmdb/adom/pnp-sa/device":
                return _rpc_ok(u, [
                    {"name": "edge-40", "ip": "10.0.0.1", "sn": "FGT40F0001", "conn_status": 1, "conf_status": 1,
                     "db_status": 0, "os_ver": 7, "mr": 6, "patch": 8, "platform_str": "FortiGate-40F", "ha_mode": 0},
                    {"name": "ha-60", "ip": "10.0.0.2", "sn": "FGT60FPRI", "conn_status": 1, "conf_status": 1,
                     "db_status": 0, "os_ver": 7, "mr": 4, "patch": 3, "platform_str": "FortiGate-60F", "ha_mode": 1,
                     "ha_slave": [
                         {"sn": "FGT60FPRI", "role": "master", "platform_str": "FortiGate-60F"},
                         {"sn": "FGT60FSEC", "role": "slave", "platform_str": "FortiGate-60E"},
                     ]},
                    {"name": "ha-100", "ip": "10.0.0.3", "sn": "FG100FPRI", "conn_status": 2, "conf_status": 2,
                     "db_status": 0, "os_ver": 7, "mr": 2, "patch": 1, "platform_str": "FortiGate-100F", "ha_mode": "AP",
                     "ha_slave": [{"sn": "FG100FSEC", "role": "slave"}]},
                    {"name": "ce36-ferndalemall-cloth-gp-jhb", "ip": "10.0.0.4", "sn": "FGVM1", "conn_status": 1,
                     "conf_status": 7, "db_status": 0, "platform_id": 15, "ha_mode": "standalone"},
                ])
            if u == "/dvmdb/adom/pnp-eu/device":
                return _rpc_ok(u, [
                    {"name": "eu-30", "ip": "10.1.0.1", "sn": "FGT30E1", "conn_status": 1, "conf_status": 1,
                     "db_status": 0, "os_ver": "7.0.12", "platform_str": "FortiGate-30E", "ha_mode": 0},
                    {"name": "eu-down", "ip": "10.1.0.2", "sn": "FGT200F1", "conn_status": 1, "conf_status": 1,
                     "db_status": 0, "os_ver": 7, "mr": 6, "patch": 4, "platform_str": "FortiGate-200F", "ha_mode": 0},
                ])
            if u == "/pm/config/adom/pnp-sa/obj/extension-controller/extender":
                return _rpc_ok(u, [
                    {"name": "ext-a", "id": "FX201E0000000001", "ext-name": "site-a", "authorized": "enable",
                     "_scope": [{"name": "edge-40", "vdom": "root"}]},
                    {"name": "ext-b", "id": "FX201E0000000002", "authorized": "disable"},
                ])
            if u == "/pm/config/adom/pnp-eu/obj/extender-controller/extender":
                return _rpc_ok(u, [{"id": 3, "name": "wan-prof", "extension": "wan-extension"}])
            if u == "/dvmdb/adom/pnp-eu/extender":
                return _rpc_ok(u, [])
            if u == "/pm/config/device/eu-30/vdom/root/extender-controller/extender":
                return _rpc_ok(u, [
                    {"name": "ext-c", "id": "FXE11F0000000009", "ext-name": "branch", "authorized": "enable"},
                    {"name": "ext-d", "sn": "FXE21F0000000003", "model": "FXTE21F", "status": "up"},
                ])
            if u == "/pm/wanprof/adom/pnp-sa":
                return _rpc_ok(u, [{
                    "name": "branch",
                    "scope member": [
                        {"name": "edge-40", "vdom": "root"},
                        {"name": "ha-100", "vdom": "root", "status": "modified"},
                    ],
                }])
            if u == "/pm/wanprof/adom/pnp-eu":
                return _rpc_ok(u, [])
            if u == "/pm/pkg/adom/pnp-sa":
                return _rpc_ok(u, [{
                    "name": "branch-pkg",
                    "scope member": [{"name": "edge-40", "vdom": "root", "status": "installed"}],
                }])
            if u == "/pm/pkg/adom/pnp-eu":
                return _rpc_ok(u, [])
            if u == "/pm/config/device/edge-40/vdom/root/system/sdwan/members":
                return _rpc_ok(u, [
                    {"interface": "wan1", "zone": "virtual-wan-link", "comment": "bb1"},
                    {"interface": "lte1", "zone": "virtual-wan-link", "comment": ""},
                ])
            if u == "/pm/config/device/edge-40/global/system/interface":
                return _rpc_ok(u, [
                    {"name": "wan1", "alias": "do-not-use-alias", "description": "Liquid Fiber"},
                    {"name": "lte1", "alias": "also-ignore", "description": "Vodacom MW"},
                ])
            if u == "/pm/config/device/ha-60/vdom/root/system/sdwan/members":
                return _rpc_ok(u, [
                    {"interface": "wan1", "zone": "underlay", "comment": ""},
                    {"interface": "wan2", "zone": "underlay", "comment": ""},
                    {"interface": "mpls1", "zone": "underlay", "comment": "mpls"},
                ])
            if u == "/pm/config/device/eu-30/vdom/root/system/sdwan/members":
                return _rpc_ok(u, [{"interface": "vsat1", "zone": "virtual-wan-link", "comment": ""}])
            if u == "/pm/config/device/eu-30/global/system/interface":
                return _rpc_ok(u, [{"name": "vsat1", "alias": "Paratus VSAT", "description": ""}])
            if u.startswith("/pm/config/device/eu-down/") and "sdwan/members" in u:
                return Resp({"result": [{"status": {"code": -1, "message": "permission"}, "url": u}]})
            return _rpc_bad(u)

        env = _fmg_env()
        env.pop("FMG_ADOM_EXCLUDE", None)
        with mock.patch.dict(os.environ, env, clear=False), mock.patch(
            "requests.Session.request", side_effect=lambda m, u, **kw: fmg_router(m, u, **kw)
        ):
            os.environ.pop("FMG_ADOM_EXCLUDE", None)
            engine, registry = build()
            engine.run_all_once()
            text = generate_latest(registry).decode()
            extender_calls = [c for c in calls if "extender" in c]
            engine.run_all_once()
            text2 = generate_latest(registry).decode()
            extender_calls_again = [c for c in calls if "extender" in c]

        self.assertEqual(engine.states["fortimanager"].up, 1, engine.states["fortimanager"].last_error)
        adoms = {labels["adom"] for labels, _value in _pairs(text, "fmg_adom_devices")}
        self.assertEqual(adoms, {"pnp-sa", "pnp-eu"})
        self.assertEqual(sample(text, "fmg_devices_by_model", adom="pnp-sa", model="FortiGate-40F"), 1.0)
        self.assertEqual(sample(text, "fmg_devices_by_model", adom="pnp-sa", model="FortiGate-60F"), 1.0)
        self.assertEqual(sample(text, "fmg_devices_by_model", adom="pnp-sa", model="FortiGate-100F"), 1.0)
        self.assertEqual(sample(text, "fmg_devices_by_model", adom="pnp-sa", model="15"), 1.0)
        self.assertIsNone(sample(text, "fmg_devices_by_model", adom="pnp-sa", model="FortiGate-60E"))
        self.assertEqual(sample(text, "fmg_ha_members_by_model", adom="pnp-sa", model="FortiGate-60F"), 1.0)
        self.assertEqual(sample(text, "fmg_ha_members_by_model", adom="pnp-sa", model="FortiGate-60E"), 1.0)
        self.assertEqual(sample(text, "fmg_ha_members_by_model", adom="pnp-sa", model="FortiGate-100F"), 2.0)
        self.assertIsNone(sample(text, "fmg_ha_members_by_model", adom="pnp-sa", model="FortiGate-40F"))
        self.assertEqual(sample(text, "fmg_units_by_model", adom="pnp-sa", model="FortiGate-40F"), 1.0)
        self.assertEqual(sample(text, "fmg_units_by_model", adom="pnp-sa", model="FortiGate-60F"), 1.0)
        self.assertEqual(sample(text, "fmg_units_by_model", adom="pnp-sa", model="FortiGate-60E"), 1.0)
        self.assertEqual(sample(text, "fmg_units_by_model", adom="pnp-sa", model="FortiGate-100F"), 2.0)
        self.assertEqual(sample(text, "fmg_units_by_model", adom="pnp-eu", model="FortiGate-30E"), 1.0)
        self.assertEqual(sample(text, "fmg_units_by_model", adom="pnp-eu", model="FortiGate-200F"), 1.0)
        self.assertEqual(
            sample(text, "fmg_device_info", adom="pnp-sa", device="edge-40", serial="FGT40F0001", model="FortiGate-40F", os_ver="7.6.8", sap_code=""),
            1.0,
        )
        self.assertEqual(
            sample(text, "fmg_device_info", adom="pnp-eu", device="eu-30", serial="FGT30E1", model="FortiGate-30E", os_ver="7.0.12", sap_code=""),
            1.0,
        )
        self.assertEqual(sample(text, "fmg_extenders_by_model", adom="pnp-sa", model="FXT201E"), 2.0)
        self.assertEqual(sample(text, "fmg_extenders_by_model", adom="pnp-eu", model="FXTE11F"), 1.0)
        self.assertEqual(sample(text, "fmg_extenders_by_model", adom="pnp-eu", model="FXTE21F"), 1.0)
        self.assertEqual(
            sample(text, "fmg_extender_info", adom="pnp-sa", device="edge-40", extender="site-a", serial="FX201E0000000001", model="FXT201E", status="enable"),
            1.0,
        )
        self.assertEqual(
            sample(text, "fmg_extender_info", adom="pnp-sa", device="unknown", extender="ext-b", serial="FX201E0000000002", model="FXT201E", status="disable"),
            1.0,
        )
        self.assertEqual(
            sample(text, "fmg_extender_info", adom="pnp-eu", device="eu-30", extender="branch", serial="FXE11F0000000009", model="FXTE11F", status="enable"),
            1.0,
        )
        self.assertEqual(sample(text, "fmg_query_success", query="extenders"), 0.0)
        self.assertTrue(any(c.startswith("/pm/config/device/eu-30/vdom/root/extension-controller/extender") for c in calls))
        self.assertTrue(any(c.startswith("/pm/config/device/eu-30/vdom/root/extender-controller/extender") for c in calls))
        self.assertFalse(any("/extension-controller/extender" in c and "edge-40" in c for c in calls))
        self.assertTrue(any(c == "/pm/config/device/edge-40/vdom/root/system/sdwan/members" for c in calls))
        self.assertEqual(sample(text, "fmg_adom_devices", adom="pnp-sa"), 4.0)
        self.assertEqual(sample(text, "fmg_adom_devices_insync", adom="pnp-sa"), 2.0)
        self.assertEqual(sample(text, "fmg_adom_devices_insync", adom="pnp-eu"), 2.0)
        self.assertEqual(
            sample(
                text, "fmg_device_info", adom="pnp-sa", device="ce36-ferndalemall-cloth-gp-jhb",
                serial="FGVM1", model="15", os_ver="unknown", sap_code="CE36",
            ),
            1.0,
        )
        self.assertEqual(
            sample(
                text, "fmg_device_sync_status", adom="pnp-sa", device="ce36-ferndalemall-cloth-gp-jhb",
                model="15", conn_status="up", conf_status="unknown", db_status="nomod", raw_conf="7", sap_code="CE36",
            ),
            1.0,
        )
        self.assertEqual(
            sample(text, "fmg_device_up_info", adom="pnp-sa", device="edge-40", sap_code="", model="FortiGate-40F"),
            1.0,
        )
        self.assertEqual(
            sample(text, "fmg_sdwan_link_combo_devices", adom="pnp-sa", model="FortiGate-40F", links="bb1,LTE"),
            1.0,
        )
        self.assertEqual(
            sample(text, "fmg_sdwan_link_combo_devices", adom="pnp-sa", model="FortiGate-60F", links="bb1,bb2,MPLS"),
            1.0,
        )
        self.assertEqual(
            sample(
                text, "fmg_device_sdwan_pattern", adom="pnp-sa", device="edge-40",
                model="FortiGate-40F", pattern="Extra Small", links="bb1,LTE",
            ),
            1.0,
        )
        self.assertEqual(
            sample(
                text, "fmg_device_sdwan_pattern", adom="pnp-sa", device="ha-60",
                model="FortiGate-60F", pattern="Large", links="bb1,bb2,MPLS",
            ),
            1.0,
        )
        self.assertEqual(
            sample(
                text, "fmg_device_sdwan_link", adom="pnp-sa", device="edge-40", sap_code="",
                link="bb1", interface="wan1", vendor="Liquid Fiber",
            ),
            1.0,
        )
        self.assertEqual(
            sample(
                text, "fmg_device_sdwan_link", adom="pnp-sa", device="edge-40", sap_code="",
                link="LTE", interface="lte1", vendor="Vodacom MW",
            ),
            1.0,
        )
        self.assertEqual(
            sample(
                text, "fmg_device_sdwan_link", adom="pnp-eu", device="eu-30", sap_code="",
                link="VSAT", interface="vsat1", vendor="unknown",
            ),
            1.0,
        )
        self.assertEqual(
            sample(
                text, "fmg_device_sdwan_pattern", adom="pnp-eu", device="eu-30",
                model="FortiGate-30E", pattern="unclassified", links="VSAT",
            ),
            1.0,
        )
        self.assertEqual(
            sample(text, "fmg_device_sdwan_template_status", adom="pnp-sa", device="edge-40", template="branch", status="synchronized"),
            1.0,
        )
        self.assertEqual(
            sample(text, "fmg_device_sdwan_template_status", adom="pnp-sa", device="ha-100", template="branch", status="modified"),
            1.0,
        )
        self.assertEqual(
            sample(text, "fmg_device_package_status", adom="pnp-sa", device="edge-40", package="branch-pkg", status="synchronized"),
            1.0,
        )
        self.assertEqual(sample(text, "fmg_query_success", query="sdwan_members"), 0.0)
        self.assertEqual(sample(text, "fmg_query_success", query="sdwan_templates"), 1.0)
        self.assertFalse(any("/dvmdb/adom/root/" in c or "/dvmdb/adom/lab-1/" in c for c in calls))
        self.assertEqual(extender_calls_again, extender_calls)
        self.assertEqual(sample(text2, "fmg_extenders_by_model", adom="pnp-sa", model="FXT201E"), 2.0)

    def test_extenders_can_be_disabled(self):
        calls = []

        def fmg_router(method, url, **kw):
            if not url.endswith("/jsonrpc"):
                return Resp("no", 404)
            u = kw["json"]["params"][0]["url"]
            calls.append(u)
            if u == "/sys/login/user":
                return _rpc_ok(u, {})
            if u == "/sys/logout":
                return _rpc_ok(u, {})
            if u == "/sys/status":
                return _rpc_ok(u, {"Version": "v7.6.8", "Hostname": "fmg", "Serial Number": "FMGVM"})
            if u == "/dvmdb/adom":
                return _rpc_ok(u, [{"name": "pnp-sa"}])
            if u.endswith("/device"):
                return _rpc_ok(u, [
                    {"name": "edge-40", "ip": "10.0.0.1", "sn": "FGT40F0001", "conn_status": 1, "conf_status": 1,
                     "db_status": 0, "platform_str": "FortiGate-40F", "ha_mode": 0},
                ])
            return _rpc_bad(u)

        with mock.patch.dict(os.environ, _fmg_env(FMG_EXTENDERS_ENABLED="false"), clear=False), mock.patch(
            "requests.Session.request", side_effect=lambda m, u, **kw: fmg_router(m, u, **kw)
        ):
            os.environ.pop("FMG_ADOM_EXCLUDE", None)
            engine, registry = build()
            engine.run_all_once()
            text = generate_latest(registry).decode()
        self.assertEqual(engine.states["fortimanager"].up, 1, engine.states["fortimanager"].last_error)
        self.assertEqual(sample(text, "fmg_units_by_model", adom="pnp-sa", model="FortiGate-40F"), 1.0)
        self.assertIsNone(sample(text, "fmg_query_success", query="extenders"))
        self.assertFalse(any("extender" in c for c in calls))


def _pairs(text, name):
    found = []
    for fam in text_string_to_metric_families(text):
        for s in fam.samples:
            if s.name == name:
                found.append((dict(s.labels), s.value))
    return found


if __name__ == "__main__":
    unittest.main()
