"""WLC SNMP parsing, wireless classification, and NetBox target discovery."""
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pyops_exporter.assetmetrics import _eox  # noqa: E402
from pyops_exporter.collectors.cisco_assets import product_ids  # noqa: E402
from pyops_exporter.collectors.wlc import WlcCollector  # noqa: E402
from pyops_exporter.http import ApiError  # noqa: E402
from pyops_exporter.lifecycle import load_lifecycle, load_wireless_lifecycle  # noqa: E402
from pyops_exporter.monthstate import StateStore  # noqa: E402
from pyops_exporter.wlcparse import (  # noqa: E402
    AP_NAME,
    build_sample,
    families_from_samples,
    index_of,
    model_pid,
    software_version,
)
from pyops_exporter.wlctargets import fetch_wlc_targets, load_wlc_target_file, merge_targets  # noqa: E402

CAT = timezone(timedelta(hours=2))
MAC_A = (0, 23, 1, 2, 3, 4)
MAC_B = (0, 23, 1, 2, 3, 5)


def _sample():
    return build_sample(
        "wlc-jhb",
        "10.1.2.3",
        sysdescr="Cisco IOS Software [Cupertino], C9800-L Software (C9800-L_IOSXE), Version 17.9.4a, RELEASE SOFTWARE",
        model="Cisco C9800-80-K9 Chassis",
        serial="FOC1234",
        ssid_name={(1,): "Corp", (2,): "Guest", (3,): "Corp"},
        ssid_admin={(1,): 1, (2,): 0, (3,): 0},
        ssid_clients={(1,): 9, (2,): 1, (3,): 2},
        ap_name={MAC_A: "ap-a", MAC_B: "ap-b"},
        ap_model={MAC_A: "AIR-CAP3702I-E-K9", MAC_B: "C9120AXI-E"},
        ap_serial={MAC_A: "FCZ1", MAC_B: "FJC2"},
        ap_clients={MAC_A + (0,): 2, MAC_A + (1,): 3, MAC_B + (0,): 4},
        duration=1.5,
    )


def _labels(families):
    out = {}
    for fam in families:
        out[fam.name] = fam.samples
    return out


class ParseAndClass(unittest.TestCase):
    def test_oids_and_version_and_pid(self):
        self.assertEqual(index_of(AP_NAME + MAC_A, AP_NAME), MAC_A)
        self.assertIsNone(index_of(AP_NAME, AP_NAME))
        self.assertEqual(software_version("Cisco Controller 8.10.185.0"), "8.10.185.0")
        self.assertEqual(model_pid("Cisco C9800-80-K9 Chassis"), "C9800-80-K9")
        self.assertEqual(model_pid("AIR-AP1852I-A-K9"), "AIR-AP1852I-A-K9")

    def test_walk_columns_sum_radios_and_ssids(self):
        sample = _sample()
        self.assertEqual(sample.model, "C9800-80-K9")
        self.assertEqual(sample.serial, "FOC1234")
        self.assertEqual(sample.version, "17.9.4a")
        self.assertEqual(sample.client_count, 12)  # 9+1+2, both Corp indexes
        by_name = {ap["name"]: ap for ap in sample.aps}
        self.assertEqual(by_name["ap-a"]["clients"], 5)
        self.assertEqual(by_name["ap-b"]["clients"], 4)
        self.assertEqual(by_name["ap-a"]["model"], "AIR-CAP3702I-E-K9")
        corp = next(row for row in sample.ssids if row["ssid"] == "Corp")
        self.assertEqual(corp["status"], "enabled")
        self.assertEqual(corp["clients"], 11)
        guest = next(row for row in sample.ssids if row["ssid"] == "Guest")
        self.assertEqual(guest["status"], "disabled")

    def test_lwapp_name_fallback_and_missing_client_table(self):
        sample = build_sample(
            "wlc-ct",
            "10.2.2.2",
            sysdescr="Cisco Controller",
            model="AIR-CT5508-K9",
            serial="ABC",
            ssid_name={(1,): "Corp"},
            ssid_admin={(1,): 1},
            ssid_clients={},
            ap_name={},
            ap_model={MAC_A: "AIR-AP3802I-B-K9"},
            ap_serial={MAC_A: "SER"},
            ap_clients={},
            cl_ap_name={MAC_A: "lobby"},
            mobile_count=7,
        )
        self.assertEqual(sample.aps[0]["name"], "lobby")
        self.assertEqual(sample.aps[0]["model"], "AIR-AP3802I-B-K9")
        self.assertEqual(sample.client_count, 7)
        self.assertEqual(sample.version, "Cisco Controller")

    def test_metrics_classification_and_no_client_macs(self):
        spec = load_wireless_lifecycle()
        sample = _sample()
        fams = _labels(families_from_samples([sample], spec, set()))
        info = fams["wlc_info"][0]
        self.assertEqual(info.labels["wlc"], "wlc-jhb")
        self.assertEqual(info.labels["ip"], "10.1.2.3")
        self.assertEqual(info.labels["class"], "new")
        self.assertEqual(info.labels["rule"], "family")
        self.assertEqual(info.labels["version"], "17.9.4a")
        models = {s.labels["model"]: (s.value, s.labels["class"]) for s in fams["wlc_ap_model_count"]}
        self.assertEqual(models["AIR-CAP3702I-E-K9"], (1, "legacy"))
        self.assertEqual(models["C9120AXI-E"], (1, "new"))
        clients = {s.labels["ap"]: s.value for s in fams["wlc_ap_clients"]}
        self.assertEqual(clients["ap-a"], 5)
        self.assertEqual(fams["wlc_client_count"][0].value, 12)
        self.assertEqual(fams["wlc_ap_count"][0].value, 2)
        self.assertEqual(fams["wlc_scrape_success"][0].value, 1)
        blob = " ".join(
            f"{key}={value}"
            for samples in fams.values()
            for sample in samples
            for key, value in sample.labels.items()
        )
        self.assertNotIn("client", blob)
        self.assertNotIn("aa:bb:cc", blob)
        for sample in fams["wlc_ssid_info"]:
            self.assertNotIn(":", sample.labels["ssid"])

    def test_family_rules_and_eox_override(self):
        spec = load_wireless_lifecycle()
        self.assertEqual(spec.classify("AIR-CAP3702I-E-K9", ""), "legacy")
        self.assertEqual(spec.classify("AIR-AP1852I-A-K9", ""), "legacy")
        self.assertEqual(spec.classify("AIR-AP2802I-B-K9", ""), "legacy")
        self.assertEqual(spec.classify("AIR-AP3802I-E-K9", ""), "legacy")
        self.assertEqual(spec.classify("C9120AXI-E", ""), "new")
        self.assertEqual(spec.classify("CW9166I-B", ""), "new")
        self.assertEqual(spec.classify("AIR-CT5508-K9", ""), "legacy")
        self.assertEqual(spec.classify("C9800-L-K9", ""), "new")
        self.assertEqual(spec.classify("AIR-AP4800-B-K9", ""), "other")
        self.assertEqual(spec.match("C9120AXI-E", "", announced_eos=True), ("legacy", "eox"))
        self.assertEqual(spec.match("C9800-80-K9", "", announced_eos=True), ("legacy", "eox"))

    def test_exact_yaml_wins_and_date_is_published(self):
        text = """
family:
  legacy:
    - "^AIR-CAP"
new:
  - model: AIR-CAP3702I-E-K9
    end_of_sale: 2030-01-15
    end_of_vulnerability_support: 2031-01-15
    end_of_hw_support: 2035-01-31
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wireless_lifecycle.yaml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            spec = load_wireless_lifecycle(path)
            self.assertEqual(spec.classify("AIR-CAP3702I-E-K9", ""), "new")
            self.assertEqual(spec.match("AIR-CAP3702I-E-K9", ""), ("new", "exact"))
            store = StateStore(os.path.join(tmp, "state.db"), tz=CAT)
            store.snapshot_wireless_pids(["AIR-CAP3702I-E-K9"], 1_700_000_000)
            fams = {fam.name: fam for fam in _eox(store, load_lifecycle(), [], extra=[spec])}
            hits = [
                s for s in fams["cisco_eox_end_of_sale_timestamp_seconds"].samples
                if s.labels["pid"] == "AIR-CAP3702I-E-K9" and s.labels["source"] == "yaml"
            ]
            self.assertEqual(len(hits), 1)
            self.assertGreater(hits[0].value, 1_800_000_000)


class NetBoxTargets(unittest.TestCase):
    def test_pagination_prefix_and_skips(self):
        pages = {
            "/api/dcim/devices/?status=active&limit=200&role=wireless-controller": {
                "results": [
                    {"name": "wlc-a", "status": {"value": "active"}, "primary_ip4": {"address": "10.1.2.3/24"}},
                    {"name": "wlc-down", "status": {"value": "offline"}, "primary_ip4": {"address": "10.9.9.9/24"}},
                    {"name": "", "primary_ip4": {"address": "10.0.0.1/32"}},
                    {"name": "wlc-noip", "status": "active", "primary_ip4": None},
                ],
                "next": "https://netbox.example/api/dcim/devices/?offset=200",
            },
            "https://netbox.example/api/dcim/devices/?offset=200": {
                "results": [
                    {"name": "wlc-b", "primary_ip4": {"display": "10.4.5.6/24"}},
                ],
                "next": None,
            },
        }

        def get_json(path):
            return pages[path]

        rows = fetch_wlc_targets(get_json, "wireless-controller")
        self.assertEqual(
            [(row["name"], row["ip"]) for row in rows],
            [("wlc-a", "10.1.2.3"), ("wlc-noip", ""), ("wlc-b", "10.4.5.6")],
        )

    def test_http_400_skips_and_other_errors_raise(self):
        def bad(path):
            raise ApiError("HTTP 400 role", status_code=400)

        self.assertEqual(fetch_wlc_targets(bad, "missing-role"), [])

        def worse(path):
            raise ApiError("HTTP 500 boom", status_code=500)

        with self.assertRaises(ApiError):
            fetch_wlc_targets(worse, "wireless-controller")

    def test_yaml_overrides_and_fills_ip(self):
        netbox = [
            {"name": "wlc-a", "ip": "10.1.2.3"},
            {"name": "wlc-noip", "ip": ""},
            {"name": "wlc-b", "ip": "10.4.5.6"},
        ]
        extra = [
            {"name": "wlc-a", "ip": "10.9.9.1"},
            {"name": "wlc-extra", "ip": "10.8.8.8/32"},
            {"name": "wlc-noip", "ip": "10.7.7.7"},
        ]
        merged = merge_targets(netbox, extra)
        self.assertEqual(
            merged,
            [
                {"name": "wlc-a", "ip": "10.9.9.1"},
                {"name": "wlc-noip", "ip": "10.7.7.7"},
                {"name": "wlc-b", "ip": "10.4.5.6"},
                {"name": "wlc-extra", "ip": "10.8.8.8"},
            ],
        )

    def test_yaml_file_and_product_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wlc_targets.yaml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("targets:\n  - name: extra\n    ip: 10.1.1.1/24\n  - name: nope\n")
            rows = load_wlc_target_file(path)
            self.assertEqual(rows, [{"name": "extra", "ip": "10.1.1.1"}])
            store = StateStore(os.path.join(tmp, "state.db"), tz=CAT)
            store.snapshot_wireless_pids(["C9800-80-K9", "unknown", "C9800-80-K9", "AIR-CAP3702I-E-K9"], 10)
            self.assertEqual(store.wireless_pids(), ["AIR-CAP3702I-E-K9", "C9800-80-K9"])
            self.assertEqual(
                product_ids([{"part_number": "C9200-24P"}, {"part_number": "unknown"}], store.wireless_pids()),
                ["AIR-CAP3702I-E-K9", "C9200-24P", "C9800-80-K9"],
            )


class CollectorAndProbe(unittest.TestCase):
    def test_collect_stores_pids_from_mocked_snmp(self):
        sample = _sample()
        failed = build_sample("wlc-slow", "10.9.9.9", up=0, success=0, duration=3, error="timeout")

        async def fake_poll(targets, cfg):
            self.assertEqual(cfg["community"], "publicsecret")
            self.assertNotIn("publicsecret", str(targets))
            return [sample, failed]

        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(os.path.join(tmp, "state.db"), tz=CAT)
            env = {
                "WLC_SNMP_COMMUNITY": "publicsecret",
                "WLC_SNMP_VERSION": "2c",
                "CISCO_API_ENABLED": "false",
            }
            with mock.patch.dict(os.environ, env), \
                    mock.patch("pyops_exporter.collectors.wlc.poll_targets", fake_poll), \
                    mock.patch("pyops_exporter.collectors.wlc.get_store", return_value=store), \
                    mock.patch.object(WlcCollector, "_targets", return_value=[
                        {"name": "wlc-jhb", "ip": "10.1.2.3"},
                        {"name": "wlc-slow", "ip": "10.9.9.9"},
                    ]):
                fams = _labels(WlcCollector({}).collect())
            self.assertEqual(store.wireless_pids(), ["AIR-CAP3702I-E-K9", "C9120AXI-E", "C9800-80-K9"])
            ups = {s.labels["wlc"]: s.value for s in fams["wlc_up"]}
            self.assertEqual(ups, {"wlc-jhb": 1, "wlc-slow": 0})
            self.assertEqual(len(fams["wlc_ap_clients"]), 2)
            rendered = " ".join(str(s.labels) + str(s.value) for samples in fams.values() for s in samples)
            self.assertNotIn("publicsecret", rendered)

    def test_probe_lists_targets_without_token(self):
        scripts = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
        if scripts not in sys.path:
            sys.path.insert(0, scripts)
        import probe_endpoints

        class Sess:
            def get(self, url, headers=None, params=None, timeout=None):
                self.headers = headers
                self.params = params

                class Resp:
                    status_code = 200

                    def json(self):
                        return {"results": [{
                            "name": "wlc-a",
                            "status": {"value": "active"},
                            "primary_ip4": {"address": "10.1.2.3/24"},
                        }], "next": None}

                return Resp()

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wlc_targets.yaml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("targets:\n  - name: wlc-a\n    ip: 10.9.9.9\n  - name: wlc-yaml\n    ip: 10.8.8.8\n")
            env = {
                "NETBOX_URL": "https://netbox.example",
                "NETBOX_TOKEN": "secret-token",
                "NETBOX_VERIFY_SSL": "false",
                "WLC_ROLE": "wireless-controller",
                "WLC_TARGETS_FILE": path,
            }
            buf = io.StringIO()
            with mock.patch.dict(os.environ, env), mock.patch.object(probe_endpoints, "session", return_value=Sess()):
                with redirect_stdout(buf):
                    probe_endpoints.probe_wlc_targets()
            out = buf.getvalue()
        self.assertIn("wlc-a  10.9.9.9", out)
        self.assertIn("wlc-yaml  10.8.8.8", out)
        self.assertNotIn("secret-token", out)
        self.assertNotIn("10.1.2.3", out)

    def test_probe_snmp_hides_community(self):
        scripts = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
        if scripts not in sys.path:
            sys.path.insert(0, scripts)
        import probe_endpoints

        def boom(ip):
            raise RuntimeError("auth failed for community publicsecret")

        env = {"WLC_SNMP_COMMUNITY": "publicsecret", "WLC_SNMP_VERSION": "2c"}
        buf = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(probe_endpoints, "_wlc_snmp_summary", boom):
            with redirect_stdout(buf):
                probe_endpoints.probe_wlc_snmp("10.1.1.1")
        out = buf.getvalue()
        self.assertIn("snmp failed:", out)
        self.assertNotIn("publicsecret", out)
        self.assertIn("***", out)


if __name__ == "__main__":
    unittest.main()
