"""NetBox switch inventory, lifecycle classes, and Cisco Support API parsing."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pyops_exporter.ciscoapi import (  # noqa: E402
    get_json,
    parse_coverage_records,
    parse_eox_records,
)
from pyops_exporter.collectors.netbox import DEFAULT_SWITCH_ROLES, device_from_netbox, fetch_switches  # noqa: E402
from pyops_exporter.http import ApiError  # noqa: E402
from pyops_exporter.lifecycle import SwitchLifecycle, LifecycleEntry, load_lifecycle  # noqa: E402
from pyops_exporter.monthstate import StateStore  # noqa: E402
from pyops_exporter.assetmetrics import asset_families  # noqa: E402

CAT = timezone(timedelta(hours=2))


def _resp(status, body, headers=None):
    class R:
        status_code = status
        text = ""

        def __init__(self):
            self.headers = headers or {}

        def json(self):
            return body

    return R()


class Parse(unittest.TestCase):
    def test_eox_and_coverage_and_rate_limit(self):
        rows = parse_eox_records({
            "EOXRecord": [
                {
                    "EOLProductID": "WS-C2960-24-S",
                    "EndOfSaleDate": {"value": "2014-10-31"},
                    "EndOfSecurityVulSupportDate": {"value": "2017-10-30"},
                    "LastDateOfSupport": {"value": "2019-10-31"},
                    "EOXMigrationDetails": {"MigrationProductId": "C9200L-24P-4G"},
                },
                {"EOLProductID": "MISSING", "EOXError": {"ErrorID": "NO"}, "EOXInputValue": "MISSING"},
            ]
        })
        self.assertEqual(rows[0]["pid"], "WS-C2960-24-S")
        self.assertEqual(rows[0]["migration_pid"], "C9200L-24P-4G")
        self.assertEqual(len(rows), 1)
        cov = parse_coverage_records({
            "serial_numbers": [{
                "sr_no": "FOC1", "is_covered": "YES", "coverage_end_date": "2027-01-01",
                "warranty_end_date": "2026-01-01", "base_pid_list": [{"base_pid": "C9200L-24P-4G"}],
            }]
        })
        self.assertTrue(cov[0]["covered"])
        self.assertEqual(cov[0]["pid"], "C9200L-24P-4G")

        calls = {"n": 0}

        class Sess:
            def get(self, url, headers=None, timeout=None):
                calls["n"] += 1
                if calls["n"] == 1:
                    return _resp(429, {}, {"Retry-After": "0"})
                return _resp(200, {"ok": True})

        with mock.patch("pyops_exporter.ciscoapi.time.sleep"):
            body = get_json(Sess(), "https://apix.cisco.com/x", {}, 5)
        self.assertEqual(body["ok"], True)
        self.assertEqual(calls["n"], 2)

    def test_lifecycle_classes(self):
        spec = load_lifecycle()
        self.assertEqual(spec.classify("WS-C2960-24-S", ""), "legacy")
        self.assertEqual(spec.match("WS-C2960-24-S", ""), ("legacy", "exact"))
        self.assertEqual(spec.classify("", "C9200L-24P-4G"), "new")
        self.assertEqual(spec.match("C9200L-24P-4G", "", announced_eos=True), ("new", "exact"))
        self.assertEqual(spec.match("WS-C9999", "mystery"), ("legacy", "family"))
        self.assertEqual(spec.match("IGPS-9084GP-LA", ""), ("other", ""))
        self.assertEqual(spec.match("C9300-24P", "", announced_eos=True), ("legacy", "eox"))
        self.assertEqual(spec.match("C9300-24P", ""), ("new", "family"))
        self.assertEqual(spec.match("IGPS-9084GP-LA", "", announced_eos=True), ("legacy", "eox"))
        self.assertEqual(spec.match("c9606r", ""), ("new", "family"))
        hit = spec.lookup("SG300-28PP", "")
        self.assertIsNotNone(hit)
        self.assertEqual(hit.model, "SG300-28PP-K9")
        self.assertEqual(spec.match("sg300-28pp", ""), ("legacy", "exact"))
        self.assertEqual(datetime.fromtimestamp(hit.end_of_sale, timezone.utc).date().isoformat(), "2018-10-04")


# Part numbers seen on the production NetBox. IGPS-9084GP-LA is the one model
# outside the exact list and the family rules.
SEEN_MODELS = [
    "C9200L-24P-4G", "WS-C2960-24TC-S", "WS-C3560CG-8TC-S", "WS-C2960-24PC-L",
    "WS-C3560CX-8TC-S", "WS-C2960L-24PS-LL", "C1000-24P-4G-L", "WS-C2960+24PC-S",
    "WS-C2960+24PC-L", "WS-C2960-24-S", "C9200L-24P-4X", "WS-C3560X-24T-S",
    "WS-C2960-24LC-S", "C9200L-24PXG-2Y", "WS-C2960-24PC-S", "SG300-28PP",
    "IGPS-9084GP-LA", "WS-C2960+24TC-S", "WS-C2960X-24PD-L", "WS-C2960X-48FPD-L",
    "SG350-28P-K9", "WS-C2950-24", "WS-C2960S-48FPS-L", "WS-C2960-24TC-L",
    "WS-C2960-48PST-L", "C9200L-24P-4G-E", "C9300-24P", "WS-C2960-48PST-S",
    "C9200-24P", "C9500-24Y4C", "WS-C2960-24TT-L", "C9500-48Y4C", "WS-C2960L-24PQ-LL",
    "WS-C3560-24PS-S", "WS-C3560CX-8PC-S", "WS-C3560G-24PS-S", "WS-C3560V2-24PS-S",
    "WS-C3560V2-48PS-S", "WS-C3750X-24T-S", "WS-C3750X-48T-S", "C9200-48P",
    "C9200L-48P-4X", "C9300-24T", "C9300-24UX", "C9300-48T", "C9300X-48TX", "C9606R",
    "WS-C2960+24TC-L", "WS-C2960G-24TC-L", "WS-C2960L-24TS-LL", "WS-C2960X-24PS-L",
    "WS-C2960X-48LPS-L", "WS-C3560CX-12PC-S", "WS-C3560X-24P-S", "WS-C3750X-24P-S",
    "WS-C3750X-48P-S", "WS-C3850-24XS-E",
]
EXACT_NEW = {
    "C9200L-24P-4G", "C9200L-24P-4G-E", "C9200L-24P-4X", "C9200L-48P-4X", "C1000-24P-4G-L",
}
EXACT_LEGACY = {
    "SG300-28PP", "WS-C2960-24-S", "WS-C3560-24PS-S", "WS-C3560CX-8TC-S",
    "WS-C3560G-24PS-S", "WS-C3560V2-24PS-S", "WS-C3560X-24T-S",
}


class LifecycleFamilies(unittest.TestCase):
    def test_seen_models_leave_only_igps_unclassified(self):
        spec = load_lifecycle()
        other = []
        for model in SEEN_MODELS:
            klass, rule = spec.match(model, "")
            if model in EXACT_NEW:
                self.assertEqual((klass, rule), ("new", "exact"), model)
            elif model in EXACT_LEGACY:
                self.assertEqual((klass, rule), ("legacy", "exact"), model)
            elif model.startswith("C9") or model.startswith("C1000"):
                self.assertEqual((klass, rule), ("new", "family"), model)
            elif model.startswith("WS-C") or model.startswith("SG"):
                self.assertEqual((klass, rule), ("legacy", "family"), model)
            else:
                other.append((model, klass, rule))
        self.assertEqual(other, [("IGPS-9084GP-LA", "other", "")])
        self.assertEqual(len(SEEN_MODELS), len(set(SEEN_MODELS)))


class StoreAndNetBox(unittest.TestCase):
    def test_month_snapshot_and_metrics(self):
        life = SwitchLifecycle(by_key={
            "WS-C2960-24-S": LifecycleEntry("WS-C2960-24-S", "legacy", end_of_sale=1, end_of_vuln=2, end_of_hw=3),
        })
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(os.path.join(tmp, "s.db"), tz=CAT, months=4, max_gap=10**9)
            now = datetime(2026, 11, 2, tzinfo=CAT).timestamp()
            devices = [
                {"name": "sw1", "serial": "FOC1", "model": "WS-C2960-24-S", "part_number": "WS-C2960-24-S",
                 "manufacturer": "Cisco", "role": "access-switch", "site": "jhb", "class": "legacy"},
                {"name": "sw2", "serial": "FOC2", "model": "C9200L-24P-4G", "part_number": "C9200L-24P-4G",
                 "manufacturer": "Cisco", "role": "switch", "site": "jhb", "class": "new"},
            ]
            store.snapshot_switches(devices, now)
            later = datetime(2026, 11, 20, tzinfo=CAT).timestamp()
            store.snapshot_switches(devices[:1], later)
            rows = {(m, model): n for m, model, _p, _man, _c, n in store.switch_months()}
            self.assertEqual(rows[("2026-11", "WS-C2960-24-S")], 1)
            self.assertNotIn(("2026-11", "C9200L-24P-4G"), rows)
            store.save_eox([{
                "pid": "WS-C2960-24-S", "end_of_sale": 10, "end_of_vuln": 20, "end_of_hw": 30, "migration_pid": "C9200L-24P-4G",
            }], later)
            store.save_coverage([{
                "serial": "FOC1", "device": "sw1", "model": "WS-C2960-24-S", "pid": "WS-C2960-24-S",
                "covered": False, "contract_end": 40, "warranty_end": 50,
            }], later)
            names = {fam.name for fam in asset_families(store)}
            self.assertIn("pyops_switch_count_month", names)
            self.assertIn("cisco_eox_end_of_hw_support_timestamp_seconds", names)
            self.assertIn("cisco_sn_uncovered_devices", names)
            store.close()
            again = StateStore(os.path.join(tmp, "s.db"), tz=CAT, months=4, max_gap=10**9)
            self.assertEqual(len(again.switch_inventory()), 1)
            self.assertEqual(again.eox_rows()[0]["migration_pid"], "C9200L-24P-4G")
            again.close()

    def test_netbox_pagination_and_active_filter(self):
        pages = {
            "/api/dcim/devices/?status=active&limit=200&role=access-switch": {
                "results": [
                    {"name": "sw1", "serial": "FOC1", "status": {"value": "active"},
                     "device_type": {"model": "Catalyst", "part_number": "WS-C2960-24-S", "manufacturer": {"name": "Cisco"}},
                     "role": {"slug": "access-switch"}, "site": {"name": "jhb"}},
                    {"name": "gone", "serial": "X", "status": {"value": "offline"},
                     "device_type": {"model": "old", "part_number": "OLD"}, "role": {"slug": "access-switch"}},
                ],
                "next": "https://netbox.example/api/dcim/devices/?offset=2",
            },
            "https://netbox.example/api/dcim/devices/?offset=2": {
                "results": [
                    {"name": "sw2", "serial": "FOC2", "status": {"value": "active"},
                     "device_type": {"model": "C9200L-24P-4G", "part_number": "", "manufacturer": {"name": "Cisco"}},
                     "role": {"slug": "access-switch"}},
                ],
                "next": None,
            },
            "/api/dcim/devices/?status=active&limit=200&role=switch": {"results": [], "next": None},
        }

        def get_json(path):
            if path not in pages:
                raise AssertionError(path)
            return pages[path]

        devices, roles = fetch_switches(get_json, ["access-switch", "switch"], "", "")
        self.assertEqual([d["name"] for d in devices], ["sw1", "sw2"])
        self.assertEqual(devices[0]["part_number"], "WS-C2960-24-S")
        self.assertEqual(devices[1]["model"], "C9200L-24P-4G")
        self.assertEqual(roles, ["access-switch"])
        self.assertIsNone(device_from_netbox({"name": "x", "status": {"value": "decommissioned"}, "device_type": {}}))

    def test_default_roles_skip_switch(self):
        self.assertEqual(DEFAULT_SWITCH_ROLES, ("access-switch", "core-switch"))
        seen = []

        def get_json(path):
            seen.append(path)
            return {"results": [], "next": None}

        fetch_switches(get_json, [], "", "")
        self.assertEqual(seen, [
            "/api/dcim/devices/?status=active&limit=200&role=access-switch",
            "/api/dcim/devices/?status=active&limit=200&role=core-switch",
        ])

    def test_http_400_role_is_skipped(self):
        pages = {
            "/api/dcim/devices/?status=active&limit=200&role=switch": ApiError(
                'HTTP 400 from GET /api/dcim/devices/?status=active&limit=200&role=switch: {"role":["Select a valid choice"]}',
            ),
            "/api/dcim/devices/?status=active&limit=200&role=nope": ApiError("rejected", status_code=400),
            "/api/dcim/devices/?status=active&limit=200&role=access-switch": {
                "results": [
                    {"name": "a1", "serial": "S1", "status": {"value": "active"},
                     "device_type": {"model": "C9200-24P", "part_number": "C9200-24P", "manufacturer": {"name": "Cisco"}},
                     "role": {"slug": "access-switch"}},
                    {"name": "gone", "status": {"value": "offline"},
                     "device_type": {"part_number": "OLD"}, "role": {"slug": "access-switch"}},
                ],
                "next": None,
            },
            "/api/dcim/devices/?status=active&limit=200&role=core-switch": {
                "results": [
                    {"name": "c1", "serial": "S2", "status": {"value": "active"},
                     "device_type": {"model": "C9500-24Y4C", "part_number": "C9500-24Y4C", "manufacturer": {"name": "Cisco"}},
                     "role": {"slug": "core-switch"}},
                ],
                "next": None,
            },
        }

        def get_json(path):
            body = pages[path]
            if isinstance(body, Exception):
                raise body
            return body

        with self.assertLogs("pyops_exporter.collectors.netbox", level="WARNING") as caught:
            devices, roles = fetch_switches(get_json, ["switch", "nope", "access-switch", "core-switch"], "", "")
        self.assertEqual([d["name"] for d in devices], ["a1", "c1"])
        self.assertEqual(roles, ["access-switch", "core-switch"])
        text = "\n".join(caught.output)
        self.assertIn("role switch returned HTTP 400, skipping", text)
        self.assertIn("role nope returned HTTP 400, skipping", text)

    def test_http_500_still_fails_the_collection(self):
        def get_json(path):
            if "role=switch" in path:
                raise ApiError("HTTP 500 from GET /api/dcim/devices/", status_code=500)
            return {"results": [], "next": None}

        with self.assertRaises(ApiError):
            fetch_switches(get_json, ["access-switch", "switch", "core-switch"], "", "")

    def test_rule_label_eox_override_and_k9_dates(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(os.path.join(tmp, "s.db"), tz=CAT, months=4, max_gap=10**9)
            now = datetime(2026, 11, 2, tzinfo=CAT).timestamp()
            store.snapshot_switches([
                {"name": "n1", "serial": "", "model": "C9300-24P", "part_number": "C9300-24P",
                 "manufacturer": "Cisco", "role": "access-switch", "site": "", "class": "new"},
                {"name": "n2", "serial": "", "model": "IGPS-9084GP-LA", "part_number": "IGPS-9084GP-LA",
                 "manufacturer": "Cisco", "role": "access-switch", "site": "", "class": "other"},
                {"name": "n3", "serial": "", "model": "SG300-28PP", "part_number": "SG300-28PP",
                 "manufacturer": "Cisco", "role": "access-switch", "site": "", "class": "legacy"},
            ], now)
            store.save_eox([
                {"pid": "C9300-24P", "end_of_sale": 10, "end_of_vuln": None, "end_of_hw": None, "migration_pid": ""},
                {"pid": "SG300-28PP-K9", "end_of_sale": 20, "end_of_vuln": None, "end_of_hw": None, "migration_pid": ""},
            ], now)
            with mock.patch.dict(os.environ, {"CISCO_API_ENABLED": "false"}):
                fams = {fam.name: fam for fam in asset_families(store)}
            by = {s.labels["model"]: (s.labels["class"], s.labels["rule"]) for s in fams["pyops_switch_count_month"].samples}
            self.assertEqual(by["C9300-24P"], ("new", "family"))
            self.assertEqual(by["IGPS-9084GP-LA"], ("other", "none"))
            self.assertEqual(by["SG300-28PP"], ("legacy", "exact"))
            yaml_sale = {
                s.labels["pid"]: s.value
                for s in fams["cisco_eox_end_of_sale_timestamp_seconds"].samples
                if s.labels["source"] == "yaml" and s.labels["pid"] in ("SG300-28PP", "SG300-28PP-K9")
            }
            hit = load_lifecycle().lookup("SG300-28PP", "")
            self.assertEqual(yaml_sale, {"SG300-28PP": hit.end_of_sale})
            with mock.patch.dict(os.environ, {"CISCO_API_ENABLED": "true"}):
                fams = {fam.name: fam for fam in asset_families(store)}
            by = {s.labels["model"]: (s.labels["class"], s.labels["rule"]) for s in fams["pyops_switch_count_month"].samples}
            self.assertEqual(by["C9300-24P"], ("legacy", "eox"))
            self.assertEqual(by["IGPS-9084GP-LA"], ("other", "none"))
            self.assertEqual(by["SG300-28PP"], ("legacy", "exact"))
            api_pids = {
                s.labels["pid"]
                for s in fams["cisco_eox_end_of_sale_timestamp_seconds"].samples
                if s.labels["source"] == "api"
            }
            self.assertIn("SG300-28PP", api_pids)
            self.assertNotIn("SG300-28PP-K9", api_pids)
            self.assertIn("C9300-24P", api_pids)
            store.close()


class _ProbeResp:
    def __init__(self, code, body):
        self.status_code = code
        self.text = body if isinstance(body, str) else json.dumps(body)
        self._body = body if isinstance(body, dict) else {}

    def json(self):
        return self._body


def _probe():
    scripts = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import probe_endpoints
    return probe_endpoints


class ProbeNetBox(unittest.TestCase):
    def test_probe_skips_http_400_and_keeps_other_roles(self):
        probe = _probe()
        seen = []

        class Sess:
            def get(self, url, headers=None, params=None, timeout=None):
                role = (params or {}).get("role")
                seen.append((role, (params or {}).get("status")))
                if role == "switch":
                    return _ProbeResp(400, {"role": ["Select a valid choice. switch is not one of the available choices."]})
                if role == "access-switch":
                    return _ProbeResp(200, {"results": [{
                        "name": "a", "serial": "S",
                        "device_type": {"part_number": "C9200-24P", "model": "C9200-24P"},
                        "role": {"slug": "access-switch"},
                    }], "next": None})
                if role == "core-switch":
                    return _ProbeResp(200, {"results": [{
                        "name": "c",
                        "device_type": {"part_number": "C9500-24Y4C", "model": "C9500-24Y4C"},
                        "role": {"slug": "core-switch"},
                    }], "next": None})
                raise AssertionError(role)

        env = {
            "NETBOX_URL": "https://netbox.example",
            "NETBOX_TOKEN": "secret-token",
            "NETBOX_SWITCH_ROLES": "switch,access-switch,core-switch",
            "NETBOX_VERIFY_SSL": "false",
        }
        buf = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(probe, "session", return_value=Sess()):
            with redirect_stdout(buf):
                probe.probe_netbox_switches()
        out = buf.getvalue()
        self.assertEqual(seen, [("switch", "active"), ("access-switch", "active"), ("core-switch", "active")])
        self.assertIn("warning: role switch returned HTTP 400, skipping", out)
        self.assertIn("devices=2", out)
        self.assertNotIn("secret-token", out)

    def test_probe_stops_on_non_400(self):
        probe = _probe()
        seen = []

        class Sess:
            def get(self, url, headers=None, params=None, timeout=None):
                role = (params or {}).get("role")
                seen.append(role)
                return _ProbeResp(500, "boom")

        env = {
            "NETBOX_URL": "https://netbox.example",
            "NETBOX_TOKEN": "secret-token",
            "NETBOX_SWITCH_ROLES": "access-switch,core-switch",
            "NETBOX_VERIFY_SSL": "false",
        }
        buf = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(probe, "session", return_value=Sess()):
            with redirect_stdout(buf):
                probe.probe_netbox_switches()
        self.assertEqual(seen, ["access-switch"])
        self.assertNotIn("warning:", buf.getvalue())
        self.assertNotIn("devices=", buf.getvalue())

    def test_probe_default_roles(self):
        probe = _probe()
        seen = []

        class Sess:
            def get(self, url, headers=None, params=None, timeout=None):
                seen.append((params or {}).get("role"))
                return _ProbeResp(200, {"results": [], "next": None})

        env = {
            "NETBOX_URL": "https://netbox.example",
            "NETBOX_TOKEN": "t",
            "NETBOX_VERIFY_SSL": "false",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("NETBOX_SWITCH_ROLES", None)
            with mock.patch.object(probe, "session", return_value=Sess()), redirect_stdout(io.StringIO()):
                probe.probe_netbox_switches()
        self.assertEqual(seen, ["access-switch", "core-switch"])


if __name__ == "__main__":
    unittest.main()
