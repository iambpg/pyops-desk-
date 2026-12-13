"""NetBox switch inventory, lifecycle classes, and Cisco Support API parsing."""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pyops_exporter.ciscoapi import (  # noqa: E402
    get_json,
    parse_coverage_records,
    parse_eox_records,
)
from pyops_exporter.collectors.netbox import device_from_netbox, fetch_switches  # noqa: E402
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
        self.assertEqual(spec.classify("", "C9200L-24P-4G"), "new")
        self.assertEqual(spec.classify("WS-C9999", "mystery"), "other")
        hit = spec.lookup("SG300-28PP-K9", "")
        self.assertIsNotNone(hit)
        self.assertEqual(datetime.fromtimestamp(hit.end_of_sale, timezone.utc).date().isoformat(), "2018-10-04")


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


if __name__ == "__main__":
    unittest.main()
