"""Month store: operating-hour clips, link pairing, SLA math, SQLite restart."""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pyops_exporter.collectors.fortimanager import parse_sdwan_health  # noqa: E402
from pyops_exporter.fazreport import load_event_spec  # noqa: E402
from pyops_exporter.monthstate import (  # noqa: E402
    HoursCalendar,
    SiteTypes,
    SlaRules,
    StateStore,
    availability_percent,
    clip_operating_seconds,
    downtime_bucket,
    is_ha_secondary,
    link_action,
    pair_intervals,
    report_vendor,
    vendor_downtime_stats,
)
from pyops_exporter.sdwan import layout_label, load_pattern_names, load_sdwan_spec  # noqa: E402

CAT = timezone(timedelta(hours=2))


def _ts(year, month, day, hour, minute=0):
    return datetime(year, month, day, hour, minute, tzinfo=CAT).timestamp()


def _all_day():
    day = ["00:00", "24:00"]
    return HoursCalendar(default={"weekday": day, "saturday": day, "sunday": day, "holiday": day})


class PureMath(unittest.TestCase):
    def test_pair_down_up_open_and_degrade(self):
        self.assertEqual(pair_intervals([(0, "down"), (10, "up")], 0, 30), (10, 1, 0))
        self.assertEqual(pair_intervals([(5, "down")], 0, 15), (10, 1, 0))
        self.assertEqual(pair_intervals([(5, "up")], 0, 30), (0, 0, 0))
        self.assertEqual(pair_intervals([(5, "down"), (5, "down"), (15, "up")], 0, 30), (10, 2, 0))
        self.assertEqual(pair_intervals([(0, "sla_fail"), (20, "sla_pass")], 0, 30), (0, 0, 20))
        self.assertEqual(pair_intervals([(0, "down"), (0, "sla_fail"), (10, "up")], 0, 10), (10, 1, 10))

    def test_operating_clip_across_midnight_and_month(self):
        hours = _all_day()

        def spans(day):
            return hours.spans(day, "Supermarket", "")

        start = _ts(2026, 1, 31, 23)
        end = _ts(2026, 2, 1, 1)
        parts = dict(clip_operating_seconds(start, end, spans, CAT))
        self.assertAlmostEqual(parts["2026-01"], 3600, places=3)
        self.assertAlmostEqual(parts["2026-02"], 3600, places=3)

        shop = HoursCalendar(default={
            "weekday": ["08:00", "18:00"],
            "saturday": ["08:00", "18:00"],
            "sunday": ["08:00", "18:00"],
            "holiday": ["00:00", "00:00"],
        })

        def shop_spans(day):
            return shop.spans(day, "Supermarket", "")

        # 2026-01-16 is a Friday. 17:30 through Saturday 09:30.
        start = _ts(2026, 1, 16, 17, 30)
        end = _ts(2026, 1, 17, 9, 30)
        self.assertAlmostEqual(sum(s for _, s in clip_operating_seconds(start, end, shop_spans, CAT)), 120 * 60, places=3)

        wrap = HoursCalendar(default={
            "weekday": ["22:00", "02:00"], "saturday": ["22:00", "02:00"],
            "sunday": ["22:00", "02:00"], "holiday": ["22:00", "02:00"],
        })

        def wrap_spans(day):
            return wrap.spans(day, "Supermarket", "")

        start = _ts(2026, 1, 16, 23)
        end = _ts(2026, 1, 17, 1)
        self.assertAlmostEqual(sum(s for _, s in clip_operating_seconds(start, end, wrap_spans, CAT)), 2 * 3600, places=3)

        closed = HoursCalendar(
            default={"weekday": ["08:00", "18:00"], "saturday": ["08:00", "18:00"], "sunday": ["08:00", "18:00"], "holiday": ["00:00", "00:00"]},
            holidays={"2026-01-16"},
        )

        def closed_spans(day):
            return closed.spans(day, "Supermarket", "")

        self.assertEqual(clip_operating_seconds(_ts(2026, 1, 16, 10), _ts(2026, 1, 16, 12), closed_spans, CAT), [])

    def test_buckets_availability_and_vendor_hours(self):
        self.assertEqual(downtime_bucket(0), "zero")
        self.assertEqual(downtime_bucket(10), "0_30")
        self.assertEqual(downtime_bucket(30), "30_240")
        self.assertEqual(downtime_bucket(240), "30_240")
        self.assertEqual(downtime_bucket(241), "gt_240")
        self.assertEqual(availability_percent(1000, 10), 99.0)
        self.assertEqual(availability_percent(1000, 5), 99.5)
        self.assertIsNone(availability_percent(0, 0))
        stats = vendor_downtime_stats([60, 120], 4)
        self.assertAlmostEqual(stats["total"], 3.0)
        self.assertAlmostEqual(stats["max"], 2.0)
        self.assertAlmostEqual(stats["avg"], 0.75)
        sla = SlaRules(default_percent=99.5, lines={"LTE": 99.0})
        self.assertEqual(sla.breach("bb1", 99.4), 1)
        self.assertEqual(sla.breach("bb1", 99.5), 0)
        self.assertEqual(sla.breach("LTE", 99.4), 0)
        self.assertEqual(sla.breach("bb1", None), 0)

    def test_site_type_and_ha_secondary(self):
        types = SiteTypes(rules=[
            ("Clothing", __import__("re").compile(r"cloth|clothing", __import__("re").I)),
            ("DC/Hub", __import__("re").compile(r"hub|\bdc\b|\bro\b", __import__("re").I)),
        ], fallback="Supermarket")
        self.assertEqual(types.of("ce36-ferndalemall-cloth-gp-jhb"), "Clothing")
        self.assertEqual(types.of("pnp-hub-01"), "DC/Hub")
        self.assertEqual(types.of("ordinary-store"), "Supermarket")
        self.assertFalse(is_ha_secondary({"sn": "PRI", "ha_slave": [{"sn": "PRI", "role": "master"}, {"sn": "SEC", "role": "slave"}]}))
        self.assertTrue(is_ha_secondary({"sn": "SEC", "ha_slave": [{"sn": "PRI", "role": "master"}, {"sn": "SEC", "role": "slave"}]}))
        self.assertFalse(is_ha_secondary({"sn": "ALONE"}))


class StorePersistence(unittest.TestCase):
    def _store(self, path, months=3):
        return StateStore(path, tz=CAT, months=months, max_gap=10**9)

    def test_site_minutes_survive_restart_and_month_split(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.db")
            start = _ts(2026, 1, 31, 23)
            store = self._store(path)
            site = {"device": "ce36-cloth", "adom": "pnp", "up": False, "secondary": False}
            store.observe_sites([site], start, hours=_all_day(), types=SiteTypes(fallback="Clothing"))
            store.observe_sites([site], start + 7200, hours=_all_day(), types=SiteTypes(fallback="Clothing"))
            store.close()
            again = self._store(path)
            rows = {
                month: (op, down)
                for month, op, down in again._db.execute(
                    "SELECT month, operating_minutes, downtime_minutes FROM site_month ORDER BY month"
                )
            }
            self.assertAlmostEqual(rows["2026-01"][0], 60, places=3)
            self.assertAlmostEqual(rows["2026-01"][1], 60, places=3)
            self.assertAlmostEqual(rows["2026-02"][0], 60, places=3)
            self.assertAlmostEqual(rows["2026-02"][1], 60, places=3)
            again.observe_sites(
                [{"device": "ce36-cloth", "adom": "pnp", "up": True}],
                start + 7200 + 60,
                hours=_all_day(),
                types=SiteTypes(fallback="Clothing"),
            )
            events = again._db.execute(
                "SELECT down_events FROM site_month WHERE month='2026-02'"
            ).fetchone()[0]
            self.assertEqual(events, 0)
            up_then_down = {"device": "ab12-shop", "adom": "pnp", "up": True}
            again.observe_sites([up_then_down], start + 8000, hours=_all_day(), types=SiteTypes(fallback="Supermarket"))
            again.observe_sites(
                [{"device": "ab12-shop", "adom": "pnp", "up": False}],
                start + 8600,
                hours=_all_day(),
                types=SiteTypes(fallback="Supermarket"),
            )
            downs = again._db.execute(
                "SELECT down_events FROM site_month WHERE device='ab12-shop'"
            ).fetchone()[0]
            self.assertEqual(downs, 1)
            again.close()

    def test_link_intervals_dedup_and_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.db")
            spec = load_event_spec()
            sdwan = load_sdwan_spec()
            t0 = _ts(2026, 3, 10, 12)
            down = {
                "devname": "ab12-edge", "devid": "FGT1", "subtype": "sdwan",
                "logdesc": "Member status changed", "status": "down",
                "msg": "Member(wan1): status changed from up to down",
                "interface": "wan1", "member": "wan1", "alias": "ignore-alias", "description": "Vodacom MW",
                "logid": "1", "eventtime": int(t0 * 1_000_000_000),
            }
            up = dict(down, status="up", msg="Member(wan1): status changed from down to up", eventtime=int((t0 + 600) * 1_000_000_000), logid="2")
            store = self._store(path)
            store.ingest_logs({"pnp": [down, up]}, {}, spec, sdwan, CAT, {"bb1"}, {"lte"}, t0 + 600)
            store.ingest_logs({"pnp": [down, up]}, {}, spec, sdwan, CAT, {"bb1"}, {"lte"}, t0 + 600)
            row = store._db.execute(
                "SELECT downtime_minutes, down_events, vendor FROM link_month"
            ).fetchone()
            self.assertAlmostEqual(row[0], 10, places=3)
            self.assertEqual(row[1], 1)
            self.assertEqual(row[2], "Vodacom MW")
            self.assertEqual(link_action(down, spec, "Member(wan1): status changed from up to down"), "down")
            sla = dict(down, logdesc="SD-WAN SLA notification", msg="member lte1 SLA failed", status="fail", interface="lte1", member="lte1")
            self.assertEqual(link_action(sla, spec, "member lte1 SLA failed"), "sla_fail")
            store.close()

            still_down = dict(down, logid="9", eventtime=int((t0 + 1000) * 1_000_000_000))
            store = self._store(path)
            store.ingest_logs({"pnp": [still_down]}, {}, spec, sdwan, CAT, {"bb1"}, {"lte"}, t0 + 1000)
            store.close()
            store = self._store(path)
            fams = store.refresh(t0 + 1600)
            names = {fam.name for fam in fams}
            self.assertIn("pyops_link_downtime_minutes", names)
            minutes = store._db.execute(
                "SELECT SUM(downtime_minutes) FROM link_month WHERE line='bb1'"
            ).fetchone()[0]
            self.assertGreater(minutes, 10)
            store.close()

    def test_vendor_qty_and_old_month_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.db")
            spec = load_sdwan_spec()
            now = _ts(2026, 6, 2, 9)
            store = self._store(path, months=1)
            store.set_inventory(
                [
                    {"device": "ab12-edge", "adom": "pnp", "line": "bb1", "interface": "wan1", "description": "Liquid Fiber"},
                    {"device": "ab12-edge", "adom": "pnp", "line": "LTE", "interface": "fext", "description": ""},
                ],
                [{"device": "cd34-shop", "adom": "pnp", "name": "FX1"}],
                spec,
                now,
                {"bb1", "bb2", "bb-vsat"},
                {"lte"},
            )
            vendors = sorted(row[0] for row in store._db.execute("SELECT vendor FROM inventory"))
            self.assertEqual(vendors, ["Fortigate LTE", "Fortigate LTE", "Liquid Fiber"])
            self.assertEqual(report_vendor("Vodacom MW", "wan1", "bb1", spec), "Vodacom MW")
            self.assertEqual(report_vendor("Some Local ISP", "wan1", "bb1", spec), "Some Local ISP")
            self.assertEqual(report_vendor("", "wan1", "bb1", spec), "unknown")
            self.assertEqual(report_vendor("", "fext", "LTE", spec), "Fortigate LTE")
            self.assertEqual(report_vendor("", "lte1", "LTE", spec), "unknown")
            store._db.execute(
                "INSERT INTO site_month (month, adom, device, site, sap_code, site_type, operating_minutes) VALUES ('2026-04','pnp','old','old','','Supermarket',5)"
            )
            store.refresh(now)
            months = [row[0] for row in store._db.execute("SELECT DISTINCT month FROM site_month")]
            self.assertNotIn("2026-04", months)
            text_names = {fam.name for fam in store.refresh(now)}
            self.assertIn("pyops_vendor_links", text_names)
            self.assertIn("pyops_vendor_downtime_hours_total", text_names)
            store.close()


class Labels(unittest.TestCase):
    def test_layout_name_falls_back_to_raw_combo(self):
        spec = load_sdwan_spec()
        names = load_pattern_names()
        self.assertEqual(layout_label("FortiGate-40F", {"bb1", "LTE"}, spec, names), "Extra Small")
        self.assertEqual(layout_label("FortiGate-30E", {"VSAT"}, spec, names), "VSAT")

    def test_health_payload(self):
        rows = parse_sdwan_health({
            "results": {"HC": {"wan1": {"status": "down", "sla_targets_met": [0]}, "wan2": {"status": "up", "sla_targets_met": [1]}}}
        })
        by = {row["interface"]: row for row in rows}
        self.assertEqual(by["wan1"]["status"], "down")
        self.assertFalse(by["wan1"]["sla_met"])
        self.assertEqual(by["wan2"]["status"], "up")
        self.assertTrue(by["wan2"]["sla_met"])


class ProbeMask(unittest.TestCase):
    def test_session_substring_is_not_masked(self):
        scripts = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
        sys.path.insert(0, scripts)
        import probe_endpoints

        self.assertTrue(probe_endpoints.is_secret_key("session"))
        self.assertTrue(probe_endpoints.is_secret_key("Password"))
        self.assertTrue(probe_endpoints.is_secret_key("api-key"))
        self.assertTrue(probe_endpoints.is_secret_key("token"))
        self.assertFalse(probe_endpoints.is_secret_key("sessions"))
        self.assertFalse(probe_endpoints.is_secret_key("session_pass"))
        self.assertFalse(probe_endpoints.is_secret_key("session_block"))
        self.assertFalse(probe_endpoints.is_secret_key("key"))
        masked = probe_endpoints._mask({"session": "abc", "sessions": 12, "session_block": 3, "password": "x"})
        self.assertEqual(masked["session"], "<masked>")
        self.assertEqual(masked["sessions"], 12)
        self.assertEqual(masked["session_block"], 3)
        self.assertEqual(masked["password"], "<masked>")


if __name__ == "__main__":
    unittest.main()
