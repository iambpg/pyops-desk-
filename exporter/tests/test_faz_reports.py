"""FortiAnalyzer 7.2 report metrics. Mocked JSON-RPC, no network.

Run:  cd exporter && python -m pytest tests/test_faz_reports.py -q
      cd exporter && python -m unittest tests.test_faz_reports -v
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from prometheus_client import CollectorRegistry, generate_latest  # noqa: E402
from prometheus_client.parser import text_string_to_metric_families  # noqa: E402

from pyops_exporter.fazquery import count_of, percent_of, rows_of, run_fortiview, run_logsearch  # noqa: E402
from pyops_exporter.fazreport import (  # noqa: E402
    aggregate_traffic,
    bytes_of,
    downtime_seconds,
    finalize_events,
    fortiview_records,
    load_event_spec,
    local_range,
    merge_counters,
    parse_event_time,
    reduce_logs,
    render_families,
    select_faz_adoms,
)
from pyops_exporter.fortirpc import FortiRpc  # noqa: E402
from pyops_exporter.http import ApiError  # noqa: E402
from pyops_exporter.main import build  # noqa: E402
from pyops_exporter.sdwan import load_sdwan_spec, vendor_for_text  # noqa: E402
from test_collectors import ENV, Resp, router as base_router, sample  # noqa: E402

CAT = timezone(timedelta(hours=2))
# 2026-12-13 10:00:00 CAT == 08:00:00 UTC
T0 = datetime(2026, 12, 13, 8, 0, 0, tzinfo=timezone.utc).timestamp()
NS = int(T0 * 1_000_000_000)


def _spec():
    return load_event_spec()


def _sdwan():
    return load_sdwan_spec()


def _log(**kw):
    row = {
        "devname": "ab12-edge",
        "devid": "FGT40FTK0001",
        "date": "2026-12-13",
        "time": "10:00:00",
        "eventtime": NS,
        "type": "event",
        "subtype": "system",
        "logdesc": "",
        "msg": "",
        "action": "",
        "logid": "1",
    }
    row.update(kw)
    return row


class TimeAndSelection(unittest.TestCase):
    def test_local_range_is_cat_not_utc(self):
        now = datetime(2026, 12, 13, 18, 0, 0, tzinfo=timezone.utc)
        start, end, start_ts, end_ts = local_range(86400, CAT, now)
        self.assertEqual(end, "2026-12-13 20:00:00")
        self.assertEqual(start, "2026-12-12 20:00:00")
        self.assertAlmostEqual(end_ts - start_ts, 86400, places=3)

    def test_eventtime_nanoseconds_and_local_clock(self):
        spec_tz = CAT
        self.assertAlmostEqual(parse_event_time({"eventtime": NS}, spec_tz), T0, places=3)
        self.assertAlmostEqual(
            parse_event_time({"date": "2026-12-13", "time": "10:00:00"}, spec_tz), T0, places=3
        )

    def test_adom_match_is_case_insensitive_search(self):
        with mock.patch.dict(os.environ, {"FAZ_ADOM_MATCH": "pnp", "FAZ_ADOM_EXCLUDE": "express"}, clear=False):
            picked = select_faz_adoms(["root", "PnP-SA", "pnp-express", "pnp-hubs", "Other"])
        self.assertEqual(picked, ["PnP-SA", "pnp-hubs"])

    def test_live_adom_names_keep_pnp_and_drop_copies(self):
        env = {
            "FAZ_ADOMS": "pnp",
            "FAZ_ADOM_MATCH": "pnp",
            "FAZ_ADOM_EXCLUDE": "closed|duplicates|staging|bp-root",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            picked = select_faz_adoms([
                "pnp", "pnp-closed", "pnp-duplicates", "pnp-staging", "pnp-bp-root", "botswana", "root",
            ])
        self.assertEqual(picked, ["pnp"])

    def test_excludes_logging_link_and_certificate_and_decodes_msg(self):
        spec = _spec()
        self.assertIn("0100022902", spec.exclude_logid)
        self.assertIn("0100022205", spec.exclude_logid)
        start, end = T0 - 3600, T0 + 3600
        reduced = reduce_logs(
            {"pnp": [
                _log(logid="0100022902", logdesc="Device offline", action="disconnect", subtype="system"),
                _log(logid="0100022205", logdesc="Certificate will expire", msg="device down", subtype="system"),
                _log(logid="0100040001", logdesc="Device offline", subtype="system", msg="site%20down"),
                _log(logid="0100040701", logdesc="", msg="System%20power%20lost", subtype="system", action=""),
            ]},
            {"pnp": ({}, set())},
            spec,
            _sdwan(),
            lambda _a, _d: False,
            {"bb1"},
            {"lte"},
            start,
            end,
            start,
            end,
            CAT,
        )
        by_dev = {row["device"]: row for row in reduced["sites"]}
        self.assertEqual(by_dev["ab12-edge"]["availability"], 1)
        self.assertEqual(by_dev["ab12-edge"]["power"], 1)

    def test_yaml_patterns_match_7_2_wording(self):
        spec = _spec()
        self.assertTrue(any(p.search("System power restored") for p in spec.power))
        self.assertTrue(any(p.search("System restarted") for p in spec.reboot))
        self.assertFalse(any(p.search("System performance statistics") for p in spec.reboot))
        self.assertTrue(any(p.search("SD-WAN SLA notification") for p in spec.state_change))
        self.assertFalse(any(p.search("SD-WAN SLA information") for p in spec.state_change))


class DowntimeAndLinks(unittest.TestCase):
    def _reduce(self, logs, adom="pnp-sa"):
        spec = _spec()
        sdwan = _sdwan()
        start, end = T0 - 3600, T0 + 3600
        return reduce_logs(
            {adom: logs},
            {adom: ({"FGT40FTK0001": "ab12-edge"}, {"ab12-edge"})},
            spec,
            sdwan,
            lambda a, d: a == "pnp-hubs" or d == "hub-gw01",
            {"bb1", "bb2", "bb-vsat"},
            {"lte"},
            start,
            end,
            start,
            end,
            CAT,
        )

    def test_pairs_down_up_and_open_down(self):
        down = _log(
            subtype="sdwan", logdesc="Member status changed", action="",
            msg="Member(wan1): status changed from up to down",
            interface="wan1", member="wan1", status="down", alias="Vodacom MW",
            logid="0113022923", eventtime=NS,
        )
        up = _log(
            subtype="sdwan", logdesc="Member status changed",
            msg="Member(wan1): status changed from down to up",
            interface="wan1", member="wan1", status="up", alias="Vodacom MW",
            logid="0113022923", eventtime=int((T0 + 600) * 1_000_000_000),
            time="10:10:00",
        )
        lte = _log(
            devname="cd34-shop", devid="FGT40FTK0002", subtype="sdwan",
            logdesc="SD-WAN SLA notification", msg="member lte1 SLA failed",
            interface="lte1", member="lte1", status="fail", logid="0113022931",
            eventtime=NS,
        )
        power = _log(logdesc="Power supply failed", msg="System power lost", logid="0100020099", action="")
        reboot = _log(logdesc="System restarted", msg="FortiGate started", logid="0100020014", action="")
        perf_hi = _log(
            action="perf-stats", logdesc="System performance statistics",
            cpu=80, mem=40, totalsession=1000, logid="0100040704",
        )
        perf_lo = _log(
            action="perf-stats", logdesc="System performance statistics",
            cpu=20, mem=60, totalsession=500, logid="0100040704",
            eventtime=int((T0 + 300) * 1_000_000_000),
        )
        hub = _log(
            devname="hub-gw01", devid="FGT60FTK0009", action="perf-stats",
            logdesc="System performance statistics", cpu=55, mem=70, totalsession=9000,
            logid="0100040705",
        )
        hub_sla = _log(
            devname="hub-gw01", devid="FGT60FTK0009", subtype="sdwan",
            logdesc="SD-WAN SLA information", interface="wan1", member="wan1",
            latency=12.5, jitter=1.5, packetloss=0.2, logid="0113022925",
            in_util=40, out_util=10,
        )
        reduced = self._reduce([down, up, lte, power, reboot, perf_hi, perf_lo, hub, hub_sla], adom="pnp-hubs")
        final = finalize_events(reduced, 10)
        by_dev = {row["device"]: row for row in final["sites"]}
        self.assertGreaterEqual(by_dev["ab12-edge"]["availability"], 2)
        self.assertEqual(by_dev["ab12-edge"]["power"], 1)
        self.assertEqual(by_dev["ab12-edge"]["reboot"], 1)
        self.assertEqual(by_dev["ab12-edge"]["sap_code"], "AB12")
        links = {(row["member"], row["kind"]): row for row in final["links"]}
        wan = links[("wan1", "broadband")]
        self.assertEqual(wan["downtime"], 600)
        self.assertEqual(wan["events"], 1)
        self.assertEqual(wan["vendor"], "Vodacom MW")
        self.assertEqual(wan["power"], 1)
        lte_row = links[("lte1", "lte")]
        self.assertAlmostEqual(lte_row["downtime"], 3600, places=3)
        self.assertEqual(lte_row["vendor"], "lte1")
        cpu = {row["device"]: row for row in final["perf"]}
        self.assertEqual(cpu["ab12-edge"]["cpu_max"], 80)
        self.assertEqual(cpu["ab12-edge"]["cpu_avg"], 50)
        self.assertEqual(cpu["ab12-edge"]["mem_max"], 60)
        hubs = {row["device"]: row for row in final["hubs"]}
        self.assertEqual(hubs["hub-gw01"]["sess_max"], 9000)
        self.assertEqual(hubs["hub-gw01"]["cpu_max"], 55)
        sla = final["sla"][0]
        self.assertEqual(sla["device"], "hub-gw01")
        self.assertEqual(sla["latency_max"], 12.5)
        self.assertEqual(sla["loss_max"], 0.2)
        util = {(row["member"],): row for row in final["util"]}
        self.assertEqual(util[("wan1",)]["in_max"], 40)
        self.assertEqual(util[("wan1",)]["out_max"], 10)

    def test_open_down_without_prior_up_does_not_invent_time(self):
        self.assertEqual(downtime_seconds([(10, "up"), (20, "down")], 0, 30), (10, 1))
        self.assertEqual(downtime_seconds([(5, "up")], 0, 30), (0, 0))
        self.assertEqual(downtime_seconds([(5, "down"), (5, "down"), (15, "up")], 0, 30), (10, 2))

    def test_top_n_keeps_every_site_and_limits_links(self):
        links = [
            {"adom": "pnp-sa", "device": f"d{i:02d}", "sap_code": "", "link": "bb1", "member": "wan1",
             "vendor": "wan1", "kind": "broadband", "downtime": float(i), "events": i, "power": 0}
            for i in range(12)
        ]
        sites = [{"adom": "pnp-sa", "device": f"d{i:02d}", "sap_code": "", "availability": 1, "power": 0, "reboot": 0} for i in range(12)]
        final = finalize_events({
            "sites": sites, "links": links, "perf": {}, "sla": {}, "util": {},
            "counter_keys": {}, "hub_ids": set(),
        }, 10)
        self.assertEqual(len(final["sites"]), 12)
        self.assertEqual(len(final["links"]), 10)
        self.assertEqual(final["links"][0]["downtime"], 11)

    def test_vendor_rules_and_member_fallback(self):
        spec = _sdwan()
        self.assertEqual(vendor_for_text("Liquid Fiber", spec), "Liquid Fiber")
        self.assertEqual(vendor_for_text("Paratus VSAT", spec), "Paratus VSAT")
        self.assertEqual(vendor_for_text("Vodacom MW", spec), "Vodacom MW")
        self.assertEqual(vendor_for_text("wan1", spec), "")

    def test_counter_counts_a_log_once_and_keeps_power_and_reboot(self):
        seen, totals = {}, {}
        keys = {
            ("power", "pnp-sa", "ab12-edge", "AB12"): [(("power", ("k",)), 100.0)],
            ("reboot", "pnp-sa", "ab12-edge", "AB12"): [(("reboot", ("k",)), 100.0)],
        }
        merge_counters(seen, totals, keys, now=200, keep_s=1000)
        merge_counters(seen, totals, keys, now=200, keep_s=1000)
        self.assertEqual(totals[("power", "pnp-sa", "ab12-edge", "AB12")], 1)
        self.assertEqual(totals[("reboot", "pnp-sa", "ab12-edge", "AB12")], 1)


class _RpcTransport:
    """Stand-in for Client. Records the JSON-RPC body and returns scripted replies."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.payloads = []
        self.session = type("S", (), {"headers": {}})()

    def post_json(self, path, **kw):
        self.payloads.append(kw.get("json") or {})
        if not self.replies:
            raise AssertionError(f"unexpected JSON-RPC {path}")
        return self.replies.pop(0)


# Exact bodies captured from FAZ 7.2.8.
_APIVER3_ERROR = {"error": {"code": -32600, "message": "Invalid Request. "}, "id": 1}
_APIVER3_TID = {"jsonrpc": "2.0", "result": {"tid": 1212065280}, "id": 1}
_APIVER3_POLL = {
    "jsonrpc": "2.0",
    "result": {
        "percentage": 100,
        "return-lines": 2,
        "total-count": 2,
        "data": [
            {"logdesc": "Member status changed", "devname": "ab12-edge"},
            {"logdesc": "System power lost", "devname": "ab12-edge"},
        ],
    },
    "id": 1,
}


class JsonRpcTasks(unittest.TestCase):
    def test_apiver3_error_is_not_a_missing_result(self):
        with self.assertRaises(ApiError) as caught:
            FortiRpc._result(_APIVER3_ERROR, "/logview/adom/pnp-sa/logsearch")
        text = str(caught.exception)
        self.assertIn("-32600", text)
        self.assertIn("Invalid Request", text)
        self.assertNotIn("unexpected", text.lower())

    def test_apiver3_tid_dict_has_no_status_block(self):
        res = FortiRpc._result(_APIVER3_TID, "/logview/adom/pnp-sa/logsearch")
        self.assertEqual(res["tid"], 1212065280)
        poll = FortiRpc._result(_APIVER3_POLL, "/logview/adom/pnp-sa/logsearch/1212065280")
        self.assertEqual(percent_of(poll), 100)
        self.assertEqual(count_of(poll), 2)
        self.assertEqual([row["logdesc"] for row in rows_of(poll)], ["Member status changed", "System power lost"])
        view = FortiRpc._result(
            {"jsonrpc": "2.0", "result": {"percentage": 100, "status": {"code": 0, "message": "succeeded"}, "data": [{"appname": "YouTube", "bandwidth": 5}]}, "id": 1},
            "/fortiview/adom/pnp-sa/top-applications/run/9",
        )
        self.assertEqual(rows_of(view)[0]["appname"], "YouTube")

    def test_every_request_sends_jsonrpc_2_and_delete_uses_it(self):
        logs = _APIVER3_POLL["result"]["data"]
        transport = _RpcTransport([
            {"result": [{"status": {"code": 0, "message": "OK"}}], "session": "SID"},
            _APIVER3_TID,
            {"jsonrpc": "2.0", "result": {"percentage": 40, "return-lines": 0, "total-count": 2, "data": []}, "id": 1},
            _APIVER3_POLL,
            {"jsonrpc": "2.0", "result": {"percentage": 100, "total-count": 2}, "id": 1},
            _APIVER3_POLL,
            {"jsonrpc": "2.0", "result": {}, "id": 1},
            {"result": [{"status": {"code": 0}}]},
        ])
        rpc = FortiRpc(transport, "u", "p")
        with rpc:
            got, truncated = run_logsearch(
                rpc, "pnp-sa", "event", 'subtype=="sdwan"',
                "2026-12-13 08:00:00", "2026-12-13 20:00:00",
                timeout=30, page=50, max_rows=10, pause=lambda _s: None, poll_s=0,
            )
        self.assertEqual([row["logdesc"] for row in got], [row["logdesc"] for row in logs])
        self.assertFalse(truncated)
        self.assertTrue(transport.payloads)
        self.assertTrue(all(body.get("jsonrpc") == "2.0" for body in transport.payloads))
        deleted = [body for body in transport.payloads if body.get("method") == "delete"]
        self.assertEqual(len(deleted), 1)
        self.assertEqual(deleted[0]["params"][0]["url"], "/logview/adom/pnp-sa/logsearch/1212065280")
        self.assertEqual(deleted[0]["jsonrpc"], "2.0")

    def test_collector_marks_the_query_failed_when_add_returns_jsonrpc_error(self):
        sent = []

        def routed(method, url, **kw):
            if url.endswith("/jsonrpc"):
                req = kw["json"]
                sent.append(req)
                if req.get("method") == "add":
                    return Resp(_APIVER3_ERROR)
            return base_router(method, url, **kw)

        env = dict(ENV, FAZ_REPORTS_INLINE="true", FAZ_BACKGROUND="false", FAZ_WORKERS="1")
        with mock.patch.dict(os.environ, env, clear=False), mock.patch("requests.Session.request", side_effect=lambda m, u, **kw: routed(m, u, **kw)):
            with self.assertLogs("pyops_exporter.collectors.fortianalyzer", level="WARNING") as captured:
                engine, registry = build()
                engine.run_all_once()
            text = generate_latest(registry).decode()
        self.assertEqual(engine.states["fortianalyzer"].up, 1, engine.states["fortianalyzer"].last_error)
        self.assertTrue(sent and all(body.get("jsonrpc") == "2.0" for body in sent))
        self.assertEqual(sample(text, "faz_query_success", adom="PnP", query="logsearch_sdwan"), 0.0)
        self.assertEqual(sample(text, "faz_query_success", adom="PnP", query="fortiview_applications"), 0.0)
        self.assertTrue(any("Invalid Request" in line or "-32600" in line for line in captured.output))

    def test_fortiview_percentage_stays_running_at_zero_and_string_numbers(self):
        seen = []

        class Rpc:
            def __init__(self):
                self.steps = ["0", "0", "83", "90", "100"]
                self.n = 0
                self.deleted = []

            def add(self, url, params=None, **kw):
                return {"tid": 1212065280}

            def call(self, method, url, params=None, **kw):
                params = params or {}
                row = {
                    "app_group": "YouTube",
                    "appcat": "Video/Audio",
                    "bandwidth": "5000",
                    "traffic_in": "3000",
                    "traffic_out": "2000",
                    "sessions": "4",
                    "session_block": "1",
                    "session_pass": "3",
                    "num_users": "2",
                    "status": {"code": 0},
                }
                if params.get("limit") == 1:
                    pct = self.steps[self.n]
                    self.n += 1
                    seen.append(pct)
                    data = [row] if pct == "100" else []
                    return {
                        "request-id": 1,
                        "percentage": pct,
                        "status": {"code": 0, "message": "OK"},
                        "data": data,
                        "return-lines": len(data),
                    }
                return {"percentage": "100", "status": {"code": 0}, "data": [row], "return-lines": "1"}

            def delete(self, url, params=None, **kw):
                self.deleted.append(url)
                return {}

        rpc = Rpc()
        rows = run_fortiview(
            rpc, "pnp", "top-applications", "",
            "2026-12-13 19:00:00", "2026-12-13 20:00:00",
            sort="bandwidth", limit=5, timeout=1800, pause=lambda _s: None, poll_s=10,
        )
        self.assertEqual(seen, ["0", "0", "83", "90", "100"])
        self.assertEqual(rows[0]["app_group"], "YouTube")
        parsed = fortiview_records(rows, "app")
        self.assertEqual(parsed[0]["app"], "YouTube")
        self.assertEqual(parsed[0]["bytes"], 5000.0)
        self.assertEqual(parsed[0]["sessions"], 4.0)
        self.assertEqual(rpc.deleted, ["/fortiview/adom/pnp/top-applications/run/1212065280"])
        self.assertEqual(bytes_of({"traffic_in": "3000", "traffic_out": "2000"}), 5000.0)

    def test_result_object_and_list_and_error(self):
        tid = FortiRpc._result({"result": {"tid": 15}}, "/logview/adom/pnp-sa/logsearch")
        self.assertEqual(tid["tid"], 15)
        data = FortiRpc._result(
            {"result": [{"status": {"code": 0, "message": "OK"}, "data": {"Version": "v7.2.8-build1634"}}]},
            "/sys/status",
        )
        self.assertEqual(data["data"]["Version"], "v7.2.8-build1634")
        with self.assertRaises(ApiError):
            FortiRpc._result({"result": [{"status": {"code": -6, "message": "Invalid url"}}]}, "/missing")

    def test_logsearch_polls_pages_and_deletes(self):
        rows = [{"logdesc": "a", "devname": "ab12-edge"}, {"logdesc": "b", "devname": "ab12-edge"}, {"logdesc": "c", "devname": "ab12-edge"}]

        class Rpc:
            def __init__(self):
                self.deleted = []
                self.polls = 0
                self.params = None

            def add(self, url, params=None, **kw):
                self.params = params
                return {"tid": 42}

            def call(self, method, url, params=None, **kw):
                params = params or {}
                if "/count/" in url:
                    return {"data": {"total-lines": 3}}
                if params.get("limit") == 1:
                    self.polls += 1
                    if self.polls == 1:
                        return {"percentage": 40, "data": []}
                    return {"percentage": 100, "data": []}
                offset = params.get("offset") or 0
                limit = params.get("limit") or 2
                return {"percentage": 100, "data": rows[offset:offset + limit]}

            def delete(self, url, params=None, **kw):
                self.deleted.append(url)
                return {}

        rpc = Rpc()
        got, truncated = run_logsearch(
            rpc, "pnp-sa", "event", 'subtype=="sdwan"',
            "2026-12-13 08:00:00", "2026-12-13 20:00:00",
            timeout=30, page=2, max_rows=10, pause=lambda _s: None, poll_s=0,
        )
        self.assertEqual([r["logdesc"] for r in got], ["a", "b", "c"])
        self.assertFalse(truncated)
        self.assertEqual(rpc.deleted, ["/logview/adom/pnp-sa/logsearch/42"])
        self.assertEqual(rpc.params["time-range"]["start"], "2026-12-13 08:00:00")
        self.assertEqual(rpc.params["device"], [{"devid": "All_FortiGate"}])
        self.assertGreaterEqual(rpc.polls, 2)

    def test_logsearch_error_does_not_need_a_delete(self):
        class Rpc:
            def add(self, url, params=None, **kw):
                raise ApiError("JSON-RPC filter returned code -1: bad filter")

        with self.assertRaises(ApiError):
            run_logsearch(Rpc(), "pnp-sa", "event", "nope", "s", "e", pause=lambda _s: None, poll_s=0)

    def test_fortiview_returns_rows(self):
        class Rpc:
            def __init__(self):
                self.n = 0
                self.deleted = []

            def add(self, url, params=None, **kw):
                self.url = url
                self.params = params
                return {"result_tid": 1, "tid": 9}

            def call(self, method, url, params=None, **kw):
                self.n += 1
                if self.n == 1:
                    return {"percentage": 50, "data": []}
                return {"percentage": 100, "data": [{"appname": "YouTube", "appcat": "Video/Audio", "bandwidth": 5000, "sessions": 4}]}

            def delete(self, url, params=None, **kw):
                self.deleted.append(url)
                return {}

        rpc = Rpc()
        rows = run_fortiview(
            rpc, "pnp-sa", "top-applications", 'appcat=="Video/Audio"',
            "2026-12-06 20:00:00", "2026-12-13 20:00:00",
            sort="bandwidth", limit=10, pause=lambda _s: None, poll_s=0,
        )
        self.assertEqual(rows[0]["appname"], "YouTube")
        self.assertIn("/fortiview/adom/pnp-sa/top-applications/run", rpc.url)
        self.assertTrue(rpc.deleted)

    def test_traffic_fallback_groups_p2p_and_video(self):
        logs = [
            {"app": "BitTorrent", "appcat": "P2P", "user": "alice", "rcvdbyte": 100, "sentbyte": 50},
            {"app": "BitTorrent", "appcat": "P2P", "user": "alice", "rcvdbyte": 10, "sentbyte": 0},
            {"app": "YouTube", "appcat": "Video/Audio", "srcip": "10.1.1.9", "bandwidth": 900, "sessions": 3},
            {"app": "HTTPS", "appcat": "Web.Client", "srcip": "10.1.1.8", "bandwidth": 10},
        ]
        p2p = aggregate_traffic(logs, "p2p_bytes")
        self.assertEqual(p2p[0]["user"], "alice")
        self.assertEqual(p2p[0]["bytes"], 160)
        video = aggregate_traffic(logs, "video_users")
        self.assertEqual(video[0]["user"], "10.1.1.9")
        self.assertEqual(video[0]["sessions"], 3)
        apps = aggregate_traffic(logs, "applications")
        names = {row["app"] for row in apps}
        self.assertIn("HTTPS", names)
        users = aggregate_traffic(
            [{"app": "SMB", "appcat": "Storage.Backup", "user": "carol", "bandwidth": 40}],
            "fileshare_users",
        )
        self.assertEqual(users[0]["user"], "carol")
        self.assertEqual(users[0]["bytes"], 40)
        video_users = aggregate_traffic(logs, "video_user_bytes")
        self.assertEqual(video_users[0]["user"], "10.1.1.9")
        self.assertEqual(video_users[0]["bytes"], 900)


class CollectorInline(unittest.TestCase):
    def test_inline_reports_and_isolated_query_failure(self):
        calls = []

        def fake_logsearch(rpc, adom, logtype, filter_s, start, end, **kw):
            calls.append((logtype, filter_s, start, end))
            now_ns = int((datetime.now(timezone.utc).timestamp() - 120) * 1_000_000_000)
            if filter_s and "vpn" in filter_s:
                raise ApiError("JSON-RPC vpn returned code -1: bad filter")
            if filter_s and "perf-stats" in filter_s:
                return [_log(action="perf-stats", logdesc="System performance statistics", cpu=70, mem=30, totalsession=12, eventtime=now_ns)], False
            if filter_s and "sdwan" in filter_s and "devname" not in (filter_s or ""):
                return [_log(
                    subtype="sdwan", logdesc="Member status changed", status="down",
                    msg="from up to down", interface="wan1", member="wan1", alias="Vodacom MW",
                    eventtime=now_ns,
                )], False
            if logtype == "traffic":
                return [{"app": "BitTorrent", "appcat": "P2P", "user": "bob", "bandwidth": 80}], False
            if filter_s and ("power" in filter_s or "system" in filter_s):
                return [_log(logdesc="System power lost", msg="power supply failed", eventtime=now_ns)], False
            return [], False

        def fake_fortiview(rpc, adom, view, filter_s, start, end, **kw):
            if view == "top-applications" and not filter_s:
                return [{"appname": "HTTPS.BROWSER", "appcat": "Web.Client", "bandwidth": 1000, "sessions": 5}]
            raise ApiError(f"no view {view}")

        env = dict(ENV, FAZ_REPORTS_INLINE="true", FAZ_BACKGROUND="false", FAZ_TOP_N="10", FAZ_WORKERS="2")
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch("requests.Session.request", side_effect=lambda m, u, **kw: __import__("test_collectors", fromlist=["router"]).router(m, u, **kw)), \
                mock.patch("pyops_exporter.collectors.fortianalyzer.run_logsearch", side_effect=fake_logsearch), \
                mock.patch("pyops_exporter.collectors.fortianalyzer.run_fortiview", side_effect=fake_fortiview):
            engine, registry = build()
            engine.run_all_once()
            text = generate_latest(registry).decode()
        self.assertEqual(engine.states["fortianalyzer"].up, 1, engine.states["fortianalyzer"].last_error)
        self.assertEqual(sample(text, "faz_query_success", adom="PnP", query="logsearch_vpn"), 0.0)
        self.assertEqual(sample(text, "faz_query_success", adom="PnP", query="logsearch_perf"), 1.0)
        self.assertEqual(sample(text, "faz_query_success", adom="PnP", query="fortiview_applications"), 1.0)
        self.assertEqual(sample(text, "faz_query_success", adom="PnP", query="fortiview_p2p_bytes"), 0.0)
        self.assertEqual(sample(text, "faz_query_success", adom="PnP", query="logsearch_traffic"), 1.0)
        self.assertEqual(sample(text, "faz_site_power_events", adom="PnP", device="ab12-edge", sap_code="AB12"), 1.0)
        self.assertGreater(sample(text, "faz_device_cpu_percent", adom="PnP", device="ab12-edge", sap_code="AB12", stat="max"), 0)
        self.assertEqual(sample(text, "faz_fv_app_bytes", adom="PnP", app="HTTPS.BROWSER", category="Web.Client"), 1000.0)
        self.assertEqual(sample(text, "faz_fv_p2p_user_bytes", adom="PnP", user="bob"), 80.0)
        self.assertEqual(sample(text, "faz_report_via", adom="PnP", report="p2p_bytes", via="logsearch"), 1.0)
        self.assertEqual(sample(text, "faz_report_via", adom="PnP", report="applications", via="fortiview"), 1.0)
        perf_calls = [c for c in calls if c[1] and "perf-stats" in c[1]]
        sdwan_calls = [c for c in calls if c[1] and "subtype==\"sdwan\"" in c[1] and "devname" not in c[1]]
        self.assertTrue(perf_calls and sdwan_calls)
        self.assertGreater(perf_calls[0][2], sdwan_calls[0][2])
        families = list(text_string_to_metric_families(text))
        self.assertTrue(families)
        # gauges are window totals; the counter is the distinct-log total
        self.assertIn("faz_site_power_seen_total", text)

    def test_render_help_marks_gauges_as_window_totals(self):
        text_families = render_families(
            None, None, {},
            {"event_window_s": 86400, "perf_window_s": 3600, "fv_window_s": 604800,
             "event_polled": False, "fv_polled": False},
        )

        class Reg:
            def collect(self):
                yield from text_families

        registry = CollectorRegistry()
        registry.register(Reg())
        text = generate_latest(registry).decode()
        self.assertIn("faz_event_window_seconds 86400.0", text)
        self.assertIn("FAZ_EVENT_WINDOW", text)


if __name__ == "__main__":
    unittest.main()
