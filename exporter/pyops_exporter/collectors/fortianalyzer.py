"""FortiAnalyzer 7.2 - JSON-RPC, read-only.

Fast path (FAZ_INTERVAL): get /sys/status, /dvmdb/adom, devices, disk/log-rate.

Background threads, so a slow log search cannot fail the scrape:

  FAZ_EVENT_INTERVAL (default 900s, FAZ_WORKERS):
    /logview/adom/<adom>/logsearch  (add, poll, count, page, delete)
  FAZ_FORTIVIEW_INTERVAL (default 21600s, one view at a time):
    /fortiview/adom/<adom>/<view>/run  then poll .../run/<tid>

Time strings are local to FAZ_TIMEZONE (default Africa/Johannesburg, CAT, UTC+2).
Each search is independent: a failure sets faz_query_success{adom,query} to 0 and
is logged. It does not drop the other queries or crash the collector.

Gauges are totals for the last window (see metric help). *_seen counters are
distinct logs since process start, for increase() over the Grafana range.
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Iterator

from ..base import Collector
from ..config import env_bool, env_int, env_list, env_str, env_verify, require
from ..fazquery import adom_names, device_rows, run_fortiview, run_logsearch
from ..fazreport import (
    FORTIVIEW_REPORTS,
    PERF_VIEWS,
    UTIL_VIEWS,
    aggregate_traffic,
    apply_query_success,
    faz_timezone,
    finalize_events,
    fortiview_records,
    hub_device_filter,
    hub_predicate,
    index_devices,
    load_event_spec,
    local_range,
    merge_counters,
    parse_window,
    ratio_rows,
    reduce_logs,
    render_families,
    select_faz_adoms,
    top_records,
    util_rows_from,
)
from ..fortirpc import FortiRpc
from ..http import ApiError, Client
from ..sdwan import load_sdwan_spec
from ..util import gauge, label, to_float

log = logging.getLogger(__name__)


def flatten(obj: Any, prefix: str = "") -> Iterator[tuple[str, Any]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from flatten(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:20]):
            yield from flatten(v, f"{prefix}[{i}]")
    else:
        yield prefix.lower(), obj


def find_number(flat: list[tuple[str, Any]], *needles: str):
    """First numeric value whose key contains ALL needles."""
    for k, v in flat:
        if all(n in k for n in needles):
            f = to_float(v)
            if f is not None:
                return f
    return None


class FortiAnalyzerCollector(Collector):
    name = "fortianalyzer"
    prefix = "FAZ"
    default_interval = 300

    def __init__(self, shared: dict):
        super().__init__(shared)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads_on = False
        self._events = None
        self._fortiview = None
        self._seen: dict = {}
        self._totals: dict = {}
        self._event_success: dict = {}
        self._fv_success: dict = {}
        self._event_polled = False
        self._event_ok = 0
        self._event_at = 0.0
        self._fv_polled = False
        self._fv_ok = 0
        self._fv_at = 0.0
        self._fv_duration: dict = {}
        self._fv_success_ts: dict = {}

    def collect(self) -> list:
        url, user, pw, token = self._credentials()
        try:
            self._schedule()
        except Exception as e:  # noqa: BLE001 - report setup must not drop the fast path
            log.warning("faz report schedule failed: %s", e)
        client = Client(
            url,
            verify=env_verify("FAZ_VERIFY_SSL", False),
            timeout=env_int("EXPORTER_HTTP_TIMEOUT", 20),
            headers={"Content-Type": "application/json"},
        )
        fams = []
        qok = gauge(
            "faz_query_success",
            "1 if this FAZ query worked. adom is empty for queries that are not per-ADOM.",
            ["adom", "query"],
        )
        with FortiRpc(client, user, pw, token) as rpc:
            info = gauge("faz_system_info", "FortiAnalyzer system info", ["version", "hostname", "serial"])
            st = rpc.get("/sys/status") or {}
            info.add_metric([label(st.get("Version")), label(st.get("Hostname")), label(st.get("Serial Number"))], 1)
            fams.append(info)
            try:
                discovered = adom_names(rpc)
                names = select_faz_adoms(discovered)
                per_adom = gauge("faz_adom_devices", "Registered devices per ADOM", ["adom"])
                total = 0
                for adom in names:
                    try:
                        devs = device_rows(rpc, adom)
                        per_adom.add_metric([adom], len(devs))
                        total += len(devs)
                        qok.add_metric([adom, "devices"], 1)
                    except ApiError as e:
                        log.warning("faz adom %s devices failed: %s", adom, e)
                        qok.add_metric([adom, "devices"], 0)
                dev_total = gauge("faz_devices_total", "Registered devices (sum over selected ADOMs)")
                dev_total.add_metric([], total)
                adom_total = gauge("faz_adoms_total", "ADOMs selected for monitoring")
                adom_total.add_metric([], len(names))
                fams.extend([per_adom, dev_total, adom_total])
                qok.add_metric(["", "devices"], 1)
            except ApiError as e:
                log.warning("faz devices failed: %s", e)
                qok.add_metric(["", "devices"], 0)

            disk_ratio = disk_used = disk_total = log_rate = None
            for path in env_list("FAZ_STATS_URLS", "/cli/global/system/performance,/sys/status"):
                try:
                    data = rpc.get(path)
                except ApiError as e:
                    log.debug("faz stats %s failed: %s", path, e)
                    continue
                flat = list(flatten(data))
                disk_used = disk_used if disk_used is not None else find_number(flat, "disk", "used")
                disk_total = disk_total if disk_total is not None else find_number(flat, "disk", "total")
                disk_ratio = disk_ratio if disk_ratio is not None else find_number(flat, "disk", "usage")
                log_rate = log_rate if log_rate is not None else (find_number(flat, "log", "rate") or find_number(flat, "receive", "rate"))
            found = gauge("faz_stats_available", "1 if disk/log-rate stats could be read from the FAZ_STATS_URLS endpoints")
            found.add_metric([], 1 if any(x is not None for x in (disk_ratio, disk_used, log_rate)) else 0)
            fams.append(found)
            if disk_ratio is None and disk_used is not None and disk_total:
                disk_ratio = 100.0 * disk_used / disk_total
            if disk_ratio is not None:
                g = gauge("faz_disk_usage_ratio", "Disk usage 0..1")
                g.add_metric([], disk_ratio / 100.0 if disk_ratio > 1.0 else disk_ratio)
                fams.append(g)
            if disk_used is not None:
                g = gauge("faz_disk_used_raw", "Disk used (unit as reported by FAZ)")
                g.add_metric([], disk_used)
                fams.append(g)
            if disk_total is not None:
                g = gauge("faz_disk_total_raw", "Disk total (unit as reported by FAZ)")
                g.add_metric([], disk_total)
                fams.append(g)
            if log_rate is not None:
                g = gauge("faz_log_receive_rate", "Log receive rate (logs/sec as reported by FAZ)")
                g.add_metric([], log_rate)
                fams.append(g)
        with self._lock:
            apply_query_success(qok, self._event_success)
            apply_query_success(qok, self._fv_success)
            events, fortiview, totals = self._events, self._fortiview, dict(self._totals)
            meta = self._meta()
        fams.append(qok)
        try:
            fams.extend(render_families(events, fortiview, totals, meta))
        except Exception as e:  # noqa: BLE001
            log.warning("faz report render failed: %s", e)
        return fams

    def _credentials(self):
        url = env_str("FAZ_URL")
        token = env_str("FAZ_API_TOKEN")
        if not url:
            require("FAZ", "URL")
        user, pw = env_str("FAZ_USERNAME"), env_str("FAZ_PASSWORD")
        if not token and not (user and pw):
            require("FAZ", "USERNAME", "PASSWORD")
        return url, user, pw, token

    def _rpc(self, timeout: float) -> FortiRpc:
        url, user, pw, token = self._credentials()
        client = Client(
            url,
            verify=env_verify("FAZ_VERIFY_SSL", False),
            timeout=timeout,
            headers={"Content-Type": "application/json"},
        )
        return FortiRpc(client, user, pw, token)

    def _slow_timeout(self) -> int:
        if env_str("FAZ_HTTP_TIMEOUT"):
            return max(5, env_int("FAZ_HTTP_TIMEOUT", 60))
        return max(env_int("EXPORTER_HTTP_TIMEOUT", 20), 60)

    def _meta(self) -> dict:
        return {
            "event_window_s": parse_window(env_str("FAZ_EVENT_WINDOW", "24h"), 86400),
            "perf_window_s": parse_window(env_str("FAZ_PERF_WINDOW", "1h"), 3600),
            "fv_window_s": parse_window(env_str("FAZ_FORTIVIEW_WINDOW", "7d"), 7 * 86400),
            "event_polled": self._event_polled,
            "event_ok": self._event_ok,
            "event_at": self._event_at,
            "fv_polled": self._fv_polled,
            "fv_ok": self._fv_ok,
            "fv_at": self._fv_at,
            "fv_duration": list(self._fv_duration.items()),
            "fv_success_ts": list(self._fv_success_ts.items()),
        }

    def _schedule(self) -> None:
        if env_bool("FAZ_REPORTS_INLINE", False):
            if env_bool("FAZ_EVENTS_ENABLED", True):
                self._refresh_events()
            if env_bool("FAZ_FORTIVIEW_ENABLED", True):
                self._refresh_fortiview()
            return
        if env_bool("FAZ_BACKGROUND", True):
            self._ensure_threads()

    def _ensure_threads(self) -> None:
        with self._lock:
            if self._threads_on:
                return
            self._threads_on = True
        if env_bool("FAZ_EVENTS_ENABLED", True):
            threading.Thread(target=self._event_loop, name="faz-events", daemon=True).start()
        else:
            log.info("faz event poll disabled")
        if env_bool("FAZ_FORTIVIEW_ENABLED", True):
            threading.Thread(target=self._fv_loop, name="faz-fortiview", daemon=True).start()
        else:
            log.info("faz fortiview poll disabled")

    def _event_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._refresh_events()
            except Exception as e:  # noqa: BLE001
                log.error("faz event poll failed: %s", e)
                with self._lock:
                    self._event_polled = True
                    self._event_ok = 0
                    self._event_at = time.time()
            if self._stop.wait(max(60, env_int("FAZ_EVENT_INTERVAL", 900))):
                return

    def _fv_loop(self) -> None:
        if self._stop.wait(30):
            return
        while not self._stop.is_set():
            try:
                self._refresh_fortiview()
            except Exception as e:  # noqa: BLE001
                log.error("faz fortiview poll failed: %s", e)
                with self._lock:
                    self._fv_polled = True
                    self._fv_ok = 0
                    self._fv_at = time.time()
            if self._stop.wait(max(300, env_int("FAZ_FORTIVIEW_INTERVAL", 21600))):
                return

    def _refresh_events(self) -> None:
        spec = load_event_spec()
        sdwan = load_sdwan_spec()
        tz = faz_timezone()
        event_s = parse_window(env_str("FAZ_EVENT_WINDOW", "24h"), 86400)
        perf_s = parse_window(env_str("FAZ_PERF_WINDOW", "1h"), 3600)
        ev_start_s, ev_end_s, ev_start, ev_end = local_range(event_s, tz)
        pf_start_s, pf_end_s, pf_start, pf_end = local_range(perf_s, tz)
        timeout = env_int("FAZ_LOGSEARCH_TIMEOUT", 600)
        page = max(1, env_int("FAZ_LOGSEARCH_PAGE", 500))
        max_rows = max(1, env_int("FAZ_LOGSEARCH_MAX_ROWS", 20000))
        poll_s = max(0.5, float(env_int("FAZ_LOGSEARCH_POLL_SECONDS", 5)))
        broadband = {item.lower() for item in env_list("FAZ_BROADBAND_LINKS", "bb1,bb2,BB-VSAT")}
        lte = {item.lower() for item in env_list("FAZ_LTE_LINKS", "LTE")}
        is_hub = hub_predicate()
        top_n = max(1, env_int("FAZ_TOP_N", 10))
        workers = min(16, max(1, env_int("FAZ_WORKERS", 4)))
        success: dict = {}
        truncated = []
        inventory = {}
        selected: list[str] = []
        try:
            with self._rpc(self._slow_timeout()) as rpc:
                selected = select_faz_adoms(adom_names(rpc))
                for adom in selected:
                    try:
                        inventory[adom] = index_devices(device_rows(rpc, adom))
                    except ApiError as e:
                        log.warning("faz devices %s during event poll: %s", adom, e)
                        inventory[adom] = ({}, set())
        except Exception as e:  # noqa: BLE001
            log.warning("faz event poll setup failed: %s", e)
            with self._lock:
                self._event_polled = True
                self._event_ok = 0
                self._event_at = time.time()
            return

        def one(adom: str):
            local_ok: dict = {}
            local_logs: list = []
            local_trunc = []
            try:
                with self._rpc(self._slow_timeout()) as rpc:
                    searches = list(spec.searches)
                    _by_sn, names = inventory.get(adom) or ({}, set())
                    hubs = [name for name in names if is_hub(adom, name)]
                    extra = hub_device_filter(hubs)
                    if extra:
                        searches.append({
                            "name": "sdwan_sla", "logtype": "event", "window": "event", "filter": extra,
                        })
                    for search in searches:
                        qname = f"logsearch_{search['name']}"
                        if search.get("window") == "perf":
                            start_s, end_s = pf_start_s, pf_end_s
                        else:
                            start_s, end_s = ev_start_s, ev_end_s
                        try:
                            rows, trunc = run_logsearch(
                                rpc, adom, search["logtype"], search["filter"], start_s, end_s,
                                timeout=timeout, page=page, max_rows=max_rows, poll_s=poll_s,
                            )
                            local_ok[(adom, qname)] = 1
                            local_logs.extend(rows)
                            if trunc:
                                local_trunc.append((adom, qname))
                            log.info("faz logsearch %s %s rows=%d truncated=%s window=%s..%s", adom, search["name"], len(rows), trunc, start_s, end_s)
                        except Exception as e:  # noqa: BLE001
                            log.warning("faz logsearch %s %s failed: %s", adom, search["name"], e)
                            local_ok[(adom, qname)] = 0
            except Exception as e:  # noqa: BLE001
                log.warning("faz event worker %s failed: %s", adom, e)
                for search in spec.searches:
                    local_ok.setdefault((adom, f"logsearch_{search['name']}"), 0)
            return local_logs, local_ok, local_trunc

        logs_by_adom: dict[str, list] = {adom: [] for adom in selected}
        if selected:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(one, adom): adom for adom in selected}
                for fut in as_completed(futures):
                    adom = futures[fut]
                    try:
                        rows, ok, truncs = fut.result()
                    except Exception as e:  # noqa: BLE001
                        log.warning("faz event worker %s crashed: %s", adom, e)
                        for search in spec.searches:
                            success[(adom, f"logsearch_{search['name']}")] = 0
                        continue
                    logs_by_adom[adom] = rows
                    success.update(ok)
                    truncated.extend(truncs)
        fv_timeout = env_int("FAZ_FORTIVIEW_TIMEOUT", 1800)
        fv_poll = max(1.0, float(env_int("FAZ_FORTIVIEW_POLL_SECONDS", 10)))
        for adom in selected:
            if success.get((adom, "logsearch_perf")) != 0 or self._stop.is_set():
                continue
            try:
                with self._rpc(self._slow_timeout()) as rpc:
                    self._perf_view_fallback(
                        rpc, adom, pf_start_s, pf_end_s, top_n, fv_timeout, fv_poll,
                        logs_by_adom.setdefault(adom, []), success,
                    )
            except Exception as e:  # noqa: BLE001
                log.warning("faz fortiview perf %s failed: %s", adom, e)
                success[(adom, "fortiview_perf")] = 0
        reduced = reduce_logs(
            logs_by_adom, inventory, spec, sdwan, is_hub, broadband, lte,
            ev_start, ev_end, pf_start, pf_end, tz,
        )
        final = finalize_events(reduced, top_n)
        try:
            from ..monthstate import broadband_lte, get_store
            bb, lte_names = broadband_lte()
            get_store(self.shared).ingest_logs(
                logs_by_adom, inventory, spec, sdwan, tz, bb, lte_names, time.time(),
            )
        except Exception as e:  # noqa: BLE001 - month totals must not drop the window gauges
            log.warning("faz month state ingest failed: %s", e)
        keys = final.pop("counter_keys", {})
        final["truncated"] = truncated
        final["util_via"] = "logs"
        with self._lock:
            merge_counters(self._seen, self._totals, keys, time.time(), max(event_s, perf_s) * 2)
            self._events = final
            self._event_success = success
            self._event_polled = True
            self._event_ok = 1
            self._event_at = time.time()

    def _perf_view_fallback(self, rpc, adom, start_s, end_s, top_n, timeout, poll_s, logs, success) -> None:
        for view in PERF_VIEWS:
            try:
                rows = run_fortiview(
                    rpc, adom, view, "", start_s, end_s,
                    sort="", limit=max(top_n, 50), timeout=timeout, poll_s=poll_s,
                )
            except Exception as e:  # noqa: BLE001
                log.warning("faz fortiview perf %s/%s failed: %s", adom, view, e)
                success[(adom, "fortiview_perf")] = 0
                continue
            usable = []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                if all(to_float(row.get(key)) is None for key in ("cpu", "mem", "memory")):
                    continue
                copied = dict(row)
                copied.setdefault("action", "perf-stats")
                usable.append(copied)
            if usable:
                logs.extend(usable)
                success[(adom, "fortiview_perf")] = 1
                log.info("faz fortiview perf %s/%s rows=%d", adom, view, len(usable))
                return
        success.setdefault((adom, "fortiview_perf"), 0)

    def _refresh_fortiview(self) -> None:
        """One FortiView at a time. A view on one device can take several minutes.

        Cached rows from the previous successful run stay published until that
        same view returns again. A timeout does not blank them.
        """
        sdwan = load_sdwan_spec()
        tz = faz_timezone()
        window_s = parse_window(env_str("FAZ_FORTIVIEW_WINDOW", "7d"), 7 * 86400)
        start_s, end_s, _start, _end = local_range(window_s, tz)
        top_n = max(1, env_int("FAZ_TOP_N", 10))
        timeout = env_int("FAZ_FORTIVIEW_TIMEOUT", 1800)
        page = max(1, env_int("FAZ_LOGSEARCH_PAGE", 500))
        max_rows = max(1, env_int("FAZ_LOGSEARCH_MAX_ROWS", 20000))
        poll_s = max(1.0, float(env_int("FAZ_FORTIVIEW_POLL_SECONDS", 10)))
        log_timeout = env_int("FAZ_LOGSEARCH_TIMEOUT", 600)
        log_poll = max(0.5, float(env_int("FAZ_LOGSEARCH_POLL_SECONDS", 5)))
        try:
            with self._rpc(self._slow_timeout()) as rpc:
                selected = select_faz_adoms(adom_names(rpc))
        except Exception as e:  # noqa: BLE001
            log.warning("faz fortiview setup failed: %s", e)
            with self._lock:
                self._fv_polled = True
                self._fv_ok = 0
                self._fv_at = time.time()
            return

        for adom in selected:
            if self._stop.is_set():
                return
            failed = []
            for item in FORTIVIEW_REPORTS:
                if self._stop.is_set():
                    return
                qname = f"fortiview_{item['report']}"
                label_view = item["report"]
                t0 = time.monotonic()
                try:
                    with self._rpc(self._slow_timeout()) as rpc:
                        rows = run_fortiview(
                            rpc, adom, item["view"], item["filter"], start_s, end_s,
                            sort=item["sort"], limit=top_n, timeout=timeout, poll_s=poll_s,
                        )
                    dur = time.monotonic() - t0
                    records = fortiview_records(rows, item["kind"])
                    self._publish_fortiview(adom, item["report"], records, dur, True, "fortiview", top_n)
                    with self._lock:
                        self._fv_success[(adom, qname)] = 1
                    log.info("faz fortiview %s %s rows=%d in %.0fs", adom, label_view, len(rows), dur)
                except Exception as e:  # noqa: BLE001
                    dur = time.monotonic() - t0
                    log.warning("faz fortiview %s %s failed after %.0fs: %s", adom, label_view, dur, e)
                    with self._lock:
                        self._fv_duration[(adom, label_view)] = dur
                        self._fv_success[(adom, qname)] = 0
                        self._fv_polled = True
                    failed.append(item)
            if self._stop.is_set():
                return
            self._run_util_views(adom, sdwan, start_s, end_s, top_n, timeout, poll_s)
            if failed and not self._stop.is_set():
                self._traffic_fallback(adom, failed, start_s, end_s, top_n, log_timeout, log_poll, page, max_rows)
        with self._lock:
            self._fv_polled = True
            self._fv_ok = 1
            self._fv_at = time.time()

    def _publish_fortiview(self, adom, report, records, duration, ok, via, top_n) -> None:
        """Replace one ADOM's rows for one report. Other reports and ADOMs stay cached."""
        stamped = []
        for row in records:
            row = dict(row)
            row["adom"] = adom
            stamped.append(row)
        with self._lock:
            snap = dict(self._fortiview or {})
            for item in FORTIVIEW_REPORTS:
                snap.setdefault(item["report"], [])
            snap.setdefault("via", [])
            snap.setdefault("util", [])
            if ok:
                kept = [row for row in snap.get(report, []) if row.get("adom") != adom]
                snap[report] = kept + stamped
                via_rows = [row for row in snap["via"] if not (row.get("adom") == adom and row.get("report") == report)]
                via_rows.append({"adom": adom, "report": report, "via": via})
                snap["via"] = via_rows
                self._fv_success_ts[(adom, report)] = time.time()
            self._fv_duration[(adom, report)] = duration
            trimmed = self._trim_fortiview(snap, top_n)
            trimmed["via"] = snap.get("via") or []
            trimmed["util"] = snap.get("util") or []
            self._fortiview = trimmed
            self._fv_polled = True

    def _run_util_views(self, adom, sdwan, start_s, end_s, top_n, timeout, poll_s) -> None:
        t0 = time.monotonic()
        parsed = []
        used = ""
        try:
            with self._rpc(self._slow_timeout()) as rpc:
                for view in UTIL_VIEWS:
                    if self._stop.is_set():
                        return
                    try:
                        rows = run_fortiview(
                            rpc, adom, view, "", start_s, end_s,
                            sort="bandwidth", limit=max(top_n * 4, 20), timeout=timeout, poll_s=poll_s,
                        )
                    except Exception as e:  # noqa: BLE001
                        log.info("faz fortiview util %s/%s failed: %s", adom, view, e)
                        continue
                    parsed = util_rows_from(rows, adom, sdwan)
                    if parsed:
                        used = view
                        break
        except Exception as e:  # noqa: BLE001
            log.warning("faz fortiview util %s failed: %s", adom, e)
        dur = time.monotonic() - t0
        with self._lock:
            self._fv_duration[(adom, "util")] = dur
            self._fv_success[(adom, "fortiview_util")] = 1 if parsed else 0
            self._fv_polled = True
            if parsed:
                self._fv_success_ts[(adom, "util")] = time.time()
                snap = dict(self._fortiview or {})
                others = [row for row in (snap.get("util") or []) if row.get("adom") != adom]
                snap["util"] = others + parsed
                for item in FORTIVIEW_REPORTS:
                    snap.setdefault(item["report"], [])
                snap.setdefault("via", [])
                trimmed = self._trim_fortiview(snap, top_n)
                trimmed["via"] = snap.get("via") or []
                trimmed["util"] = self._trim_util(snap["util"], top_n)
                self._fortiview = trimmed
                log.info("faz fortiview util %s/%s rows=%d in %.0fs", adom, used, len(parsed), dur)

    def _traffic_fallback(self, adom, failed, start_s, end_s, top_n, timeout, poll_s, page, max_rows) -> None:
        t0 = time.monotonic()
        try:
            with self._rpc(self._slow_timeout()) as rpc:
                traffic, _trunc = run_logsearch(
                    rpc, adom, "traffic", "", start_s, end_s,
                    timeout=timeout, page=page, max_rows=max_rows, poll_s=poll_s,
                )
        except Exception as e:  # noqa: BLE001
            log.warning("faz traffic fallback %s failed: %s", adom, e)
            with self._lock:
                self._fv_success[(adom, "logsearch_traffic")] = 0
            return
        log.info("faz traffic fallback %s rows=%d in %.0fs", adom, len(traffic), time.monotonic() - t0)
        with self._lock:
            self._fv_success[(adom, "logsearch_traffic")] = 1
        for item in failed:
            records = aggregate_traffic(traffic, item["report"])
            self._publish_fortiview(adom, item["report"], records, time.monotonic() - t0, True, "logsearch", top_n)

    def _trim_fortiview(self, merged: dict, top_n: int) -> dict:
        out = {}
        fields = {
            "applications": "bytes", "sources": "bytes", "fileshare": "bytes",
            "fileshare_users": "bytes",
            "p2p_bytes": "bytes", "p2p_sessions": "sessions",
            "video_apps": "bytes", "video_users": "sessions", "video_user_bytes": "bytes",
        }
        for name, field in fields.items():
            grouped: dict[str, list] = {}
            for row in merged.get(name) or []:
                grouped.setdefault(row.get("adom") or "", []).append(row)
            kept = []
            for group in grouped.values():
                ranked = top_records(group, field, top_n)
                if name == "applications":
                    ratio_rows(ranked)
                kept.extend(ranked)
            out[name] = kept
        return out

    def _trim_util(self, rows: list, top_n: int) -> list:
        def peak(row):
            vals = [v for v in (row.get("in_max"), row.get("out_max")) if v is not None]
            return max(vals) if vals else -1

        ranked = [row for row in rows if peak(row) >= 0]
        ranked.sort(key=lambda r: (-peak(r), r.get("device") or "", r.get("member") or ""))
        return ranked[:top_n]
