"""Collector base class and the scheduling engine that caches results."""
from __future__ import annotations

import logging
import threading
import time
from typing import Iterable

from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

from . import __version__
from .config import env_bool, env_int, env_str

log = logging.getLogger("pyops.engine")


class Collector:
    """Subclass, set the class attributes and implement collect().

    collect() must be READ-ONLY against the target system and return a list of
    prometheus_client metric families. Raise any exception to signal failure; the
    engine records it and keeps serving the previous (cached) result until it goes stale.
    """

    name = "base"            # used as the 'source' label
    prefix = "BASE"          # env var prefix, e.g. DNAC -> DNAC_ENABLED, DNAC_INTERVAL
    default_interval = 300   # seconds
    initial_delay = 0.0      # seconds before first run (lets DNAC run before Cisco Support)

    def __init__(self, shared: dict):
        self.shared = shared
        self.enabled = env_bool(f"{self.prefix}_ENABLED", False)
        self.interval = max(15, env_int(f"{self.prefix}_INTERVAL", self.default_interval))

    def collect(self) -> list:  # pragma: no cover - interface
        raise NotImplementedError


class State:
    def __init__(self):
        self.up = 0
        self.runs = 0
        self.errors = 0
        self.last_success = 0.0
        self.last_duration = 0.0
        self.last_error = ""
        self.families: list = []


class Engine:
    """Runs each enabled collector in its own thread on its own interval and caches results."""

    def __init__(self, collectors: list[Collector], stale_factor: float = 3.0):
        self.collectors = collectors
        self.stale_factor = stale_factor
        self.states = {c.name: State() for c in collectors}
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.threads: list[threading.Thread] = []

    # --- running ---------------------------------------------------------
    def run_once(self, c: Collector) -> None:
        st = self.states[c.name]
        t0 = time.monotonic()
        try:
            families = c.collect()
            dur = time.monotonic() - t0
            with self.lock:
                st.families = list(families)
                st.up = 1
                st.last_success = time.time()
                st.last_duration = dur
                st.last_error = ""
                st.runs += 1
            log.info("collector %s ok in %.2fs (%d families)", c.name, dur, len(families))
        except Exception as e:  # noqa: BLE001 - we must never crash the exporter
            dur = time.monotonic() - t0
            with self.lock:
                st.up = 0
                st.errors += 1
                st.runs += 1
                st.last_duration = dur
                st.last_error = f"{type(e).__name__}: {e}"[:300]
            log.error("collector %s failed after %.2fs: %s", c.name, dur, st.last_error)

    def _loop(self, c: Collector) -> None:
        if self.stop.wait(c.initial_delay):
            return
        while not self.stop.is_set():
            self.run_once(c)
            if self.stop.wait(c.interval):
                return

    def start(self) -> None:
        for c in self.collectors:
            if not c.enabled:
                log.info("collector %s disabled", c.name)
                continue
            t = threading.Thread(target=self._loop, args=(c,), name=f"collector-{c.name}", daemon=True)
            t.start()
            self.threads.append(t)

    def run_all_once(self) -> None:
        for c in self.collectors:
            if c.enabled:
                self.run_once(c)

    # --- exposition ------------------------------------------------------
    def snapshot(self) -> Iterable:
        now = time.time()
        info = GaugeMetricFamily("pyops_exporter_info", "Exporter build info", labels=["version"])
        info.add_metric([__version__], 1)
        yield info

        enabled = GaugeMetricFamily("pyops_collector_enabled", "1 if the source is enabled", labels=["source"])
        up = GaugeMetricFamily("pyops_collector_up", "1 if the last collection succeeded", labels=["source"])
        last_ok = GaugeMetricFamily(
            "pyops_collector_last_success_timestamp_seconds", "Unix time of last successful collection", labels=["source"]
        )
        dur = GaugeMetricFamily(
            "pyops_collector_scrape_duration_seconds", "Duration of the last collection run", labels=["source"]
        )
        interval = GaugeMetricFamily("pyops_collector_interval_seconds", "Configured collection interval", labels=["source"])
        errs = CounterMetricFamily("pyops_collector_errors", "Failed collection runs", labels=["source"])
        runs = CounterMetricFamily("pyops_collector_runs", "Collection runs", labels=["source"])
        fams = []
        with self.lock:
            for c in self.collectors:
                st = self.states[c.name]
                enabled.add_metric([c.name], 1 if c.enabled else 0)
                interval.add_metric([c.name], c.interval)
                if not c.enabled:
                    continue
                up.add_metric([c.name], st.up)
                last_ok.add_metric([c.name], st.last_success)
                dur.add_metric([c.name], st.last_duration)
                errs.add_metric([c.name], st.errors)
                runs.add_metric([c.name], st.runs)
                fresh = st.last_success and (now - st.last_success) <= self.stale_factor * c.interval
                if fresh:
                    fams.extend(st.families)  # drop stale data rather than serve lies
        for m in (enabled, interval, up, last_ok, dur, errs, runs):
            yield m
        for f in fams:
            yield f

    def last_errors(self) -> dict:
        with self.lock:
            return {n: s.last_error for n, s in self.states.items() if s.last_error}


class EngineCollector:
    """Adapter so prometheus_client's registry can pull from the Engine cache."""

    def __init__(self, engine: Engine):
        self.engine = engine

    def describe(self):
        return []

    def collect(self):
        yield from self.engine.snapshot()
