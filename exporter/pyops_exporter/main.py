"""Entry point: python -m pyops_exporter [--once]"""
from __future__ import annotations

import argparse
import logging
import signal
import threading

from prometheus_client import CollectorRegistry, generate_latest, start_http_server

from . import __version__
from .base import Engine, EngineCollector
from .collectors import ALL
from .config import env_int, env_str


def build(shared=None):
    shared = shared if shared is not None else {}
    collectors = [cls(shared) for cls in ALL]
    engine = Engine(collectors)
    registry = CollectorRegistry()
    registry.register(EngineCollector(engine))
    return engine, registry


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="PyOps Desk unified exporter")
    ap.add_argument("--once", action="store_true", help="run enabled collectors once, print metrics, exit")
    args = ap.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, env_str("EXPORTER_LOG_LEVEL", "INFO").upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    log = logging.getLogger("pyops")
    engine, registry = build()

    if args.once:
        engine.run_all_once()
        print(generate_latest(registry).decode())
        return 0

    port = env_int("EXPORTER_PORT", 9877)
    start_http_server(port, addr=env_str("EXPORTER_BIND", "0.0.0.0"), registry=registry)
    engine.start()
    enabled = [c.name for c in engine.collectors if c.enabled]
    log.info("pyops-exporter %s serving /metrics on :%d; enabled sources: %s", __version__, port, enabled or "none")

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    stop.wait()
    engine.stop.set()
    return 0
