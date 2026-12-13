"""Publish month-to-date site, link, and vendor gauges from the SQLite store."""
from __future__ import annotations

import time

from ..assetmetrics import asset_families
from ..base import Collector
from ..config import env_bool, env_int
from ..monthstate import get_store


class AvailabilityCollector(Collector):
    name = "availability"
    prefix = "PYOPS_STATE"
    default_interval = 60

    def __init__(self, shared: dict):
        super().__init__(shared)
        # On by default: it has no appliance credentials. Set PYOPS_STATE_ENABLED=false to skip it.
        self.enabled = env_bool("PYOPS_STATE_ENABLED", True)
        self.interval = max(60, env_int("PYOPS_STATE_INTERVAL", 60))

    def collect(self) -> list:
        store = get_store(self.shared)
        fams = list(store.refresh(time.time()))
        fams.extend(asset_families(store))
        return fams
