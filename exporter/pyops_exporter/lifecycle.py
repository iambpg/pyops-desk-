"""Switch lifecycle classes and YAML end-of-support dates.

The Cisco EoX API is the preferred source. These dates are the override when
that API is disabled or returns nothing for a PID.
"""
from __future__ import annotations

import calendar
import logging
import os
from dataclasses import dataclass, field
from datetime import date, datetime

from .config import env_str
from .util import date_to_epoch

log = logging.getLogger(__name__)


@dataclass
class LifecycleEntry:
    model: str
    klass: str
    end_of_sale: float | None = None
    end_of_vuln: float | None = None
    end_of_hw: float | None = None


@dataclass
class SwitchLifecycle:
    by_key: dict[str, LifecycleEntry] = field(default_factory=dict)

    def lookup(self, part_number: str, model: str) -> LifecycleEntry | None:
        for key in (part_number, model):
            hit = self.by_key.get((key or "").strip().upper())
            if hit:
                return hit
        return None

    def classify(self, part_number: str, model: str) -> str:
        hit = self.lookup(part_number, model)
        return hit.klass if hit else "other"

    def entries(self) -> list[LifecycleEntry]:
        seen = set()
        out = []
        for entry in self.by_key.values():
            if entry.model in seen:
                continue
            seen.add(entry.model)
            out.append(entry)
        return out


def resolve_lifecycle_path() -> str:
    explicit = env_str("SWITCH_LIFECYCLE_FILE")
    if explicit:
        return explicit
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "config", "switch_lifecycle.yaml"))
    for path in ("/config/switch_lifecycle.yaml", repo, "config/switch_lifecycle.yaml"):
        if os.path.isfile(path):
            return path
    return ""


def _epoch(value):
    """YAML dates arrive as datetime.date. Strings still go through date_to_epoch."""
    if isinstance(value, datetime):
        value = value.date()
    if isinstance(value, date):
        try:
            return float(calendar.timegm((value.year, value.month, value.day, 0, 0, 0)))
        except (ValueError, OverflowError):
            return None
    return date_to_epoch(value)


def load_lifecycle(path: str = "") -> SwitchLifecycle:
    path = path or resolve_lifecycle_path()
    spec = SwitchLifecycle()
    if not path or not os.path.isfile(path):
        return spec
    try:
        import yaml
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    except (OSError, Exception) as e:  # noqa: BLE001
        log.warning("switch lifecycle %s unreadable: %s", path, e)
        return spec
    if not isinstance(raw, dict):
        return spec
    for klass in ("legacy", "new"):
        for item in raw.get(klass) or []:
            if not isinstance(item, dict) or not item.get("model"):
                continue
            model = str(item["model"]).strip()
            entry = LifecycleEntry(
                model=model,
                klass=klass,
                end_of_sale=_epoch(item.get("end_of_sale")),
                end_of_vuln=_epoch(item.get("end_of_vulnerability_support")),
                end_of_hw=_epoch(item.get("end_of_hw_support")),
            )
            spec.by_key[model.upper()] = entry
    return spec
