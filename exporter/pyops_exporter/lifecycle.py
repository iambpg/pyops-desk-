"""Switch lifecycle classes and YAML end-of-support dates.

The Cisco EoX API is the preferred source for dates. YAML dates are the
fallback when that API is disabled or returns nothing for a PID.

Class order is exact model, then an announced EoX end-of-sale date, then a
family pattern. Exact model matching ignores a trailing -K9.
"""
from __future__ import annotations

import calendar
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import date, datetime

from .config import env_str
from .util import date_to_epoch

log = logging.getLogger(__name__)

_K9 = "-K9"


def pid_forms(value: str) -> list[str]:
    """Uppercase PID and its optional -K9 twin. Empty input yields nothing."""
    key = (value or "").strip().upper()
    if not key:
        return []
    if key.endswith(_K9):
        bare = key[: -len(_K9)]
        return [key, bare] if bare else [key]
    return [key, key + _K9]


def announced_sale_pids(rows: list[dict], enabled: bool) -> set[str]:
    """PIDs whose cached EoX row has an end-of-sale date. Empty when the API is off."""
    if not enabled:
        return set()
    found: set[str] = set()
    for row in rows or []:
        if not isinstance(row, dict) or not row.get("end_of_sale"):
            continue
        found.update(pid_forms(str(row.get("pid") or "")))
    return found


def has_announced_sale(part_number: str, model: str, pids: set[str]) -> bool:
    if not pids:
        return False
    for value in (part_number, model):
        for form in pid_forms(value):
            if form in pids:
                return True
    return False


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
    families: list[tuple[str, re.Pattern]] = field(default_factory=list)

    def lookup(self, part_number: str, model: str) -> LifecycleEntry | None:
        for key in (part_number, model):
            for form in pid_forms(key or ""):
                hit = self.by_key.get(form)
                if hit:
                    return hit
        return None

    def match(self, part_number: str, model: str, *, announced_eos: bool = False) -> tuple[str, str]:
        """Return (class, rule). rule is exact, family, eox, or "" when nothing matched."""
        hit = self.lookup(part_number, model)
        if hit:
            return hit.klass, "exact"
        if announced_eos:
            return "legacy", "eox"
        family = self._family(part_number, model)
        if family:
            return family, "family"
        return "other", ""

    def classify(self, part_number: str, model: str, *, announced_eos: bool = False) -> str:
        return self.match(part_number, model, announced_eos=announced_eos)[0]

    def _family(self, part_number: str, model: str) -> str:
        for key in (part_number, model):
            text = (key or "").strip()
            if not text:
                continue
            for klass, cre in self.families:
                if cre.search(text):
                    return klass
        return ""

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
    return _load_spec(path or resolve_lifecycle_path(), "switch")


# Family rules for wireless PIDs. config/wireless_lifecycle.yaml replaces these
# when that file is present, so the shipped file is the configurable source.
DEFAULT_WIRELESS_FAMILY = {
    "legacy": (
        r"^AIR-CAP",
        r"^AIR-AP1",
        r"^AIR-AP2",
        r"^AIR-AP3",
        r"^AIR-CT",
    ),
    "new": (
        r"^C91",
        r"^CW91",
        r"^C9800",
    ),
}


def resolve_wireless_lifecycle_path() -> str:
    explicit = env_str("WIRELESS_LIFECYCLE_FILE")
    if explicit:
        return explicit
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "config", "wireless_lifecycle.yaml"))
    for path in ("/config/wireless_lifecycle.yaml", repo, "config/wireless_lifecycle.yaml"):
        if os.path.isfile(path):
            return path
    return ""


def load_wireless_lifecycle(path: str = "") -> SwitchLifecycle:
    """Wireless classes. A missing file uses DEFAULT_WIRELESS_FAMILY.

    A present file is taken as written, including an empty family section,
    so the rules stay configurable.
    """
    chosen = path or resolve_wireless_lifecycle_path()
    if not chosen or not os.path.isfile(chosen):
        return _family_spec(DEFAULT_WIRELESS_FAMILY)
    return _load_spec(chosen, "wireless")


def _family_spec(families: dict) -> SwitchLifecycle:
    spec = SwitchLifecycle()
    for klass, patterns in families.items():
        if str(klass) not in ("legacy", "new"):
            continue
        if isinstance(patterns, str):
            patterns = [patterns]
        for pat in patterns or []:
            try:
                spec.families.append((str(klass), re.compile(str(pat), re.IGNORECASE)))
            except re.error as e:
                log.warning("wireless lifecycle family %s %r is not a regex (%s)", klass, pat, e)
    return spec


def _load_spec(path: str, what: str) -> SwitchLifecycle:
    spec = SwitchLifecycle()
    if not path or not os.path.isfile(path):
        return spec
    try:
        import yaml
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    except (OSError, Exception) as e:  # noqa: BLE001
        log.warning("%s lifecycle %s unreadable: %s", what, path, e)
        return spec
    if not isinstance(raw, dict):
        return spec
    family = raw.get("family") or {}
    if isinstance(family, dict):
        for klass, patterns in family.items():
            if str(klass) not in ("legacy", "new"):
                log.warning("%s lifecycle family class %s ignored", what, klass)
                continue
            if isinstance(patterns, str):
                patterns = [patterns]
            for pat in patterns or []:
                try:
                    spec.families.append((str(klass), re.compile(str(pat), re.IGNORECASE)))
                except re.error as e:
                    log.warning("%s lifecycle family %s %r is not a regex (%s)", what, klass, pat, e)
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
            for key in pid_forms(model):
                prev = spec.by_key.get(key)
                if prev is not None and prev.model.upper() != model.upper():
                    log.warning("%s lifecycle %s also matches %s; keeping %s", what, model, prev.model, prev.model)
                    continue
                spec.by_key[key] = entry
    return spec
