"""Small parsing helpers shared by collectors."""
from __future__ import annotations

import calendar
import re
import time
from typing import Any, Optional

from prometheus_client.core import GaugeMetricFamily


def gauge(name: str, doc: str, labels: Optional[list[str]] = None) -> GaugeMetricFamily:
    return GaugeMetricFamily(name, doc, labels=labels or [])


def to_float(v: Any) -> Optional[float]:
    """Best-effort numeric conversion; handles '75%', '12', 12, None."""
    if v is None or isinstance(v, bool):
        return None if v is None else float(v)
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        m = re.search(r"-?\d+(?:\.\d+)?", v)
        if m:
            return float(m.group(0))
    return None


_DATE_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")


def date_to_epoch(v: Any) -> Optional[float]:
    """'2027-01-31' (or '2027-01-31 00:00:00', or {'value': '2027-01-31'}) -> UTC epoch seconds."""
    if isinstance(v, dict):
        v = v.get("value")
    if not isinstance(v, str):
        return None
    m = _DATE_RE.search(v)
    if not m:
        return None
    y, mo, d = (int(x) for x in m.groups())
    if y < 1990:
        return None
    try:
        return float(calendar.timegm((y, mo, d, 0, 0, 0)))
    except (ValueError, OverflowError):
        return None


def days_until(epoch: Optional[float]) -> Optional[float]:
    if epoch is None:
        return None
    return round((epoch - time.time()) / 86400.0, 2)


def label(v: Any, default: str = "unknown", maxlen: int = 120) -> str:
    """Make a safe label value."""
    if v is None:
        return default
    s = str(v).strip()
    if not s:
        return default
    return s[:maxlen]


_SAP = re.compile(r"^[A-Za-z]{2}[0-9]{2}\Z")


def sap_code(name) -> str:
    """First four characters of the device name, uppercased, when they are two letters and two digits."""
    head = str(name or "").strip()[:4]
    if _SAP.fullmatch(head):
        return head.upper()
    return ""


def chunks(seq: list, n: int):
    for i in range(0, len(seq), n):
        yield seq[i : i + n]
