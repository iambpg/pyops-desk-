"""FortiAnalyzer 7.2 read-only log search and FortiView tasks.

Targets FAZ 7.2.8 JSON-RPC:

  add  /logview/adom/<adom>/logsearch
  get  /logview/adom/<adom>/logsearch/<tid>          (poll until percentage is 100)
  get  /logview/adom/<adom>/logsearch/count/<tid>
  get  /logview/adom/<adom>/logsearch/<tid>          (limit/offset pages)
  delete /logview/adom/<adom>/logsearch/<tid>

  add  /fortiview/adom/<adom>/<view>/run
  get  /fortiview/adom/<adom>/<view>/run/<tid>
  delete /fortiview/adom/<adom>/<view>/run/<tid>

`start` and `end` are local time strings in the FortiAnalyzer zone
(YYYY-MM-DD HH:MM:SS, CAT / Africa/Johannesburg). Deleting a task removes the
query, not logs or configuration. A failed task is still deleted.
"""
from __future__ import annotations

import logging
import time
from typing import Any, Callable, Optional

from .http import ApiError
from .util import to_float

log = logging.getLogger(__name__)

Pause = Callable[[float], None]


def tid_of(result: dict) -> Any:
    if not isinstance(result, dict):
        return None
    for key in ("tid", "taskid", "task-id"):
        if result.get(key) not in (None, ""):
            return result.get(key)
    data = result.get("data")
    if isinstance(data, dict):
        return tid_of(data)
    return None


def percent_of(result: dict) -> Optional[float]:
    if not isinstance(result, dict):
        return None
    if "percentage" in result:
        return to_float(result.get("percentage"))
    data = result.get("data")
    if isinstance(data, dict) and "percentage" in data:
        return to_float(data.get("percentage"))
    return None


def count_of(result: dict) -> Optional[int]:
    if not isinstance(result, dict):
        return None
    objects = [result]
    data = result.get("data")
    if isinstance(data, dict):
        objects.append(data)
    for obj in objects:
        # 7.2.8 logsearch get puts total-count on the result next to data. return-lines
        # is the page size, not the total, so it is not used as the count.
        for key in ("total-count", "total-lines", "total_lines", "matched-logs", "total-logs", "total", "count"):
            if key in obj:
                num = to_float(obj.get(key))
                if num is not None and num >= 0:
                    return int(num)
    return None


def unwrap_row(row: dict) -> dict:
    """FAZ sometimes wraps one log as {"log": {...}}."""
    if not isinstance(row, dict):
        return {}
    for key in ("log", "logs"):
        inner = row.get(key)
        if isinstance(inner, dict) and any(
            k in inner for k in ("logdesc", "devname", "logid", "appname", "app", "cpu", "mem", "srcip")
        ):
            return inner
    return row


def rows_of(result: dict) -> list[dict]:
    if not isinstance(result, dict):
        return []
    data = result.get("data")
    if isinstance(data, list):
        return [unwrap_row(x) for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("logs", "rows", "result", "data", "entries"):
            value = data.get(key)
            if isinstance(value, list):
                return [unwrap_row(x) for x in value if isinstance(x, dict)]
        if any(k in data for k in ("logdesc", "devname", "logid", "appname", "app", "cpu")):
            return [unwrap_row(data)]
    return []


def adom_names(rpc) -> list[str]:
    data = rpc.get("/dvmdb/adom", fields=["name"]) or []
    if isinstance(data, dict):
        data = [data]
    names = []
    for row in data:
        if isinstance(row, dict) and row.get("name"):
            names.append(str(row["name"]))
    return names


def device_rows(rpc, adom: str) -> list[dict]:
    """Registered devices. Retries without `fields` when that parameter is rejected."""
    url = f"/dvmdb/adom/{adom}/device"
    try:
        data = rpc.get(url, fields=["name", "sn", "ip"])
    except ApiError as e:
        log.debug("faz devices %s with fields failed (%s); retrying", adom, e)
        data = rpc.get(url)
    if data is None:
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    return [row for row in data if isinstance(row, dict)]


def _poll(rpc, url: str, timeout: float, pause: Pause, poll_s: float, on_percentage: Optional[Callable[[object], None]] = None) -> dict:
    """Poll until percentage is 100. A reported 0 is still running (7.2.8 stays at 0 for minutes)."""
    deadline = time.monotonic() + timeout
    polls = 0
    last: dict = {}
    seen = None
    params = {"apiver": 3, "limit": 1, "offset": 0}
    while True:
        polls += 1
        last = rpc.call("get", url, params)
        pct = percent_of(last)
        if on_percentage is not None and pct != seen:
            on_percentage(pct)
            seen = pct
        if pct is not None and pct >= 100:
            return last
        if pct is None and (rows_of(last) or polls >= 3):
            return last
        if time.monotonic() >= deadline:
            raise ApiError(f"task {url} not finished (percentage={pct}) after {int(timeout)}s")
        pause(poll_s)


def _delete(rpc, url: str) -> None:
    try:
        rpc.delete(url, {"apiver": 3})
    except ApiError as e:
        log.warning("faz task delete %s failed: %s", url, e)


def _add(rpc, url: str, params: dict) -> dict:
    """7.2 `devid` first. One retry with `devname`, then one with `=` instead of `==`."""
    try:
        return rpc.add(url, params)
    except ApiError as first:
        msg = str(first).lower()
        if any(word in msg for word in ("devid", "devname", "device")):
            alt = dict(params)
            alt["device"] = [{"devname": "All_FortiGate"}]
            log.info("faz %s retrying with devname after: %s", url, first)
            try:
                return rpc.add(url, alt)
            except ApiError:
                pass
        filt = params.get("filter") or ""
        if "==" in str(filt):
            alt = dict(params)
            alt["filter"] = str(filt).replace("==", "=")
            log.info("faz %s retrying filter with '=' after: %s", url, first)
            return rpc.add(url, alt)
        raise


def run_logsearch(
    rpc,
    adom: str,
    logtype: str,
    filter_s: str,
    start: str,
    end: str,
    *,
    timeout: float = 600,
    page: int = 500,
    max_rows: int = 20000,
    pause: Pause = time.sleep,
    poll_s: float = 5,
) -> tuple[list[dict], bool]:
    """Return (rows, truncated). Raises ApiError when the task cannot be created or finished."""
    url = f"/logview/adom/{adom}/logsearch"
    params: dict = {
        "apiver": 3,
        "device": [{"devid": "All_FortiGate"}],
        "logtype": logtype or "event",
        "time-order": "desc",
        "time-range": {"start": start, "end": end},
        "case-sensitive": False,
    }
    if filter_s:
        params["filter"] = filter_s
    created = _add(rpc, url, params)
    tid = tid_of(created)
    if tid in (None, ""):
        raise ApiError(f"logsearch {adom} returned no tid")
    task = f"{url}/{tid}"
    try:
        ready = _poll(rpc, task, timeout, pause, poll_s)
        total = count_of(ready)
        try:
            total = count_of(rpc.call("get", f"{url}/count/{tid}", {"apiver": 3})) or total
        except ApiError as e:
            log.debug("faz logsearch count %s/%s failed: %s", adom, tid, e)
        rows: list[dict] = []
        offset = 0
        limit = max(1, page)
        while len(rows) < max_rows:
            res = rpc.call("get", task, {"apiver": 3, "limit": limit, "offset": offset})
            chunk = rows_of(res)
            if not chunk:
                break
            rows.extend(chunk)
            offset += len(chunk)
            if len(chunk) < limit:
                break
            if total is not None and offset >= total:
                break
        truncated = False
        if len(rows) > max_rows:
            rows = rows[:max_rows]
            truncated = True
        if total is not None and total > len(rows):
            truncated = True
        if truncated:
            log.warning(
                "faz logsearch %s %s truncated at %d rows (reported total %s)",
                adom, filter_s or logtype, len(rows), total,
            )
        return rows, truncated
    finally:
        _delete(rpc, task)


def run_fortiview(
    rpc,
    adom: str,
    view: str,
    filter_s: str,
    start: str,
    end: str,
    *,
    sort: str = "bandwidth",
    limit: int = 10,
    timeout: float = 1800,
    pause: Pause = time.sleep,
    poll_s: float = 10,
) -> list[dict]:
    """Run one FortiView and return data rows. Raises ApiError on failure."""
    url = f"/fortiview/adom/{adom}/{view}/run"
    params: dict = {
        "apiver": 3,
        "device": [{"devid": "All_FortiGate"}],
        "time-range": {"start": start, "end": end},
        "limit": max(1, limit),
    }
    if filter_s:
        params["filter"] = filter_s
    if sort:
        params["sort-by"] = [{"field": sort, "order": "desc"}]
    try:
        created = _add(rpc, url, params)
    except ApiError:
        if sort:
            log.info("faz fortiview %s/%s retrying without sort-by", adom, view)
            bare = {k: v for k, v in params.items() if k != "sort-by"}
            created = _add(rpc, url, bare)
        else:
            raise
    tid = tid_of(created)
    if tid in (None, ""):
        raise ApiError(f"fortiview {adom}/{view} returned no tid")
    task = f"{url}/{tid}"
    try:
        ready = _poll(
            rpc, task, timeout, pause, poll_s,
            on_percentage=lambda pct: log.info("faz fortiview %s/%s percentage=%s", adom, view, pct),
        )
        full = rpc.call("get", task, {"apiver": 3, "limit": max(1, limit)})
        rows = rows_of(full) or rows_of(ready)
        return rows
    finally:
        _delete(rpc, task)
