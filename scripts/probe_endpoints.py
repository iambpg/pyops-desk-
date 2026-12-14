"""READ-ONLY API shape probe. Prints the structure (keys, types, truncated sample) of the responses the
exporter relies on, so you can verify endpoints/versions on YOUR systems and paste the output back for tuning.

  docker compose exec runner python /scripts/probe_endpoints.py dnac|ise|infoblox|fmg|faz|cisco|fortimanager-extenders|fortimanager-sdwan|fortimanager-descriptions|fortianalyzer-login|fortianalyzer-logsearch|fortianalyzer-fortiview|netbox-switches|wlc-targets|wlc-snmp|cisco-eox|cisco-sn [SERIAL|ADOM|DEVICE|IP]

fortimanager-extenders prints keys only (no values, no secrets) for the FortiExtender candidate
URLs against one ADOM and one device. Optional second argument is an ADOM name (for example pnp-sa).
fortimanager-sdwan <device> prints that device's serial, SD-WAN member interface/zone names,
template assignment, and interface description (no secrets). The vendor label uses description, not alias.
fortimanager-descriptions [adom] lists distinct interface descriptions in pnp ADOMs, with counts,
and prints each device name and serial (dvmdb sn).
netbox-switches prints active switch counts by part number/model and the role slugs found.
A role that returns HTTP 400 is skipped; the other roles are still collected.
wlc-targets lists wireless controllers from NetBox (role WLC_ROLE, default wireless-controller)
plus config/wlc_targets.yaml. It prints the name and the IP. The token is not printed.
wlc-snmp <ip> reads sysDescr, the AP count, and the SSID list. The SNMP community is not printed.
cisco-eox <pid,...> and cisco-sn <serial,...> call the official Cisco Support APIs (not cway.cisco.com/sncheck).

fortianalyzer-login prints the FortiAnalyzer version and ADOM names.
fortianalyzer-logsearch <adom> <filter> runs one 7.2 log search over the last hour (CAT) and prints the first 5 logs.
fortianalyzer-fortiview <adom> <view> [devid] [hours] runs one FortiView.
  hours defaults to 1. A numeric third argument is hours when devid is omitted.
  Example: fortianalyzer-fortiview pnp top-applications FG100E1234567890 1
  The poll waits up to 600s (or FAZ_FORTIVIEW_TIMEOUT) and prints percentage only when it changes.
Passwords, API tokens, and session ids are never printed.

Credentials come from the container env (.env) and are never printed. Values for keys that look secret are masked.
"""
import json
import re
import sys
from datetime import datetime, timedelta, timezone

from pyops_helpers import env, session

# Exact secret keys only. Substring matches hid sessions, session_block, and session_pass.
_SECRET_KEYS = {
    "session",
    "session_id",
    "sessionid",
    "passwd",
    "password",
    "token",
    "apikey",
    "api_key",
    "secret",
    "client_secret",
    "access_token",
    "refresh_token",
}


def is_secret_key(key) -> bool:
    return str(key).strip().lower().replace("-", "_") in _SECRET_KEYS


def shape(obj, depth=0):
    pad = "  " * depth
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:40]:
            if is_secret_key(k):
                print(f"{pad}{k}: <masked>")
            elif isinstance(v, (dict, list)):
                print(f"{pad}{k}: {type(v).__name__}({len(v)})")
                if depth < 3:
                    shape(v, depth + 1)
            else:
                print(f"{pad}{k}: {str(v)[:80]!r}")
    elif isinstance(obj, list):
        if obj:
            print(f"{pad}[0] of {len(obj)}:")
            shape(obj[0], depth + 1)
    else:
        print(f"{pad}{str(obj)[:200]!r}")


def keys_only(obj, depth=0):
    """Print container structure and key names. Scalar values are types, never contents."""
    pad = "  " * depth
    if isinstance(obj, dict):
        if not obj:
            print(f"{pad}dict(0)")
            return
        for k in list(obj.keys())[:40]:
            v = obj[k]
            if is_secret_key(k):
                print(f"{pad}{k}: <masked>")
            elif isinstance(v, dict):
                print(f"{pad}{k}: dict({len(v)})")
                if depth < 3:
                    keys_only(v, depth + 1)
            elif isinstance(v, list):
                print(f"{pad}{k}: list({len(v)})")
                if depth < 3 and v and isinstance(v[0], (dict, list)):
                    keys_only(v[0], depth + 1)
            else:
                print(f"{pad}{k}: {type(v).__name__}")
    elif isinstance(obj, list):
        print(f"{pad}list({len(obj)})")
        if obj and depth < 4:
            keys_only(obj[0], depth + 1)
    elif obj is None:
        print(f"{pad}none")
    else:
        print(f"{pad}{type(obj).__name__}")


def show(title, resp):
    print(f"\n=== {title} -> HTTP {resp.status_code}")
    try:
        shape(resp.json())
    except ValueError:
        print(resp.text[:400])


def forti(prefix):
    s = session(False)
    url = env(f"{prefix}_URL", required=True).rstrip("/") + "/jsonrpc"
    def call(method, path, sid=None, **extra):
        req = {"id": 1, "method": method, "params": [dict({"url": path}, **extra)]}
        if sid:
            req["session"] = sid
        return s.post(url, json=req, timeout=20)
    r = call("exec", "/sys/login/user", data={"user": env(f"{prefix}_USERNAME", required=True), "passwd": env(f"{prefix}_PASSWORD", required=True)})
    sid = r.json().get("session")
    try:
        for p in ["/sys/status", "/dvmdb/adom", "/cli/global/system/performance"]:
            show(f"get {p}", call("get", p, sid))
        adoms = call("get", "/dvmdb/adom", sid, fields=["name"]).json()["result"][0].get("data") or []
        if adoms:
            show(f"get /dvmdb/adom/{adoms[0]['name']}/device", call("get", f"/dvmdb/adom/{adoms[0]['name']}/device", sid, fields=["name", "ip", "sn", "conn_status", "conf_status", "db_status"]))
    finally:
        call("exec", "/sys/logout", sid)


# Same candidate URLs as exporter/pyops_exporter/collectors/fortimanager.py.
_ADOM_EXTENDER_URLS = (
    "/pm/config/adom/{adom}/obj/extension-controller/extender",
    "/pm/config/adom/{adom}/obj/extender-controller/extender",
    "/dvmdb/adom/{adom}/extender",
)
_DEVICE_EXTENDER_URLS = (
    "/pm/config/device/{device}/vdom/root/extension-controller/extender",
    "/pm/config/device/{device}/vdom/root/extender-controller/extender",
)


def probe_fmg_extenders(adom_arg):
    """Keys-only shape of the FortiExtender candidate endpoints for one device."""
    s = session(False)
    url = env("FMG_URL", required=True).rstrip("/") + "/jsonrpc"

    def call(method, path, sid=None, **extra):
        req = {"id": 1, "method": method, "params": [dict({"url": path}, **extra)]}
        if sid:
            req["session"] = sid
        return s.post(url, json=req, timeout=30)

    def show_get(path, sid):
        resp = call("get", path, sid)
        print(f"\n=== get {path} -> HTTP {resp.status_code}")
        try:
            body = resp.json()
        except ValueError:
            print("non-json response")
            return
        result = {}
        if isinstance(body, dict):
            results = body.get("result") or []
            if results and isinstance(results[0], dict):
                result = results[0]
        status = result.get("status") if isinstance(result, dict) else None
        if isinstance(status, dict):
            print(f"jsonrpc code={status.get('code')} message={status.get('message')}")
        else:
            print("jsonrpc status: missing")
        print("data:")
        keys_only(result.get("data") if isinstance(result, dict) else None)

    login = call("exec", "/sys/login/user", data={"user": env("FMG_USERNAME", required=True), "passwd": env("FMG_PASSWORD", required=True)})
    print(f"login -> HTTP {login.status_code}")
    try:
        sid = login.json().get("session")
    except ValueError:
        print("login response was not JSON")
        return
    if not sid:
        print("login returned no session")
        return
    try:
        adom_resp = call("get", "/dvmdb/adom", sid, fields=["name"])
        try:
            adoms = adom_resp.json()["result"][0].get("data") or []
        except (ValueError, KeyError, IndexError, TypeError):
            adoms = []
        names = [a.get("name") for a in adoms if isinstance(a, dict) and a.get("name")]
        if adom_arg:
            adom = adom_arg
        else:
            adom = next((n for n in names if "pnp" in n.lower()), names[0] if names else "")
        if not adom:
            print("no ADOM returned")
            return
        print(f"adom={adom}")
        dev_resp = call("get", f"/dvmdb/adom/{adom}/device", sid, fields=["name"])
        try:
            devs = dev_resp.json()["result"][0].get("data") or []
        except (ValueError, KeyError, IndexError, TypeError):
            devs = []
        device = next((d.get("name") for d in devs if isinstance(d, dict) and d.get("name")), "")
        print(f"device={device or '(none)'}")
        for tmpl in _ADOM_EXTENDER_URLS:
            show_get(tmpl.format(adom=adom), sid)
        if device:
            for tmpl in _DEVICE_EXTENDER_URLS:
                show_get(tmpl.format(device=device), sid)
        else:
            print("no device in this ADOM; skipped per-device extender URLs")
    finally:
        call("exec", "/sys/logout", sid)


def probe_fmg_sdwan(device):
    """Interface, zone, alias, and template names for one FortiGate. No secret values."""
    if not device:
        print("usage: probe_endpoints.py fortimanager-sdwan <device-name>")
        return
    s = session(False)
    url = env("FMG_URL", required=True).rstrip("/") + "/jsonrpc"

    def call(method, path, sid=None, **extra):
        req = {"id": 1, "method": method, "params": [dict({"url": path}, **extra)]}
        if sid:
            req["session"] = sid
        return s.post(url, json=req, timeout=30)

    def result_of(resp):
        try:
            body = resp.json()
        except ValueError:
            return {}, None
        results = body.get("result") if isinstance(body, dict) else None
        result = results[0] if results and isinstance(results[0], dict) else {}
        status = result.get("status") if isinstance(result, dict) else None
        code = status.get("code") if isinstance(status, dict) else None
        return result, code

    login = call("exec", "/sys/login/user", data={"user": env("FMG_USERNAME", required=True), "passwd": env("FMG_PASSWORD", required=True)})
    print(f"login -> HTTP {login.status_code}")
    try:
        sid = login.json().get("session")
    except ValueError:
        print("login response was not JSON")
        return
    if not sid:
        print("login returned no session")
        return
    try:
        adom_resp = call("get", "/dvmdb/adom", sid, fields=["name"])
        result, _code = result_of(adom_resp)
        names = [a.get("name") for a in (result.get("data") or []) if isinstance(a, dict) and a.get("name")]
        adom = ""
        serial = ""
        for name in names:
            found, code = result_of(call("get", f"/dvmdb/adom/{name}/device", sid, filter=["name", "==", device], fields=["name", "sn"]))
            rows = found.get("data") or []
            hit = next((d for d in rows if isinstance(d, dict) and d.get("name") == device), None)
            if code == 0 and hit:
                adom = name
                serial = str(hit.get("sn") or "")
                break
        print(f"device={device}")
        print(f"serial={serial or '(none)'}")
        print(f"adom={adom or '(not found)'}")
        if not adom:
            return
        prof, code = result_of(call("get", f"/pm/wanprof/adom/{adom}", sid, option=["scope member"]))
        print(f"\n=== get /pm/wanprof/adom/{adom} -> jsonrpc code={code}")
        print("templates:")
        for row in prof.get("data") or []:
            if not isinstance(row, dict):
                continue
            scope = row.get("scope member") or row.get("scope-member") or []
            if isinstance(scope, dict):
                scope = [scope]
            if any(isinstance(item, dict) and item.get("name") == device for item in scope):
                print(f"  {row.get('name')}")
        for path in (
            f"/pm/config/device/{device}/vdom/root/system/sdwan/members",
            f"/pm/config/device/{device}/vdom/root/system/virtual-wan-link/members",
            f"/pm/config/device/{device}/global/system/interface",
            f"/pm/config/device/{device}/vdom/root/system/interface",
        ):
            got, code = result_of(call("get", path, sid, fields=["name", "interface", "zone", "comment", "alias", "description"]))
            print(f"\n=== get {path} -> jsonrpc code={code}")
            data = got.get("data") or []
            if isinstance(data, dict):
                data = [data]
            if not isinstance(data, list):
                print("data: (not a list)")
                continue
            print(f"rows: {len(data)}")
            for item in data[:30]:
                if not isinstance(item, dict):
                    continue
                iface = item.get("interface") or item.get("name")
                zone = item.get("zone")
                alias = item.get("alias")
                desc = item.get("description")
                comment = item.get("comment")
                print(f"  interface={iface!r} zone={zone!r} alias={alias!r} description={desc!r} comment={comment!r}")
    finally:
        call("exec", "/sys/logout", sid)


def _map_description(text, rules):
    """First vendor_rules hit, else the raw description, else unknown."""
    raw = (text or "").strip()
    if not raw:
        return "unknown"
    for name, patterns in rules:
        for cre in patterns:
            if cre.search(raw):
                return name
    return raw


def _load_vendor_rules():
    import os
    import re
    path = (env("FMG_SDWAN_PATTERNS") or "").strip()
    candidates = [path, "/config/sdwan_patterns.yaml", os.path.join(os.path.dirname(__file__), "..", "config", "sdwan_patterns.yaml")]
    raw = None
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            try:
                import yaml
                with open(candidate, encoding="utf-8") as fh:
                    raw = yaml.safe_load(fh) or {}
                break
            except Exception as exc:
                print(f"vendor rules {candidate} unreadable: {exc}")
                return []
    rules = []
    body = (raw or {}).get("vendor_rules") or {}
    if isinstance(body, dict):
        for name, pats in body.items():
            compiled = []
            for pat in pats if isinstance(pats, list) else [pats]:
                if isinstance(pat, str) and pat.strip():
                    try:
                        compiled.append(re.compile(pat, re.I))
                    except re.error as exc:
                        print(f"vendor rule {name} {pat!r} skipped: {exc}")
            if compiled:
                rules.append((str(name), compiled))
    return rules


def probe_fmg_descriptions(adom_arg):
    """Distinct interface descriptions per pnp ADOM, with counts. No secrets.

    The vendor column is what the exporter will use: a vendor_rules name when
    the description matches, the raw description otherwise, or unknown.
    """
    s = session(False)
    url = env("FMG_URL", required=True).rstrip("/") + "/jsonrpc"
    rules = _load_vendor_rules()

    def call(method, path, sid=None, **extra):
        req = {"id": 1, "jsonrpc": "2.0", "method": method, "params": [dict({"url": path}, **extra)]}
        if sid:
            req["session"] = sid
        return s.post(url, json=req, timeout=60)

    def result_of(resp):
        try:
            body = resp.json()
        except ValueError:
            return {}, None
        results = body.get("result") if isinstance(body, dict) else None
        result = results[0] if isinstance(results, list) and results and isinstance(results[0], dict) else (results if isinstance(results, dict) else {})
        status = result.get("status") if isinstance(result, dict) else None
        code = status.get("code") if isinstance(status, dict) else None
        return result, code

    login = call("exec", "/sys/login/user", data={"user": env("FMG_USERNAME", required=True), "passwd": env("FMG_PASSWORD", required=True)})
    print(f"login -> HTTP {login.status_code}")
    try:
        sid = login.json().get("session")
    except ValueError:
        print("login response was not JSON")
        return
    if not sid:
        print("login returned no session")
        return
    try:
        adom_resp = call("get", "/dvmdb/adom", sid, fields=["name"])
        result, _code = result_of(adom_resp)
        names = [a.get("name") for a in (result.get("data") or []) if isinstance(a, dict) and a.get("name")]
        if adom_arg:
            picked = [n for n in names if n == adom_arg] or [adom_arg]
        else:
            picked = [n for n in names if "pnp" in n.lower()]
        print(f"adoms: {', '.join(picked) if picked else '(none)'}")
        for adom in picked:
            dev_resp = call("get", f"/dvmdb/adom/{adom}/device", sid, fields=["name", "sn"])
            found, code = result_of(dev_resp)
            devices = [d for d in (found.get("data") or []) if isinstance(d, dict) and d.get("name")]
            print(f"\n=== {adom} devices={len(devices)} jsonrpc code={code}")
            counts = {}
            for dev in devices:
                name = dev.get("name")
                serial = dev.get("sn") or ""
                got, icode = result_of(call(
                    "get", f"/pm/config/device/{name}/global/system/interface", sid,
                    fields=["name", "description"],
                ))
                rows = got.get("data") or []
                if icode not in (0, None) or not isinstance(rows, list) or not rows:
                    got, icode = result_of(call(
                        "get", f"/pm/config/device/{name}/vdom/root/system/interface", sid,
                        fields=["name", "description"],
                    ))
                    rows = got.get("data") or []
                if not isinstance(rows, list):
                    print(f"  device={name} serial={serial or '(none)'} interfaces=error code={icode}")
                    continue
                print(f"  device={name} serial={serial or '(none)'} interfaces={len(rows)}")
                for item in rows:
                    if not isinstance(item, dict):
                        continue
                    desc = item.get("description")
                    text = desc.strip() if isinstance(desc, str) else ""
                    key = text or "(empty)"
                    slot = counts.setdefault(key, {"n": 0, "vendor": _map_description(text, rules)})
                    slot["n"] += 1
            print("descriptions:")
            for text, slot in sorted(counts.items(), key=lambda kv: (-kv[1]["n"], kv[0].lower())):
                print(f"  {slot['n']:5d}  vendor={slot['vendor']!r}  description={text!r}")
    finally:
        call("exec", "/sys/logout", sid)


def _faz_verify():
    raw = (env("FAZ_VERIFY_SSL", "false") or "false").strip()
    low = raw.lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off", ""):
        return False
    return raw


def _faz_tz():
    name = (env("FAZ_TIMEZONE", "Africa/Johannesburg") or "Africa/Johannesburg").strip()
    upper = name.upper().replace(" ", "")
    if upper in ("CAT", "SAST", "UTC+2", "UTC+02", "UTC+02:00", "GMT+2"):
        return timezone(timedelta(hours=2))
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:
        return timezone(timedelta(hours=2))


def _mask(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            out[k] = "<masked>" if is_secret_key(k) else _mask(v)
        return out
    if isinstance(obj, list):
        return [_mask(v) for v in obj[:8]]
    if isinstance(obj, str) and len(obj) > 400:
        return obj[:400] + "..."
    return obj


def _faz_open():
    """Return (session, url, call, close). call(method, path, **extra) -> response. Never prints secrets."""
    s = session(_faz_verify())
    url = env("FAZ_URL", required=True).rstrip("/") + "/jsonrpc"
    token = (env("FAZ_API_TOKEN") or "").strip()

    def call(method, path, sid=None, **extra):
        # FAZ 7.2.8 returns error -32600 unless jsonrpc 2.0 is set, including on delete.
        req = {"id": 1, "jsonrpc": "2.0", "method": method, "params": [dict({"url": path}, **extra)]}
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if sid:
            req["session"] = sid
        return s.post(url, json=req, headers=headers, timeout=60)

    def result_of(resp):
        try:
            body = resp.json()
        except ValueError:
            return {}, None
        if not isinstance(body, dict):
            return {}, None
        err = body.get("error")
        if isinstance(err, dict) and ("code" in err or "message" in err):
            code = err.get("code")
            message = str(err.get("message") or "")
            print(f"jsonrpc error code={code} message={message}")
            return {"status": {"code": code, "message": message}, "error": err}, code
        raw = body.get("result")
        if isinstance(raw, list):
            res = raw[0] if raw and isinstance(raw[0], dict) else {}
        elif isinstance(raw, dict):
            res = raw
        else:
            res = {}
        status = res.get("status") if isinstance(res, dict) else None
        if isinstance(status, dict) and "code" in status:
            code = status.get("code")
        else:
            # apiver 3 success often has percentage/tid/data and no status block.
            code = None
        return res, code

    sid = None
    if token:
        print("auth=bearer")
    else:
        login = call(
            "exec", "/sys/login/user",
            data={"user": env("FAZ_USERNAME", required=True), "passwd": env("FAZ_PASSWORD", required=True)},
        )
        print(f"login -> HTTP {login.status_code}")
        res, code = result_of(login)
        try:
            sid = login.json().get("session")
        except ValueError:
            sid = None
        if not sid:
            message = ""
            status = res.get("status") if isinstance(res, dict) else None
            if isinstance(status, dict):
                message = str(status.get("message") or "")
            print(f"login failed code={code} message={message}")
            return None
        print("login session=yes")

    def close():
        if sid:
            call("exec", "/sys/logout", sid)

    return {"call": call, "sid": sid, "result_of": result_of, "close": close}


def _faz_local_hour():
    tz = _faz_tz()
    end = datetime.now(tz).replace(microsecond=0)
    start = end - timedelta(hours=1)
    return start.strftime("%Y-%m-%d %H:%M:%S"), end.strftime("%Y-%m-%d %H:%M:%S")


def _faz_tid(result):
    if not isinstance(result, dict):
        return None
    if result.get("tid") not in (None, ""):
        return result.get("tid")
    data = result.get("data")
    if isinstance(data, dict):
        return data.get("tid")
    return None


def _faz_rows(result):
    data = result.get("data") if isinstance(result, dict) else None
    if isinstance(data, dict):
        for key in ("logs", "rows", "data"):
            if isinstance(data.get(key), list):
                data = data.get(key)
                break
        else:
            data = [data]
    if not isinstance(data, list):
        return []
    rows = []
    for row in data:
        if isinstance(row, dict) and isinstance(row.get("log"), dict):
            rows.append(row["log"])
        elif isinstance(row, dict):
            rows.append(row)
    return rows


def _faz_poll(call, result_of, sid, url, timeout=600, poll_s=5, on_change=False):
    import time
    deadline = time.monotonic() + timeout
    polls = 0
    last, code = {}, None
    shown = None
    seen = False
    while time.monotonic() < deadline:
        polls += 1
        resp = call("get", url, sid, apiver=3, limit=1, offset=0)
        last, code = result_of(resp)
        if code not in (0, None):
            status = last.get("status") if isinstance(last, dict) else None
            message = status.get("message") if isinstance(status, dict) else ""
            print(f"poll failed code={code} message={message}")
            return last
        pct = last.get("percentage")
        if pct is None and isinstance(last.get("data"), dict):
            pct = last["data"].get("percentage")
        if not on_change or not seen or pct != shown:
            print(f"poll {polls} code={code} percentage={pct}")
            shown = pct
            seen = True
        try:
            pct_n = float(pct) if pct not in (None, "") else None
        except (TypeError, ValueError):
            pct_n = None
        if pct_n is not None and pct_n >= 100:
            return last
        if pct_n is None and (_faz_rows(last) or polls >= 3):
            return last
        time.sleep(poll_s)
    print(f"poll timed out after {int(timeout)}s at percentage={shown}")
    return last


def probe_faz_login():
    """Version and ADOM names. No secrets."""
    opened = _faz_open()
    if not opened:
        return
    call, sid, result_of, close = opened["call"], opened["sid"], opened["result_of"], opened["close"]
    try:
        resp = call("get", "/sys/status", sid)
        result, code = result_of(resp)
        print(f"get /sys/status -> HTTP {resp.status_code} jsonrpc code={code}")
        data = result.get("data") if isinstance(result.get("data"), dict) else {}
        version = data.get("Version") or data.get("version")
        host = data.get("Hostname") or data.get("hostname")
        serial = data.get("Serial Number") or data.get("serial")
        print(f"version={version}")
        print(f"hostname={host}")
        print(f"serial={serial}")
        print("status keys:", ", ".join(str(k) for k in list(data)[:30]))
        adom_resp = call("get", "/dvmdb/adom", sid, fields=["name"])
        adom_res, adom_code = result_of(adom_resp)
        print(f"get /dvmdb/adom -> jsonrpc code={adom_code}")
        names = []
        for row in adom_res.get("data") or []:
            if isinstance(row, dict) and row.get("name"):
                names.append(str(row["name"]))
        print(f"adoms ({len(names)}):")
        for name in names:
            print(f"  {name}")
    finally:
        close()


def probe_faz_logsearch(adom, filter_s):
    """First 5 raw logs for one filter, last hour in the FAZ local zone."""
    if not adom or filter_s is None:
        print("usage: probe_endpoints.py fortianalyzer-logsearch <adom> <filter>")
        print("example: fortianalyzer-logsearch pnp-sa 'subtype==\"sdwan\"'")
        return
    opened = _faz_open()
    if not opened:
        return
    call, sid, result_of, close = opened["call"], opened["sid"], opened["result_of"], opened["close"]
    start, end = _faz_local_hour()
    print(f"adom={adom}")
    print(f"filter={filter_s}")
    print(f"time-range (FAZ local, probe is 1h) start={start} end={end}")
    url = f"/logview/adom/{adom}/logsearch"
    tid = None
    try:
        resp = call(
            "add", url, sid, apiver=3,
            device=[{"devid": "All_FortiGate"}],
            logtype="event",
            filter=filter_s,
            **{"time-order": "desc", "time-range": {"start": start, "end": end}, "case-sensitive": False},
        )
        result, code = result_of(resp)
        print(f"add logsearch -> HTTP {resp.status_code} jsonrpc code={code}")
        if code not in (0, None):
            status = result.get("status") if isinstance(result, dict) else None
            message = status.get("message") if isinstance(status, dict) else ""
            print(f"add failed code={code} message={message}")
            return
        tid = _faz_tid(result)
        if not tid:
            print("add returned no tid")
            return
        print(f"tid={tid}")
        ready = _faz_poll(call, result_of, sid, f"{url}/{tid}")
        page = call("get", f"{url}/{tid}", sid, apiver=3, limit=5, offset=0)
        body, page_code = result_of(page)
        print(f"get results -> jsonrpc code={page_code}")
        rows = _faz_rows(body) or _faz_rows(ready)
        print(f"rows shown={min(5, len(rows))}")
        if rows:
            print("fields:", ", ".join(str(k) for k in rows[0].keys()))
        for i, row in enumerate(rows[:5], 1):
            print(f"\n--- log {i} ---")
            print(json.dumps(_mask(row), indent=2, default=str)[:4000])
        if not rows:
            print("no logs in the last hour. The collector window is FAZ_EVENT_WINDOW (default 24h).")
    finally:
        if tid:
            gone = call("delete", f"{url}/{tid}", sid, apiver=3)
            _print_task_delete(gone, result_of)
        close()


def _faz_hours(text, default=1.0):
    try:
        value = float(text)
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


def _faz_metric_numbers(row):
    """Show FortiView string counters as numbers. Leave logid and names alone."""
    keep = {
        "bandwidth", "sessions", "traffic_in", "traffic_out", "session_block", "session_pass",
        "num_users", "bytes", "rcvdbyte", "sentbyte",
    }
    out = {}
    for key, value in row.items():
        if key in keep and isinstance(value, str):
            try:
                out[key] = float(value) if "." in value else int(value)
            except ValueError:
                out[key] = value
        else:
            out[key] = value
    return out


def probe_faz_fortiview(adom, view, devid="", hours=1.0):
    """Run one FortiView and print the first rows. No secrets.

    Optional devid limits the task to one FortiGate. hours is the window (default 1).
    The poll waits up to FAZ_FORTIVIEW_TIMEOUT or 600s and prints percentage only when it changes.
    """
    if not adom or not view:
        print("usage: probe_endpoints.py fortianalyzer-fortiview <adom> <view> [devid] [hours]")
        print("example: fortianalyzer-fortiview pnp top-applications FG100E1234567890 1")
        return
    opened = _faz_open()
    if not opened:
        return
    call, sid, result_of, close = opened["call"], opened["sid"], opened["result_of"], opened["close"]
    tz = _faz_tz()
    end = datetime.now(tz).replace(microsecond=0)
    start = end - timedelta(hours=hours)
    start_s, end_s = start.strftime("%Y-%m-%d %H:%M:%S"), end.strftime("%Y-%m-%d %H:%M:%S")
    device = [{"devid": devid}] if devid else [{"devid": "All_FortiGate"}]
    timeout = 600
    try:
        timeout = max(60, int(env("FAZ_FORTIVIEW_TIMEOUT", "600") or "600"))
    except ValueError:
        timeout = 600
    url = f"/fortiview/adom/{adom}/{view}/run"
    print(f"adom={adom} view={view} devid={devid or 'All_FortiGate'} hours={hours}")
    print(f"time-range (FAZ local) start={start_s} end={end_s} timeout={timeout}s")
    tid = None
    try:
        resp = call(
            "add", url, sid, apiver=3,
            device=device,
            limit=5,
            **{"time-range": {"start": start_s, "end": end_s}, "sort-by": [{"field": "bandwidth", "order": "desc"}]},
        )
        result, code = result_of(resp)
        print(f"add fortiview -> HTTP {resp.status_code} jsonrpc code={code}")
        if code not in (0, None):
            status = result.get("status") if isinstance(result, dict) else None
            message = status.get("message") if isinstance(status, dict) else ""
            print(f"add failed code={code} message={message}")
            return
        tid = _faz_tid(result)
        if not tid:
            print("add returned no tid")
            return
        print(f"tid={tid}")
        ready = _faz_poll(call, result_of, sid, f"{url}/{tid}", timeout=timeout, poll_s=10, on_change=True)
        rows = _faz_rows(ready)
        if not rows:
            page = call("get", f"{url}/{tid}", sid, apiver=3, limit=5)
            body, page_code = result_of(page)
            print(f"get results -> jsonrpc code={page_code}")
            rows = _faz_rows(body)
        print(f"rows shown={min(5, len(rows))}")
        if rows:
            print("fields:", ", ".join(str(k) for k in rows[0].keys()))
        for i, row in enumerate(rows[:5], 1):
            print(f"\n--- row {i} ---")
            print(json.dumps(_mask(_faz_metric_numbers(row)), indent=2, default=str)[:4000])
    finally:
        if tid:
            gone = call("delete", f"{url}/{tid}", sid, apiver=3)
            _print_task_delete(gone, result_of)
        close()


def _print_task_delete(resp, result_of):
    result, code = result_of(resp)
    print(f"delete task -> HTTP {resp.status_code} jsonrpc code={code}")
    if code not in (0, None):
        status = result.get("status") if isinstance(result, dict) else None
        message = status.get("message") if isinstance(status, dict) else ""
        print(f"delete failed code={code} message={message}")


def probe_netbox_switches():
    """Counts of active switches by part number/model, and the role slugs found. No token.

    HTTP 400 skips that role. The default roles match the exporter: access-switch,core-switch.
    """
    from collections import Counter
    base = env("NETBOX_URL", required=True).rstrip("/")
    token = env("NETBOX_TOKEN", required=True)
    roles = [p.strip() for p in (env("NETBOX_SWITCH_ROLES", "access-switch,core-switch") or "").split(",") if p.strip()]
    site = (env("NETBOX_SITE") or "").strip()
    tenant = (env("NETBOX_TENANT") or "").strip()
    raw = (env("NETBOX_VERIFY_SSL", "false") or "false").strip().lower()
    verify = True if raw in ("1", "true", "yes", "on") else False if raw in ("0", "false", "no", "off", "") else raw
    s = session(verify)
    headers = {"Authorization": f"Token {token}", "Accept": "application/json"}
    counts = Counter()
    role_counts = Counter()
    serials = 0
    for role in roles or ["access-switch", "core-switch"]:
        params = {"status": "active", "limit": 200, "role": role}
        if site:
            params["site"] = site
        if tenant:
            params["tenant"] = tenant
        url = base + "/api/dcim/devices/"
        while url:
            resp = s.get(url, headers=headers, params=params if url.endswith("/devices/") or url.endswith("/devices") else None, timeout=60)
            print(f"GET {url.split('?')[0]} role={role} -> HTTP {resp.status_code}")
            if resp.status_code == 400:
                detail = (resp.text or "").replace("\n", " ").strip()
                print(f"warning: role {role} returned HTTP 400, skipping: {detail[:300]}")
                break
            if resp.status_code >= 400:
                print(resp.text[:300])
                return
            body = resp.json()
            for row in body.get("results") or []:
                dtype = row.get("device_type") or {}
                part = (dtype.get("part_number") or "").strip()
                model = (dtype.get("model") or "").strip()
                key = part or model or "unknown"
                counts[key] += 1
                slug = (row.get("role") or row.get("device_role") or {}).get("slug") or ""
                if slug:
                    role_counts[slug] += 1
                if row.get("serial"):
                    serials += 1
            url = body.get("next") or ""
            params = None
    print(f"devices={sum(counts.values())} with_serial={serials}")
    print("roles:")
    for slug, n in sorted(role_counts.items()):
        print(f"  {n:5d}  {slug}")
    print("part number / model:")
    for key, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {n:5d}  {key}")


def _cisco_token(s):
    url = env("CISCO_API_TOKEN_URL", "https://id.cisco.com/oauth2/default/v1/token")
    resp = s.post(url, data={
        "grant_type": "client_credentials",
        "client_id": env("CISCO_API_CLIENT_ID", required=True),
        "client_secret": env("CISCO_API_CLIENT_SECRET", required=True),
    }, timeout=30)
    print(f"token -> HTTP {resp.status_code}")
    if resp.status_code >= 400:
        print("token request failed")
        return ""
    return (resp.json() or {}).get("access_token") or ""


def probe_cisco_eox(pids):
    """EoX by product id. Prints dates and migration PID. No token."""
    if not pids:
        print("usage: probe_endpoints.py cisco-eox PID1,PID2")
        return
    s = session(True)
    token = _cisco_token(s)
    if not token:
        return
    base = env("CISCO_API_BASE", "https://apix.cisco.com").rstrip("/")
    url = base + "/supporttools/eox/rest/5/EOXByProductID/1/" + pids
    resp = s.get(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}, timeout=60)
    print(f"eox -> HTTP {resp.status_code}")
    if resp.status_code >= 400:
        print(resp.text[:300])
        return
    for rec in (resp.json() or {}).get("EOXRecord") or []:
        mig = rec.get("EOXMigrationDetails") or {}
        if isinstance(mig, list):
            mig = mig[0] if mig else {}
        print(
            f"  pid={rec.get('EOLProductID') or rec.get('EOXInputValue')} "
            f"eos={(rec.get('EndOfSaleDate') or {}).get('value') if isinstance(rec.get('EndOfSaleDate'), dict) else rec.get('EndOfSaleDate')} "
            f"eovs={(rec.get('EndOfSecurityVulSupportDate') or {}).get('value') if isinstance(rec.get('EndOfSecurityVulSupportDate'), dict) else rec.get('EndOfSecurityVulSupportDate')} "
            f"eohw={(rec.get('LastDateOfSupport') or {}).get('value') if isinstance(rec.get('LastDateOfSupport'), dict) else rec.get('LastDateOfSupport')} "
            f"migration={mig.get('MigrationProductId') if isinstance(mig, dict) else ''}"
        )


def _hide_secrets(text, *secrets) -> str:
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(str(secret), "***")
    return out


def probe_wlc_targets():
    """Names and IPs of WLCs in NetBox, with wlc_targets.yaml applied. No token."""
    base = env("NETBOX_URL", required=True).rstrip("/")
    token = env("NETBOX_TOKEN", required=True)
    role = (env("WLC_ROLE", "wireless-controller") or "wireless-controller").strip()
    site = (env("NETBOX_SITE") or "").strip()
    tenant = (env("NETBOX_TENANT") or "").strip()
    raw = (env("NETBOX_VERIFY_SSL", "false") or "false").strip().lower()
    verify = True if raw in ("1", "true", "yes", "on") else False if raw in ("0", "false", "no", "off", "") else raw
    s = session(verify)
    headers = {"Authorization": f"Token {token}", "Accept": "application/json"}
    params = {"status": "active", "limit": 200, "role": role}
    if site:
        params["site"] = site
    if tenant:
        params["tenant"] = tenant
    url = base + "/api/dcim/devices/"
    found = []
    while url:
        resp = s.get(url, headers=headers, params=params if url.endswith("/devices/") or url.endswith("/devices") else None, timeout=60)
        print(f"GET {url.split('?')[0]} role={role} -> HTTP {resp.status_code}")
        if resp.status_code == 400:
            detail = (resp.text or "").replace("\n", " ").strip()
            print(f"warning: role {role} returned HTTP 400, skipping: {detail[:300]}")
            found = []
            break
        if resp.status_code >= 400:
            print(resp.text[:300])
            return
        body = resp.json()
        for row in body.get("results") or []:
            status = row.get("status")
            if isinstance(status, dict):
                value = str(status.get("value") or status.get("label") or "").lower()
                if value and value != "active":
                    continue
            name = str(row.get("name") or "").strip()
            if not name:
                continue
            address = (row.get("primary_ip4") or {})
            if isinstance(address, dict):
                address = address.get("address") or address.get("display") or ""
            ip = str(address or "").split("/", 1)[0].strip()
            found.append({"name": name, "ip": ip})
        url = body.get("next") or ""
        params = None
    extra = _wlc_yaml_targets()
    merged = []
    index = {}
    for row in found:
        if row["name"] in index:
            continue
        index[row["name"]] = len(merged)
        merged.append(dict(row))
    for row in extra:
        if row["name"] in index:
            merged[index[row["name"]]]["ip"] = row["ip"]
        else:
            index[row["name"]] = len(merged)
            merged.append(dict(row))
    shown = [row for row in merged if row.get("ip")]
    skipped = [row["name"] for row in merged if not row.get("ip")]
    print(f"wlcs={len(shown)}")
    for row in shown:
        print(f"  {row['name']}  {row['ip']}")
    if skipped:
        print("no primary_ip4 (add them to config/wlc_targets.yaml):")
        for name in skipped:
            print(f"  {name}")


def _wlc_yaml_targets():
    path = env("WLC_TARGETS_FILE", "/config/wlc_targets.yaml") or "/config/wlc_targets.yaml"
    try:
        import yaml
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    except FileNotFoundError:
        return []
    except OSError as exc:
        print(f"warning: {path} unreadable: {exc}")
        return []
    rows = raw.get("targets") if isinstance(raw, dict) else raw
    out = []
    for item in rows or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        ip = str(item.get("ip") or "").split("/", 1)[0].strip()
        if name and ip:
            out.append({"name": name, "ip": ip})
    return out


def probe_wlc_snmp(ip):
    """sysDescr, AP count, and SSID list for one controller. The community is not printed."""
    ip = (ip or "").strip()
    if not ip:
        print("usage: probe_endpoints.py wlc-snmp <ip>")
        return
    version = (env("WLC_SNMP_VERSION", "2c") or "2c").strip().lower()
    community = env("WLC_SNMP_COMMUNITY", "") or ""
    auth_pass = env("WLC_SNMP_V3_AUTH_PASS", "") or ""
    priv_pass = env("WLC_SNMP_V3_PRIV_PASS", "") or ""
    if version in {"3", "v3"}:
        if not (env("WLC_SNMP_V3_USER", "") or ""):
            print("missing WLC_SNMP_V3_USER")
            return
    elif not community:
        print("missing WLC_SNMP_COMMUNITY")
        return
    try:
        summary = _wlc_snmp_summary(ip)
    except Exception as exc:  # noqa: BLE001
        print("snmp failed:", _hide_secrets(exc, community, auth_pass, priv_pass))
        return
    print("sysDescr:", summary.get("sysdescr") or "")
    print("aps:", summary.get("aps", 0))
    print("ssids:")
    for status, name in summary.get("ssids") or []:
        print(f"  {status}  {name}")


def _wlc_snmp_summary(ip) -> dict:
    """Read-only GET of sysDescr and bulkwalk of AP names and SSIDs. No community in the result."""
    import asyncio

    return asyncio.run(_wlc_snmp_summary_async(ip))


async def _wlc_snmp_summary_async(ip) -> dict:
    from pysnmp.hlapi.asyncio import (
        CommunityData,
        ContextData,
        ObjectIdentity,
        ObjectType,
        SnmpEngine,
        UdpTransportTarget,
        bulk_walk_cmd,
        get_cmd,
    )

    community = env("WLC_SNMP_COMMUNITY", "") or ""
    timeout = float(env("WLC_SNMP_TIMEOUT", "5") or 5)
    retries = int(env("WLC_SNMP_RETRIES", "1") or 1)
    max_rep = int(env("WLC_SNMP_MAX_REPETITIONS", "10") or 10)
    deadline_s = float(env("WLC_CONTROLLER_TIMEOUT", "180") or 180)
    host = ip.split("/", 1)[0].strip()
    engine = SnmpEngine()
    try:
        target = await UdpTransportTarget.create((host, 161), timeout=timeout, retries=retries)
        auth = CommunityData(community, mpModel=1)
        sys_oid = "1.3.6.1.2.1.1.1.0"
        err, status, _idx, binds = await get_cmd(
            engine, auth, target, ContextData(),
            ObjectType(ObjectIdentity(sys_oid)),
            lookupMib=False,
        )
        if err or status:
            raise RuntimeError(err or f"snmp status {status}")
        sysdescr = ""
        if binds:
            raw = binds[0][1]
            sysdescr = bytes(raw.asOctets()).decode("utf-8", "replace").replace("\x00", "").strip() if hasattr(raw, "asOctets") else str(raw)
        ap_oids = (
            "1.3.6.1.4.1.14179.2.2.1.1.3",  # bsnAPName
            "1.3.6.1.4.1.9.9.513.1.1.1.1.5",  # cLApName, used when bsnAPName is empty
        )
        ssid_oid = "1.3.6.1.4.1.14179.2.1.1.1.2"  # bsnDot11EssSsid
        admin_oid = "1.3.6.1.4.1.14179.2.1.1.1.6"  # bsnDot11EssAdminStatus
        names = await _probe_walk(engine, auth, target, ap_oids[0], max_rep, deadline_s)
        if not names:
            names = await _probe_walk(engine, auth, target, ap_oids[1], max_rep, deadline_s)
        ssids = await _probe_walk(engine, auth, target, ssid_oid, max_rep, deadline_s)
        admin = await _probe_walk(engine, auth, target, admin_oid, max_rep, deadline_s)
        listed = []
        for idx, name in sorted(ssids.items()):
            state = admin.get(idx)
            if state in (1, "1"):
                status = "enabled"
            elif state in (0, "0"):
                status = "disabled"
            else:
                status = "unknown"
            text = " ".join(str(name).split())
            if text:
                listed.append((status, text))
        return {"sysdescr": " ".join(sysdescr.split()), "aps": len(names), "ssids": listed}
    finally:
        try:
            engine.close_dispatcher()
        except Exception:  # noqa: BLE001
            pass


async def _probe_walk(engine, auth, target, column, max_rep, deadline_s):
    import time
    from pysnmp.hlapi.asyncio import ContextData, ObjectIdentity, ObjectType, bulk_walk_cmd

    deadline = time.monotonic() + deadline_s
    rows = {}
    prefix = tuple(int(part) for part in column.split("."))
    async for err, status, _idx, binds in bulk_walk_cmd(
        engine, auth, target, ContextData(), 0, max_rep,
        ObjectType(ObjectIdentity(column)),
        lexicographicMode=False, ignoreNonIncreasingOid=True, lookupMib=False,
    ):
        if time.monotonic() > deadline:
            raise TimeoutError("controller deadline")
        if err or status:
            raise RuntimeError(err or f"snmp status {status}")
        for bind in binds or ():
            oid = tuple(int(part) for part in bind[0].asTuple())
            if oid[: len(prefix)] != prefix:
                continue
            raw = bind[1]
            if hasattr(raw, "asOctets"):
                value = bytes(raw.asOctets()).decode("utf-8", "replace").replace("\x00", "").strip()
            else:
                try:
                    value = int(raw)
                except (TypeError, ValueError):
                    value = str(raw).strip()
            rows[oid[len(prefix):]] = value
    return rows


def probe_cisco_sn(serials):
    """Coverage summary for serials. No token."""
    if not serials:
        print("usage: probe_endpoints.py cisco-sn SERIAL1,SERIAL2")
        return
    s = session(True)
    token = _cisco_token(s)
    if not token:
        return
    base = env("CISCO_API_BASE", "https://apix.cisco.com").rstrip("/")
    url = base + "/sn2info/v2/coverage/summary/serial_numbers/" + serials
    resp = s.get(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}, timeout=60)
    print(f"coverage -> HTTP {resp.status_code}")
    if resp.status_code >= 400:
        print(resp.text[:300])
        return
    for rec in (resp.json() or {}).get("serial_numbers") or []:
        pids = rec.get("base_pid_list") or []
        pid = pids[0].get("base_pid") if pids and isinstance(pids[0], dict) else ""
        print(
            f"  serial={rec.get('sr_no')} covered={rec.get('is_covered')} pid={pid} "
            f"contract_end={rec.get('coverage_end_date')} warranty_end={rec.get('warranty_end_date')}"
        )


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    if what == "dnac":
        s = session(False)
        base = env("DNAC_URL", required=True).rstrip("/")
        t = s.post(base + "/dna/system/api/v1/auth/token", auth=(env("DNAC_USERNAME", required=True), env("DNAC_PASSWORD", required=True)), timeout=20).json()["Token"]
        h = {"X-Auth-Token": t}
        show("network-device", s.get(base + "/dna/intent/api/v1/network-device", params={"limit": 2}, headers=h, timeout=30))
        show("site-health", s.get(base + "/dna/intent/api/v1/site-health", headers=h, timeout=30))
    elif what == "ise":
        s = session(False)
        base, a = env("ISE_URL", required=True).rstrip("/"), (env("ISE_USERNAME", required=True), env("ISE_PASSWORD", required=True))
        for p in ["/admin/API/mnt/Session/ActiveCount", "/admin/API/mnt/Session/PostureCount"]:
            r = s.get(base + p, auth=a, timeout=20)
            print(f"\n=== {p} -> HTTP {r.status_code}\n{r.text[:300]}")
        show("/api/v1/deployment/node", s.get(base + "/api/v1/deployment/node", auth=a, headers={"Accept": "application/json"}, timeout=20))
    elif what == "infoblox":
        s = session(False)
        base, a = env("INFOBLOX_URL", required=True).rstrip("/"), (env("INFOBLOX_USERNAME", required=True), env("INFOBLOX_PASSWORD", required=True))
        v = env("INFOBLOX_WAPI_VERSION", "v2.12")
        show("member", s.get(f"{base}/wapi/{v}/member", params={"_return_fields": "host_name,node_info", "_max_results": 1}, auth=a, timeout=30))
        show("range", s.get(f"{base}/wapi/{v}/range", params={"_return_fields": "network,start_addr,end_addr,dhcp_utilization,dynamic_hosts,static_hosts,total_hosts", "_max_results": 2}, auth=a, timeout=60))
    elif what == "fmg":
        forti("FMG")
    elif what == "fortimanager-extenders":
        probe_fmg_extenders(sys.argv[2] if len(sys.argv) > 2 else "")
    elif what == "fortimanager-sdwan":
        probe_fmg_sdwan(sys.argv[2] if len(sys.argv) > 2 else "")
    elif what == "fortimanager-descriptions":
        probe_fmg_descriptions(sys.argv[2] if len(sys.argv) > 2 else "")
    elif what == "netbox-switches":
        probe_netbox_switches()
    elif what == "wlc-targets":
        probe_wlc_targets()
    elif what == "wlc-snmp":
        probe_wlc_snmp(sys.argv[2] if len(sys.argv) > 2 else "")
    elif what == "cisco-eox":
        probe_cisco_eox(sys.argv[2] if len(sys.argv) > 2 else "")
    elif what == "cisco-sn":
        probe_cisco_sn(sys.argv[2] if len(sys.argv) > 2 else "")
    elif what == "faz":
        forti("FAZ")
    elif what == "fortianalyzer-login":
        probe_faz_login()
    elif what == "fortianalyzer-logsearch":
        adom = sys.argv[2] if len(sys.argv) > 2 else ""
        filt = " ".join(sys.argv[3:]) if len(sys.argv) > 3 else ""
        probe_faz_logsearch(adom, filt)
    elif what == "fortianalyzer-fortiview":
        args = sys.argv[2:]
        adom = args[0] if args else ""
        view = args[1] if len(args) > 1 else ""
        devid, hours = "", 1.0
        rest = args[2:]
        if rest and _faz_hours(rest[0], default=0) > 0 and not any(ch.isalpha() for ch in rest[0]):
            hours = _faz_hours(rest[0], 1.0)
        elif rest:
            devid = rest[0]
            if len(rest) > 1:
                hours = _faz_hours(rest[1], 1.0)
        probe_faz_fortiview(adom, view, devid, hours)
    elif what == "cisco":
        s = session(True)
        r = s.post(env("CISCO_TOKEN_URL", "https://id.cisco.com/oauth2/default/v1/token"), data={"grant_type": "client_credentials", "client_id": env("CISCO_CLIENT_ID", required=True), "client_secret": env("CISCO_CLIENT_SECRET", required=True)}, timeout=20)
        print("token endpoint -> HTTP", r.status_code)
        tok = r.json().get("access_token")
        if tok:
            h = {"Authorization": f"Bearer {tok}", "Accept": "application/json"}
            sn = sys.argv[2] if len(sys.argv) > 2 else None
            base = env("CISCO_API_BASE", "https://apix.cisco.com")
            if sn:
                show("sn2info coverage summary", s.get(f"{base}/sn2info/v2/coverage/summary/serial_numbers/{sn}", headers=h, timeout=30))
                show("EoX by serial", s.get(f"{base}/supporttools/eox/rest/5/EOXBySerialNumber/1/{sn}", headers=h, timeout=30))
            else:
                print("token OK. Re-run with a serial number to test coverage + EoX:  probe_endpoints.py cisco FOC1234ABCD")
        else:
            print(r.text[:300])
    else:
        print(__doc__)
