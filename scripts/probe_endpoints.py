"""READ-ONLY API shape probe. Prints the structure (keys, types, truncated sample) of the responses the
exporter relies on, so you can verify endpoints/versions on YOUR systems and paste the output back for tuning.

  docker compose exec runner python /scripts/probe_endpoints.py dnac|ise|infoblox|fmg|faz|cisco|fortimanager-extenders|fortimanager-sdwan [SERIAL|ADOM|DEVICE]

fortimanager-extenders prints keys only (no values, no secrets) for the FortiExtender candidate
URLs against one ADOM and one device. Optional second argument is an ADOM name (for example pnp-sa).
fortimanager-sdwan <device> prints that device's SD-WAN member interface/zone names, template
assignment, and interface alias/description (no secrets).

Credentials come from the container env (.env) and are never printed. Values for keys that look secret are masked.
"""
import json
import re
import sys

from pyops_helpers import env, session

SECRET = re.compile(r"pass|secret|token|key|cookie|session", re.I)


def shape(obj, depth=0):
    pad = "  " * depth
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:40]:
            if SECRET.search(str(k)):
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
            if SECRET.search(str(k)):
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
        for name in names:
            found, code = result_of(call("get", f"/dvmdb/adom/{name}/device", sid, filter=["name", "==", device], fields=["name"]))
            rows = found.get("data") or []
            if code == 0 and any(isinstance(d, dict) and d.get("name") == device for d in rows):
                adom = name
                break
        print(f"device={device}")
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
elif what == "faz":
    forti("FAZ")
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
