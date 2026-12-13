"""READ-ONLY API shape probe. Prints the structure (keys, types, truncated sample) of the responses the
exporter relies on, so you can verify endpoints/versions on YOUR systems and paste the output back for tuning.

  docker compose exec runner python /scripts/probe_endpoints.py dnac|ise|infoblox|fmg|faz|cisco [SERIAL]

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
