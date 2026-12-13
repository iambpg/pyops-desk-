"""Example ad-hoc script: read-only FortiManager device count for one ADOM -> textfile metric.

Uses FMG_URL / FMG_USERNAME / FMG_PASSWORD from the container environment (.env). GET-style calls only.
Run manually first:  docker compose exec runner python /scripts/example_fmg_device_count.py --adom root
"""
import argparse

from pyops_helpers import env, session, write_metrics

ap = argparse.ArgumentParser()
ap.add_argument("--adom", default="root")
args = ap.parse_args()

url = env("FMG_URL", required=True).rstrip("/") + "/jsonrpc"
s = session(verify=False)  # self-signed cert; point verify at a CA file once you have one


def rpc(method, path, session_id=None, **extra):
    req = {"id": 1, "method": method, "params": [dict({"url": path}, **extra)]}
    if session_id:
        req["session"] = session_id
    r = s.post(url, json=req, timeout=20)
    r.raise_for_status()
    return r.json()


login = rpc("exec", "/sys/login/user", data={"user": env("FMG_USERNAME", required=True), "passwd": env("FMG_PASSWORD", required=True)})
sid = login.get("session")
if not sid:
    raise SystemExit("FortiManager login failed")
try:
    res = rpc("get", f"/dvmdb/adom/{args.adom}/device", sid, fields=["name"])["result"][0]
    if res["status"]["code"] != 0:
        raise SystemExit(f"FMG error: {res['status']}")
    n = len(res.get("data") or [])
finally:
    rpc("exec", "/sys/logout", sid)

write_metrics(
    "example_fmg_device_count",
    "# TYPE pyops_example_fmg_devices gauge\n" f'pyops_example_fmg_devices{{adom="{args.adom}"}} {n}\n',
)
print(f"ADOM {args.adom}: {n} devices")
