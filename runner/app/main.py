"""PyOps Desk script runner: APScheduler + FastAPI, a tiny web UI to run/schedule/inspect scripts.

* Scripts live in /scripts (bind mount). Every *.py (not starting with '_') can be run from the UI.
* Schedules are defined in /scripts/schedules.yaml (cron, UTC offset = TZ env, default Africa/Johannesburg).
* Runs are subprocesses with a timeout; stdout+stderr go to /data/logs/<job>/<timestamp>.log.
* /metrics exposes runner metrics plus any *.prom files scripts drop into /textfile.
"""
from __future__ import annotations

import html
import json
import logging
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import yaml
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, generate_latest
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily
from prometheus_client.parser import text_string_to_metric_families

SCRIPTS_DIR = Path(os.environ.get("SCRIPTS_DIR", "/scripts")).resolve()
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
TEXTFILE_DIR = Path(os.environ.get("TEXTFILE_DIR", "/textfile"))
LOG_DIR = DATA_DIR / "logs"
HISTORY = DATA_DIR / "history.jsonl"
KEEP_LOGS = int(os.environ.get("RUNNER_KEEP_LOGS", "30"))
DEFAULT_TIMEOUT = int(os.environ.get("RUNNER_DEFAULT_TIMEOUT", "300"))
TZ = ZoneInfo(os.environ.get("TZ", "Africa/Johannesburg"))
USER = os.environ.get("RUNNER_USER", "admin")
PASSWORD = os.environ.get("RUNNER_PASSWORD", "")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("runner")

if not PASSWORD or PASSWORD == "CHANGE_ME":
    log.error("RUNNER_PASSWORD is empty or still CHANGE_ME - refusing to start without UI authentication. Set it in .env")
    sys.exit(1)

security = HTTPBasic()
ID_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")


def auth(creds: HTTPBasicCredentials = Depends(security)) -> str:
    ok = secrets.compare_digest(creds.username.encode(), USER.encode()) and secrets.compare_digest(creds.password.encode(), PASSWORD.encode())
    if not ok:
        raise HTTPException(status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": "Basic"})
    return creds.username


# ---------------------------------------------------------------- state
lock = threading.RLock()
jobs: dict[str, dict] = {}            # id -> definition
running: dict[str, float] = {}        # id -> start time
last_run: dict[str, dict] = {}        # id -> last run record
run_counts: dict[tuple, int] = {}     # (id, status) -> count
runs: deque = deque(maxlen=300)       # recent run records, newest first
scheduler = BackgroundScheduler(timezone=TZ)


def safe_script_path(rel: str) -> Path:
    p = (SCRIPTS_DIR / rel).resolve()
    if SCRIPTS_DIR not in p.parents or p.suffix != ".py" or not p.is_file():
        raise HTTPException(status_code=404, detail=f"script not found: {rel}")
    return p


def load_jobs() -> list[str]:
    """(Re)read schedules.yaml + discover scripts. Returns a list of warnings."""
    warnings: list[str] = []
    new: dict[str, dict] = {}
    cfg_path = SCRIPTS_DIR / "schedules.yaml"
    if cfg_path.is_file():
        try:
            data = yaml.safe_load(cfg_path.read_text()) or {}
        except yaml.YAMLError as e:
            warnings.append(f"schedules.yaml invalid: {e}")
            data = {}
        for j in data.get("jobs") or []:
            try:
                jid = str(j["id"])
                if not ID_RE.match(jid):
                    raise ValueError("id may only contain letters, digits, _ . -")
                safe_script_path(j["script"])
                if j.get("cron"):
                    CronTrigger.from_crontab(str(j["cron"]), timezone=TZ)
                new[jid] = {
                    "id": jid,
                    "script": j["script"],
                    "args": [str(a) for a in j.get("args") or []],
                    "cron": str(j["cron"]) if j.get("cron") else "",
                    "timeout": int(j.get("timeout", DEFAULT_TIMEOUT)),
                    "enabled": bool(j.get("enabled", True)),
                    "description": str(j.get("description", "")),
                }
            except (KeyError, ValueError, HTTPException) as e:
                warnings.append(f"job {j!r} skipped: {e}")
    scripted = {j["script"] for j in new.values()}
    for p in sorted(SCRIPTS_DIR.rglob("*.py")):
        rel = str(p.relative_to(SCRIPTS_DIR))
        if p.name.startswith("_") or p.name == "pyops_helpers.py" or rel in scripted or any(part.startswith(".") for part in p.parts):
            continue
        jid = rel[:-3].replace("/", "__")
        if ID_RE.match(jid) and jid not in new:
            new[jid] = {"id": jid, "script": rel, "args": [], "cron": "", "timeout": DEFAULT_TIMEOUT, "enabled": True, "description": "(unscheduled - manual run)"}
    with lock:
        jobs.clear()
        jobs.update(new)
    for sj in scheduler.get_jobs():
        sj.remove()
    for j in new.values():
        if j["cron"] and j["enabled"]:
            scheduler.add_job(execute, CronTrigger.from_crontab(j["cron"], timezone=TZ), args=[j["id"], "schedule"], id=j["id"], max_instances=1, coalesce=True, misfire_grace_time=60)
    for w in warnings:
        log.warning(w)
    log.info("loaded %d jobs (%d scheduled)", len(new), len(scheduler.get_jobs()))
    return warnings


def execute(job_id: str, trigger: str) -> dict | None:
    with lock:
        job = jobs.get(job_id)
        if not job:
            return None
        if job_id in running:
            log.warning("job %s already running, skipping %s trigger", job_id, trigger)
            return None
        running[job_id] = time.time()
    ts = datetime.now(TZ)
    run_id = f"{job_id}/{ts.strftime('%Y%m%d-%H%M%S')}"
    log_path = LOG_DIR / (run_id + ".log")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    status, code = "success", 0
    try:
        script = safe_script_path(job["script"])
        env = dict(os.environ, PYTHONUNBUFFERED="1", PYOPS_JOB_ID=job_id, PYOPS_TEXTFILE_DIR=str(TEXTFILE_DIR))
        with open(log_path, "w") as fh:
            fh.write(f"# {ts.isoformat()} job={job_id} trigger={trigger} script={job['script']} args={job['args']}\n")
            fh.flush()
            proc = subprocess.Popen([sys.executable, "-u", str(script), *job["args"]], cwd=str(SCRIPTS_DIR), env=env, stdout=fh, stderr=subprocess.STDOUT)
            try:
                code = proc.wait(timeout=job["timeout"])
                status = "success" if code == 0 else "failed"
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                status, code = "timeout", -9
                fh.write(f"\n# killed after {job['timeout']}s timeout\n")
    except Exception as e:  # noqa: BLE001
        status, code = "error", -1
        log_path.write_text(f"runner error: {e}\n")
    dur = time.monotonic() - t0
    rec = {"run_id": run_id, "job": job_id, "trigger": trigger, "status": status, "exit_code": code, "started": ts.isoformat(timespec="seconds"), "started_epoch": ts.timestamp(), "duration": round(dur, 2)}
    with lock:
        running.pop(job_id, None)
        last_run[job_id] = rec
        runs.appendleft(rec)
        run_counts[(job_id, status)] = run_counts.get((job_id, status), 0) + 1
    try:
        with open(HISTORY, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        old = sorted(log_path.parent.glob("*.log"))[:-KEEP_LOGS]
        for o in old:
            o.unlink(missing_ok=True)
    except OSError as e:
        log.warning("history/log cleanup failed: %s", e)
    log.info("job %s finished: %s (exit %s) in %.1fs", job_id, status, code, dur)
    return rec


def load_history() -> None:
    if not HISTORY.is_file():
        return
    try:
        lines = HISTORY.read_text().splitlines()[-500:]
        for line in lines:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            last_run[rec["job"]] = rec
            runs.appendleft(rec)
            run_counts[(rec["job"], rec["status"])] = run_counts.get((rec["job"], rec["status"]), 0) + 1
    except OSError as e:
        log.warning("could not read history: %s", e)


# ---------------------------------------------------------------- metrics
class RunnerCollector:
    def describe(self):
        return []

    def collect(self):
        with lock:
            snap_last = dict(last_run)
            snap_counts = dict(run_counts)
            snap_running = set(running)
            ids = list(jobs)
        last_ts = GaugeMetricFamily("pyops_runner_job_last_run_timestamp_seconds", "Start time of last run", labels=["job"])
        last_ok = GaugeMetricFamily("pyops_runner_job_last_success", "1 if last run succeeded", labels=["job"])
        last_dur = GaugeMetricFamily("pyops_runner_job_last_duration_seconds", "Duration of last run", labels=["job"])
        run_g = GaugeMetricFamily("pyops_runner_job_running", "1 while the job is running", labels=["job"])
        for jid in ids:
            run_g.add_metric([jid], 1 if jid in snap_running else 0)
            rec = snap_last.get(jid)
            if rec:
                last_ts.add_metric([jid], rec["started_epoch"])
                last_ok.add_metric([jid], 1 if rec["status"] == "success" else 0)
                last_dur.add_metric([jid], rec["duration"])
        cnt = CounterMetricFamily("pyops_runner_job_runs", "Runs by status", labels=["job", "status"])
        for (jid, st), n in snap_counts.items():
            cnt.add_metric([jid, st], n)
        nj = GaugeMetricFamily("pyops_runner_jobs", "Jobs known to the runner")
        nj.add_metric([], len(ids))
        ns = GaugeMetricFamily("pyops_runner_scheduled_jobs", "Jobs with an active cron schedule")
        ns.add_metric([], len(scheduler.get_jobs()))
        yield from (last_ts, last_ok, last_dur, run_g, cnt, nj, ns)

        # textfile metrics written by scripts (atomic *.prom files)
        merged: dict[str, object] = {}
        bad = 0
        if TEXTFILE_DIR.is_dir():
            for pf in sorted(TEXTFILE_DIR.glob("*.prom")):
                try:
                    for fam in text_string_to_metric_families(pf.read_text()):
                        if fam.name in merged:
                            merged[fam.name].samples.extend(fam.samples)  # type: ignore[attr-defined]
                        else:
                            merged[fam.name] = fam
                except Exception as e:  # noqa: BLE001
                    bad += 1
                    log.warning("bad textfile %s: %s", pf.name, e)
        err = GaugeMetricFamily("pyops_runner_textfile_errors", "Unparseable .prom files in the textfile dir")
        err.add_metric([], bad)
        yield err
        for fam in merged.values():
            yield fam  # type: ignore[misc]


registry = CollectorRegistry()
registry.register(RunnerCollector())

# ---------------------------------------------------------------- web
app = FastAPI(title="PyOps Desk runner", docs_url=None, redoc_url=None, openapi_url=None)


@app.on_event("startup")
def _startup() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    TEXTFILE_DIR.mkdir(parents=True, exist_ok=True)
    load_history()
    scheduler.start()
    load_jobs()


@app.on_event("shutdown")
def _shutdown() -> None:
    scheduler.shutdown(wait=False)


@app.get("/healthz")
def healthz() -> PlainTextResponse:
    return PlainTextResponse("ok")


@app.get("/metrics")
def metrics() -> Response:
    # Unauthenticated on purpose so an existing Prometheus can scrape it.
    # The UI and /api stay behind basic auth.
    return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)


def e(s) -> str:
    return html.escape(str(s))


PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>PyOps Desk runner</title>
<style>body{font-family:system-ui,sans-serif;margin:1.5rem;background:#fafafa;color:#222}table{border-collapse:collapse;width:100%%}
th,td{border:1px solid #ddd;padding:6px 10px;text-align:left;font-size:14px}th{background:#eee}.ok{color:#0a7d2c;font-weight:600}.bad{color:#b00020;font-weight:600}
code,pre{background:#f0f0f0;padding:2px 4px}pre{padding:10px;overflow:auto;max-height:70vh}button{cursor:pointer}</style></head><body>
<h2>PyOps Desk runner <small style="font-weight:normal">(%s)</small></h2>%s</body></html>"""


def fmt_next(job_id: str) -> str:
    sj = scheduler.get_job(job_id)
    nrt = getattr(sj, "next_run_time", None) if sj else None
    return nrt.astimezone(TZ).strftime("%Y-%m-%d %H:%M") if nrt else "-"


@app.get("/", response_class=HTMLResponse)
def index(_: str = Depends(auth)) -> str:
    rows = []
    with lock:
        items = sorted(jobs.values(), key=lambda j: j["id"])
        for j in items:
            lr = last_run.get(j["id"])
            st = "-"
            if j["id"] in running:
                st = "<b>running...</b>"
            elif lr:
                cls = "ok" if lr["status"] == "success" else "bad"
                st = f'<span class="{cls}">{e(lr["status"])}</span> ({e(lr["started"])}, {lr["duration"]}s) <a href="/log/{e(lr["run_id"])}">log</a>'
            rows.append(
                f'<tr><td><b>{e(j["id"])}</b><br><small>{e(j["description"])}</small></td><td><code>{e(j["script"])} {e(" ".join(j["args"]))}</code></td>'
                f'<td><code>{e(j["cron"] or "manual")}</code>{"" if j["enabled"] else " (disabled)"}</td><td>{e(fmt_next(j["id"]))}</td><td>{st}</td>'
                f'<td><form method="post" action="/run/{e(j["id"])}"><button>Run now</button></form></td></tr>'
            )
        recent = "".join(
            f'<tr><td>{e(r["started"])}</td><td>{e(r["job"])}</td><td>{e(r["trigger"])}</td><td class="{"ok" if r["status"]=="success" else "bad"}">{e(r["status"])}</td><td>{r["duration"]}s</td><td><a href="/log/{e(r["run_id"])}">log</a></td></tr>'
            for r in list(runs)[:25]
        )
    body = (
        '<p><form method="post" action="/reload" style="display:inline"><button>Reload schedules.yaml</button></form> '
        '&middot; <a href="/metrics">/metrics</a> &middot; <a href="/api/jobs">/api/jobs</a></p>'
        '<table><tr><th>Job</th><th>Script</th><th>Schedule (cron)</th><th>Next run</th><th>Last run</th><th></th></tr>' + "".join(rows) + "</table>"
        "<h3>Recent runs</h3><table><tr><th>Started</th><th>Job</th><th>Trigger</th><th>Status</th><th>Duration</th><th></th></tr>" + recent + "</table>"
    )
    return PAGE % (e(str(TZ)), body)


@app.post("/run/{job_id}")
def run_now(job_id: str, _: str = Depends(auth)):
    if job_id not in jobs:
        raise HTTPException(404, "unknown job")
    if job_id in running:
        return RedirectResponse("/", status_code=303)
    threading.Thread(target=execute, args=(job_id, "manual"), daemon=True).start()
    time.sleep(0.4)
    return RedirectResponse("/", status_code=303)


@app.post("/reload")
def reload_(_: str = Depends(auth)):
    load_jobs()
    return RedirectResponse("/", status_code=303)


@app.get("/log/{job_id}/{stamp}", response_class=HTMLResponse)
def view_log(job_id: str, stamp: str, _: str = Depends(auth)) -> str:
    if not ID_RE.match(job_id) or not ID_RE.match(stamp):
        raise HTTPException(400, "bad id")
    p = (LOG_DIR / job_id / (stamp + ".log")).resolve()
    if LOG_DIR.resolve() not in p.parents or not p.is_file():
        raise HTTPException(404, "log not found")
    text = p.read_text(errors="replace")[-200000:]
    return PAGE % (e(str(TZ)), f'<p><a href="/">&larr; back</a></p><h3>{e(job_id)} / {e(stamp)}</h3><pre>{e(text)}</pre>')


@app.get("/api/jobs")
def api_jobs(_: str = Depends(auth)) -> JSONResponse:
    with lock:
        out = [dict(j, running=j["id"] in running, last_run=last_run.get(j["id"]), next_run=fmt_next(j["id"])) for j in jobs.values()]
    return JSONResponse(out)
