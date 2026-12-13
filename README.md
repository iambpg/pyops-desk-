# PyOps Desk

## Quick start

```bash
git clone https://github.com/iambpg/pyops-desk-.git /opt/arg/pyops-desk
cd /opt/arg/pyops-desk
cp .env.example .env
chmod 600 .env
```

Edit `.env` and set the passwords. Write every dollar sign in a password as two dollar signs (`$$`); Docker Compose treats a single `$` as variable interpolation.

```bash
docker compose up -d --build
curl localhost:9877/metrics
curl localhost:8088/metrics
```

Open the runner UI on port 8088 (`http://<host>:8088`). This project does not start Prometheus or Grafana. Connect the Prometheus you already run; see [Connect your existing Prometheus](#connect-your-existing-prometheus).

Docker Compose bundle: a **script runner/scheduler with a web UI** and a **unified Prometheus exporter** (DNAC, ISE, Infoblox,
FortiManager, FortiAnalyzer, Cisco Support serial coverage + EoX).
Read-only against every device. Scrape both `/metrics` endpoints from your existing Prometheus, and import `grafana/dashboards/pyops-overview.json` into your existing Grafana. See `ARCHITECTURE.md` for the design.

Requirements on the host: Docker Engine + Compose v2 (`docker compose version`), outbound HTTPS to apix.cisco.com / id.cisco.com
(only for Cisco Support), network access from the host to each appliance (use **IP addresses**).

## 1. Deploy (step by step)

On your personal device / the machine that has the tarball:

```bash
scp pyops-desk.tar.gz <your-user>@<host-ip>:/tmp/        # host = nttautomation-server or ntt-retool-01
```

On the Linux host:

```bash
sudo mkdir -p /opt/arg && sudo chown "$USER": /opt/arg
tar xzf /tmp/pyops-desk.tar.gz -C /opt/arg               # creates /opt/arg/pyops-desk
cd /opt/arg/pyops-desk

cp .env.example .env
chmod 600 .env
nano .env        # set RUNNER_PASSWORD and the first source (FortiManager) - see below
```

Rules for `.env`: placeholders are `CHANGE_ME`; **every `$` in a value must be written `$$`**; never commit or paste it anywhere.
Enable only the sources you have filled in (`FMG_ENABLED=true` ...).

Start:

```bash
docker compose up -d --build
# Only if your Prometheus container should share a Docker network with these two
# (set PROM_DOCKER_NETWORK to that network's name first):
# PROM_DOCKER_NETWORK=monitoring docker compose -f docker-compose.yml -f docker-compose.prometheus-net.yml up -d --build
```

Check:

```bash
docker compose ps                                              # exporter + runner should be "healthy"
docker compose logs --tail=50 exporter
curl -s localhost:9877/metrics | grep -E '^pyops_collector_(up|enabled|last_success)'
curl -s localhost:9877/metrics | grep -E '^fmg_' | head       # data from FortiManager once FMG_ENABLED=true
curl -s localhost:8088/metrics | grep pyops_runner_job_last_success
curl -s -u admin:'<RUNNER_PASSWORD>' localhost:8088/api/jobs | head -c 300   # (or just open the UI)
```

UI: runner `http://<host-ip>:8088` (user `RUNNER_USER`). Restrict 8088 and 9877 with the host firewall. `EXPORTER_BIND` / `RUNNER_BIND` default to `0.0.0.0` (every interface); set either to `127.0.0.1` to publish that port on loopback only.

After editing `.env`: `docker compose up -d` (recreates containers with the new values).
Verify a password with `$` survived without printing it: `docker compose exec exporter python -c "import os;print(len(os.environ['FMG_PASSWORD']))"` and compare with its real length.

### First source: FortiManager

```bash
nano .env      # FMG_ENABLED=true  FMG_PASSWORD=...  (FMG_URL=https://197.98.193.232 and FMG_USERNAME are pre-filled)
docker compose up -d
docker compose exec runner python /scripts/probe_endpoints.py fmg     # read-only; paste the output back if anything looks off
```

Then enable the others one at a time: DNAC -> Cisco Support -> Infoblox -> ISE -> FortiAnalyzer. For each:
`docker compose exec runner python /scripts/probe_endpoints.py dnac|ise|infoblox|faz|cisco [SERIAL]`.

### Cisco serial numbers

`CISCO_SERIALS_FROM_DNAC=true` adds every serial found in DNAC inventory (stacks are split). Extra serials (non-DNAC gear) go in
`config/serials.txt`, one per line, optional `,hostname`. Edit it and run `docker compose restart exporter`.
Cisco API Console: register an app (Client Credentials grant), enable *Serial Number to Information* and *EoX*, put the id/secret in `.env`.

### Connect your existing Prometheus

Paste **one** section of `prometheus/scrape-snippet.yml` under `scrape_configs:` in the Prometheus you already run. The exporter job uses `scrape_interval: 60s` and `scrape_timeout: 30s`. The runner job has no `basic_auth`: `/metrics` on port 8088 is unauthenticated so Prometheus can scrape it. The UI and `/api` on that same port still require `RUNNER_USER` / `RUNNER_PASSWORD`.

| Case | Targets |
|---|---|
| (a) Prometheus binary or systemd on this same host | `127.0.0.1:9877` and `127.0.0.1:8088` |
| (b) Prometheus in Docker on this host, shared network | `pyops-exporter:9877` and `pyops-runner:8088`. Start with `PROM_DOCKER_NETWORK=<network> docker compose -f docker-compose.yml -f docker-compose.prometheus-net.yml up -d` |
| (c) Prometheus in Docker without that network, or on another host | `<host-ip>:9877` and `<host-ip>:8088`, with a `hostname` label. Do not put a DNS name in `targets` (name lookup inside Docker has failed before). |

Check from the Prometheus host (a) or from inside the Prometheus container (b and c), without promtool:

```bash
curl -sf http://127.0.0.1:9877/metrics | head     # (a); for (b) use http://pyops-exporter:9877/metrics
curl -sf http://127.0.0.1:8088/metrics | head     # (a); for (b) use http://pyops-runner:8088/metrics
curl -sf http://<host-ip>:9877/metrics | head     # (c)
curl -sf http://<host-ip>:8088/metrics | head     # (c)
```

Reload Prometheus after editing its config. If it was started with `--web.enable-lifecycle`:

```bash
curl -X POST http://127.0.0.1:9090/-/reload
```

Otherwise restart the Prometheus process or container. Optional rules you can copy into that existing setup (nothing here loads them): `docs/example-alerts.yml`.

Grafana: import `grafana/dashboards/pyops-overview.json` (Dashboards > New > Import). Panels expect a Prometheus datasource uid `pyops-prom`; pick your datasource in the import dialog if the uid differs.

## 2. Add a script to the scheduler

1. Put the script in `scripts/` (e.g. `scp my_check.py <user>@<host>:/opt/arg/pyops-desk/scripts/`). It appears in the UI immediately after **Reload**; **Run now** works at once.
2. Read credentials from the environment, never hard-code them:

   ```python
   from pyops_helpers import env, session, write_metrics
   base = env("DNAC_URL", required=True)
   ```
3. To publish metrics, write Prometheus text with `write_metrics("my_check", text)`; it shows up on `http://<host>:8088/metrics`
   (the runner job in `prometheus/scrape-snippet.yml` picks it up).
4. To schedule it, add to `scripts/schedules.yaml`:

   ```yaml
   jobs:
     - id: my-check
       script: my_check.py
       cron: "*/10 * * * *"      # 5-field cron, Africa/Johannesburg time
       timeout: 120
       args: ["--site", "JHB"]
       description: What it does
   ```
5. Click **Reload schedules.yaml** in the UI. Logs: click "log" next to a run (last 30 per job are kept in the `runner-data` volume).
6. Needs an extra Python package? Add it to `runner/requirements.txt` and `docker compose up -d --build runner`.

Keep scripts read-only against devices. Use the example scripts as a template; run `example_heartbeat.py` first to see the whole chain work.

## 3. Updating / backup / removal

```bash
# update: extract a newer tarball over the folder (your .env, scripts/schedules.yaml, config/serials.txt are not in the tarball's .env)
tar xzf /tmp/pyops-desk.tar.gz -C /opt/arg --exclude='pyops-desk/.env' && cd /opt/arg/pyops-desk && docker compose up -d --build
# (re-check scripts/schedules.yaml and config/serials.txt were not overwritten if you customised them - back them up first)
docker compose down            # stop (keeps volumes);  docker compose down -v  also deletes run history and textfile metrics
```

## 4. API details to verify (assumptions made without access to your systems)

Run `scripts/probe_endpoints.py <source>` and compare. Offline tests (`exporter/tests`) only prove the parsing matches these assumptions.

| Source | Assumption | What to check |
|---|---|---|
| DNAC | `POST /dna/system/api/v1/auth/token` (basic auth) -> `Token`; `GET /dna/intent/api/v1/network-device` (offset 1-based, limit 500; fields `reachabilityStatus, family, serialNumber, platformId`); `GET /dna/intent/api/v1/site-health` (`siteName, networkHealthAverage, numberOfNetworkDevice`) | Newer Catalyst Center releases may deprecate `site-health`/`network-device`; `dnac_site_health_query_success` shows if it fails (devices still work). |
| ISE | MnT `GET /admin/API/mnt/Session/ActiveCount` (+ `PostureCount`) returns XML `<count>`; OpenAPI `GET /api/v1/deployment/node` -> `response[].nodeStatus`; ERS `/ers/config/endpoint?size=1` -> `SearchResult.total` | MnT/OpenAPI must be enabled and the account allowed; OpenAPI needs ISE 3.1+; ERS port (443 vs 9060). `ise_query_success{query}` shows which sub-query fails. |
| Infoblox | WAPI `v2.12` (set `INFOBLOX_WAPI_VERSION` to what your grid supports); `member` -> `node_info[].service_status[]{service,status}`; `range` function fields `dhcp_utilization` (permille 0-1000), `dynamic_hosts`, `total_hosts` | Field names/availability by WAPI version; large grids: `INFOBLOX_MAX_RANGES` caps series. |
| FortiManager | `POST /jsonrpc`; `exec /sys/login/user`; `get /dvmdb/adom`, `/dvmdb/adom/<adom>/device`; `conn_status` 1=up 2=down, `conf_status` 1=insync 2=outofsync, `db_status` 1=modified | Integer codes vary by release (strings are also handled). API token auth needs FMG 7.2.2+. |
| FortiAnalyzer | Same JSON-RPC; `get /sys/status`, `/dvmdb/adom/<adom>/device`. **Disk usage and log rate are best effort**: keys are guessed from `FAZ_STATS_URLS` (default `/cli/global/system/performance`, `/sys/status`) | Probably the least certain item. If `faz_stats_available 0`, run `probe_endpoints.py faz`, paste the output, and we pin the exact path/fields. |
| Cisco Support | Token: `POST https://id.cisco.com/oauth2/default/v1/token` (older: `https://cloudsso.cisco.com/as/token.oauth2`); coverage: `GET https://apix.cisco.com/sn2info/v2/coverage/summary/serial_numbers/{sn,...}`; EoX: `GET https://apix.cisco.com/supporttools/eox/rest/5/EOXBySerialNumber/1/{sn,...}` | Token URL and API version in your API Console app; entitlement (CCO must have the contracts linked); rate limits (calls are batched 25/20 serials and paced by `CISCO_CALL_PAUSE_MS`). Override with `CISCO_TOKEN_URL` / `CISCO_API_BASE`. |

## 5. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `docker compose up`: variable "xxx" is not set | A `$` in a .env value. Write `$$`. |
| Login fails (401/403) but password is right | Same `$$` issue, or a trailing space/quote in .env, or the account lacks API/trusted-host permission. Check the length trick in section 1. |
| `pyops_collector_up{source="x"} 0` | `docker compose logs --tail=100 exporter | grep x` - the error text names the URL path and HTTP code (never the password). |
| "missing required settings: DNAC_URL ..." | Source enabled but variables empty in .env. `docker compose up -d` after editing. |
| TLS error | Appliance has a self-signed cert: `<SRC>_VERIFY_SSL=false`. For a proper CA, drop the PEM into `./certs` and set `/certs/ca.pem`. |
| Connect/read timeout, "Name or service not known" | Use the **IP** in `*_URL`, check the host can reach it: `curl -kI https://<ip>`; check firewalls/ACLs allow the Docker host IP. Optionally set `dns:` in compose. |
| Metrics missing for a source | `/metrics` serves data only after the first successful run; slow sources (Cisco, large DNAC) take a minute. Data older than 3 intervals is dropped by design. |
| `*_query_success{query="..."} 0` | Only that sub-query failed (see log). Typical: ISE MnT/OpenAPI disabled, Infoblox WAPI version too new/old, DNAC site-health missing. |
| Cisco: 401/403 | Wrong client id/secret, app not subscribed to the two APIs, or token URL differs (`CISCO_TOKEN_URL`). 429: lower the number of serials or raise `CISCO_CALL_PAUSE_MS` / `CISCO_INTERVAL`. |
| Cisco: no serials | Fill `config/serials.txt` or enable DNAC with `CISCO_SERIALS_FROM_DNAC=true`; restart exporter. |
| Cisco rows have `is_covered 0` or no EoX | Serial not tied to your contracts / no EoX announced (`cisco_eox_announced 0` is normal). |
| Runner container exits immediately | `RUNNER_PASSWORD` empty or still `CHANGE_ME` - see `docker compose logs runner`. |
| Scheduled job never ran | Check cron + timezone (Africa/Johannesburg), press **Reload**, look at "Next run" in the UI; a job still running is skipped, not queued. |
| Script cannot import `pyops_helpers` | Run it from the UI/`docker compose exec runner python /scripts/x.py` (PYTHONPATH=/scripts is set in compose). |
| Bind: port already allocated | Another service uses the port: change `EXPORTER_PORT` or `RUNNER_PORT` in .env, then `docker compose up -d`. `EXPORTER_BIND` / `RUNNER_BIND` choose the host interface (`0.0.0.0` or `127.0.0.1`). |
| Prometheus target DOWN | From the machine that scrapes, `curl` the same URL as the target (`127.0.0.1`, `pyops-exporter`, or `<host-ip>`). See [Connect your existing Prometheus](#connect-your-existing-prometheus). |
| Grafana panels empty | Import `grafana/dashboards/pyops-overview.json` and select your Prometheus datasource (uid `pyops-prom`, or whichever you pick at import). Check Explore for `pyops_collector_up`. FAZ disk/log panels need `faz_stats_available 1`. |
| "permission denied" on docker | Add yourself to the docker group (`sudo usermod -aG docker $USER`, re-login) or prefix with `sudo`. |

## 6. Developer notes

* Offline tests (no network, no devices): `cd exporter && pip install -r requirements.txt && python -m unittest discover -s tests -v`
* One-shot print of metrics: `docker compose run --rm exporter python -m pyops_exporter --once`
* Add a source: new module in `exporter/pyops_exporter/collectors/`, subclass `Collector`, add to `collectors/__init__.py`, add `<PREFIX>_*` vars to `.env.example`.
* All code changes go through pull requests (no auto-merge).
