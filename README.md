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
docker compose exec runner python /scripts/probe_endpoints.py fortimanager-extenders
```

Then enable the others one at a time: DNAC -> Cisco Support -> Infoblox -> ISE -> FortiAnalyzer. For each:
`docker compose exec runner python /scripts/probe_endpoints.py dnac|ise|infoblox|faz|cisco [SERIAL]`.

`FMG_ADOM_MATCH=pnp` keeps every ADOM whose name contains `pnp` (for example `pnp-sa`). `FMG_ADOMS` is still an explicit comma-separated list; if both are set, the collector uses the union. Each collection logs the resolved ADOM list.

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
| FortiManager | `POST /jsonrpc`; `exec /sys/login/user`; `get /dvmdb/adom`, `/dvmdb/adom/<adom>/device` (`platform_str`, `platform_id`, `os_ver`, `ha_mode`, `ha_slave`). FortiExtenders: ADOM-wide candidates, then per device `extension-controller/extender` with fallback `extender-controller/extender`. `conn_status` 1=up 2=down, `conf_status` 1=insync 2=outofsync, `db_status` 1=modified | Integer codes vary by release (strings are also handled). API token auth needs FMG 7.2.2+. If `fmg_query_success{query="extenders"}` is 0, run `probe_endpoints.py fortimanager-extenders` and paste the key-only output. |
| FortiAnalyzer | Same JSON-RPC; `get /sys/status`, `/dvmdb/adom/<adom>/device`. **Disk usage and log rate are best effort**: keys are guessed from `FAZ_STATS_URLS` (default `/cli/global/system/performance`, `/sys/status`) | Probably the least certain item. If `faz_stats_available 0`, run `probe_endpoints.py faz`, paste the output, and we pin the exact path/fields. |
| Cisco Support | Token: `POST https://id.cisco.com/oauth2/default/v1/token` (older: `https://cloudsso.cisco.com/as/token.oauth2`); coverage: `GET https://apix.cisco.com/sn2info/v2/coverage/summary/serial_numbers/{sn,...}`; EoX: `GET https://apix.cisco.com/supporttools/eox/rest/5/EOXBySerialNumber/1/{sn,...}` | Token URL and API version in your API Console app; entitlement (CCO must have the contracts linked); rate limits (calls are batched 25/20 serials and paced by `CISCO_CALL_PAUSE_MS`). Override with `CISCO_TOKEN_URL` / `CISCO_API_BASE`. |

### FortiManager counts by model

`platform_str` on each managed device is the model (`FortiGate-40F`). If it is empty the collector uses `platform_id`, then `unknown`. Every per-model series keeps the `adom` label, so a sum across ADOMs is `sum by (model) (...)`.

| Metric | What one series counts |
|---|---|
| `fmg_devices_by_model{adom,model}` | Managed device records. An HA cluster is one record. |
| `fmg_ha_members_by_model{adom,model}` | HA members only: the primary and each `ha_slave` entry. A member with its own `platform_str` is counted under that model; otherwise it uses the cluster model. |
| `fmg_units_by_model{adom,model}` | Physical units: each standalone device, plus every HA member. This is the figure that exceeds the managed-device count when secondaries are present. |
| `fmg_extenders_by_model{adom,model}` | FortiExtenders. They are separate from `fmg_units_by_model`. |
| `fmg_device_info{adom,device,serial,model,os_ver}` | `1` for each managed device. `os_ver` is `os_ver.mr.patch` when FortiManager sends those integers (`7.6.8`). |
| `fmg_extender_info{adom,device,extender,serial,model,status}` | `1` for each FortiExtender. |

A model that was not seen has no series, so a spreadsheet row with count 0 does not appear.

ADOMs: `FMG_ADOMS` is an explicit list. `FMG_ADOM_MATCH` is a case-insensitive regex applied with `re.search` (`pnp` matches `pnp-sa`). Both set means the union. Neither set means every ADOM from `/dvmdb/adom`, then the default `FMG_ADOM_EXCLUDE` drops built-in ADOMs (`root`, `rootp`, `Global`, `others`, `FortiAnalyzer`, and the other product ADOMs). Set `FMG_ADOM_EXCLUDE` to replace that regex, or leave it empty to keep the built-ins. The default exclude is skipped when `FMG_ADOM_MATCH` is set. Names in `FMG_ADOMS` stay even if they match the default exclude. The resolved list is logged on every collection.

FortiExtender reads are `get` only. The collector tries these ADOM-wide tables and keeps the first response that contains extender rows (a serial starting with `FX`, or `ext-name` / `authorized`):

* `/pm/config/adom/<adom>/obj/extension-controller/extender`
* `/pm/config/adom/<adom>/obj/extender-controller/extender`
* `/dvmdb/adom/<adom>/extender`

Profile or template rows, and an empty table, are ignored. The collector then asks each FortiGate, on the shared device-detail pool (`FMG_DEVICE_DETAIL_WORKERS`, default 8; `FMG_EXTENDER_WORKERS` is used when the shared setting is unset):

* `/pm/config/device/<dev>/vdom/root/extension-controller/extender` (FortiOS 7.2+ device DB, what FMG 7.4 and 7.6 store)
* `/pm/config/device/<dev>/vdom/root/extender-controller/extender` only when the 7.2 path returns an error

That pass runs on `FMG_DEVICE_DETAIL_INTERVAL` (default 1800 seconds, minimum 60; `FMG_EXTENDER_INTERVAL` is the fallback). `FMG_EXTENDERS_ENABLED` defaults to true. A failed extender query sets `fmg_query_success{query="extenders"}` to 0 and still publishes the rows it did get; device metrics from the same run are unaffected. The model comes from a `model` field when present, otherwise from the serial prefix (`FX201E` -> `FXT201E`, `FXE11F` -> `FXTE11F`, `FXE21F` -> `FXTE21F`) or `ext-name`. Add lines to `FMG_EXTENDER_MODEL_MAP` (`PREFIX MODEL` or `PREFIX=MODEL`) to override.

```bash
docker compose exec runner python /scripts/probe_endpoints.py fortimanager-extenders
docker compose exec runner python /scripts/probe_endpoints.py fortimanager-extenders pnp-sa
```

The overview dashboard has an ADOM variable (`$adom`, multi, Include All) and a Type / Count table fed by these two instant queries, merged and sorted by model:

```promql
sum by (model) (fmg_units_by_model{adom=~"$adom"})
sum by (model) (fmg_extenders_by_model{adom=~"$adom"})
```

The same sums without the variable cover every monitored ADOM:

```promql
sum by (model) (fmg_units_by_model)
sum by (model) (fmg_extenders_by_model)
sum by (model) (fmg_units_by_model{adom=~"pnp.*"})
sum by (model) (fmg_ha_members_by_model)
```

`FMG_ADOM_MATCH` is case-insensitive. `pnp` matches `pnp-sa`, `pnp-64`, `pnp-hubs`, and `PNP-eu`. The `adom` label is the name FortiManager returned, unchanged. A known ADOM on this FortiManager is `pnp-sa`.

`fmg_device_connected`, `fmg_device_info`, `fmg_device_sync_status`, and `fmg_device_up_info` carry `sap_code`: the first four characters of the device name, uppercased, when they are two letters and two digits (`ce36-ferndalemall-cloth-gp-jhb` -> `CE36`). Otherwise `sap_code` is empty. `fmg_device_up_info` is 1 when `conn_status` is up and 0 otherwise.

Basic device status (`fmg_device_connected`, `fmg_device_up_info`, sync gauges) is collected every `FMG_INTERVAL` seconds. Set `FMG_INTERVAL=60` for the finest availability this exporter can record. Values below 60 are raised to 60. A down event is visible only after the next poll, so downtime and flap counts are only as precise as that interval.

### Configuration synchronised by ADOM

`fmg_adom_devices{adom}` is the managed-device count. `fmg_adom_devices_insync{adom}` is how many of those have `conf_status=insync`. The overview row **SDWAN Device Sync Status** joins them per ADOM (names such as `pnp-sa` and `pnp-64`):

```promql
sum by (adom) (fmg_adom_devices)
sum by (adom) (fmg_adom_devices_insync)
100 * sum by (adom) (fmg_adom_devices_insync) / sum by (adom) (fmg_adom_devices)
```

On the dashboard those three instant queries are filtered with `adom=~"$adom"`. Columns are **ADOM**, **Devices**, **Devices Configuration Synchronised**, and **% synchronised**. The footer sums the two counts.

FMG 7.6 device-database integers, also accepted as those words:

| Field | 0 | 1 | 2 | other |
|---|---|---|---|---|
| `conn_status` | unknown | up | down | `unknown` |
| `conf_status` | unknown | insync | outofsync | `unknown`, and `raw_conf` keeps the original code |
| `db_status` | nomod | mod | | `unknown` (`modified` is accepted as `mod`) |

`fmg_device_sync_status{adom,device,model,conn_status,conf_status,db_status,raw_conf,sap_code}` is 1 per device. `fmg_sync_status_devices{adom,conn_status,conf_status,db_status}` is the count. `db_status=mod` means the device DB has changes that are not installed.

```promql
sum by (conf_status) (fmg_sync_status_devices)
sum by (adom, conn_status, conf_status, db_status) (fmg_sync_status_devices{adom=~"pnp.*"})
fmg_device_sync_status{conf_status="outofsync"}
  or fmg_device_sync_status{db_status="mod"}
  or fmg_device_sync_status{conn_status="down"}
```

### SD-WAN templates, link combinations, and vendors

SD-WAN templates are `get /pm/wanprof/adom/<adom>` with `option: scope member`. Per-device members are `get /pm/config/device/<dev>/vdom/root/system/sdwan/members` (`interface`, `zone`, `comment`), falling back to `system/virtual-wan-link/members` when that URL errors. A missing table means the FortiGate has no SD-WAN members and is omitted. Interface alias and description come from `get /pm/config/device/<dev>/global/system/interface` (fields `name`, `alias`, `description`), then the root vdom path. `vendor` is the alias, or the description when the alias is empty (`Liquid Fiber`, `Vodacom MW`, `Paratus VSAT`, and similar text kept as returned).

```promql
sum by (model, links) (fmg_sdwan_link_combo_devices)
max by (model, links, link) (fmg_sdwan_link_combo_link)
fmg_device_sdwan_link{link=~"bb1|bb2|LTE"}
sum by (template, status) (fmg_sdwan_template_status_devices)
```

`links` is the detected set in the order `bb1,bb2,LTE,BB-VSAT,VSAT,MPLS` (for example `bb1,bb2,LTE`). `fmg_device_sdwan_pattern` adds the optional name from `config/sdwan_patterns.yaml` when the model regex matches and the link set is exact, or when `template_map` matches the template name. Otherwise the pattern is `unclassified`. The file's link rules are guessed; tune them after:

```bash
docker compose exec runner python /scripts/probe_endpoints.py fortimanager-sdwan <device-name>
```

First matching link rule wins, so `BB-VSAT` is listed before `VSAT`. Pattern entries are labels only. The first exact link-set match wins. `FMG_SDWAN_ENABLED` defaults to true. Template, member, and package failures set `fmg_query_success{query="sdwan_templates"|"sdwan_members"|"packages"}` to 0 without dropping the device metrics from the same run.

Scope members often have no install field. The template status is then derived from the device record: `db_status=mod` -> `modified` (not installed), else `conf_status=outofsync` -> `out of sync`, else `insync` and `nomod` -> `synchronized`, else `pending`. An explicit scope status (`synchronized`, `modified`, `out of sync`, `pending`, or `installed`) is used instead. Policy package status is one get of `/pm/pkg/adom/<adom>` (scope member), then `/pm/config/adom/<adom>/_package/status` when that table is the one that exists. It is exposed as `fmg_device_package_status{adom,device,package,status}`.

### Site availability

`fmg_device_connected` is 1 while the FortiGate is up. Down events and downtime below only move when a poll sees a change, so they are only as precise as `FMG_INTERVAL` (minimum 60 seconds). Power events and reboot counts need FortiAnalyzer and are not in this phase.

```promql
topk(10, ceil(sum by (device, sap_code) (changes(fmg_device_connected[$__range])) / 2))
sum by (device, sap_code) (count_over_time((fmg_device_connected == 0)[$__range:1m]))
```

`changes(...) / 2`, rounded up, is the number of down/up cycles in the dashboard range. The second query is minutes where a 1-minute sample was down. Broadband and LTE *availability* (loss, latency, jitter) need SD-WAN health-check history from FortiAnalyzer. The inventory of those links, including vendor text, is already:

```promql
fmg_device_sdwan_link{link=~"bb1|bb2|LTE"}
```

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
| `*_query_success{query="..."} 0` | Only that sub-query failed (see log). Typical: ISE MnT/OpenAPI disabled, Infoblox WAPI version too new/old, DNAC site-health missing. `fmg_query_success{query="extenders"}` 0 means the FortiExtender pass had a failing device or ADOM; FortiGate metrics from that run are still published. |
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
