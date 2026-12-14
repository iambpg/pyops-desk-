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

FortiAnalyzer report probes (run these before trusting the monthly tables):

```bash
docker compose exec runner python /scripts/probe_endpoints.py fortianalyzer-login
docker compose exec runner python /scripts/probe_endpoints.py fortianalyzer-logsearch pnp-sa 'subtype=="sdwan"'
docker compose exec runner python /scripts/probe_endpoints.py fortianalyzer-fortiview pnp-sa top-applications
```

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

Grafana: import `grafana/dashboards/pyops-overview.json` and `grafana/dashboards/pyops-section2-service-availability.json` (Dashboards > New > Import). The Section 2 dashboard asks for a Prometheus datasource (`${DS_PROMETHEUS}`). The overview dashboard expects datasource uid `pyops-prom`; pick yours in the import dialog if the uid differs.

### PnP Service Operations Report

Import `grafana/dashboards/pyops-service-operations-report.json` the same way (title **PnP Service Operations Report**, uid `pyops-service-ops-report`, tag `pyops`, datasource `${DS_PROMETHEUS}`). Each numbered heading is a collapsible row. **Month** is `pyops_state_month`. **ADOM**, **Class**, **Model**, and **Role** are the variables the copied panels already use. Section 2 tables are the month store; FortiAnalyzer tables under the same heading are the last FAZ window.

| Rows | Status |
|---|---|
| Overview | Live. Site availability %, sites with downtime, switch count, % legacy, link SLA breaches for `$month`. |
| 1, 1.1–1.5 | Placeholder. Manual input for the month. |
| 2.1, 2.1.1–2.1.4, 2.2, 2.2.1–2.2.7, 2.3, 2.3.1, 2.3.2, 2.4, 2.4.1, 2.8 | Live. Panels copied from `pyops-section2-service-availability.json` and `pyops-faz-report.json`. |
| 2.5, 2.5.1–2.5.4 | Live when `WLC_ENABLED=true`. SNMP to the WLCs (AireOS and Catalyst 9800). EoS / LDoS dates need `CISCO_API_ENABLED` or a filled `config/wireless_lifecycle.yaml`. |
| 2.6 | Live from the existing Prometheus. Pick the snmp_exporter job in the **Switch job** variable. Reboots stay empty until that job scrapes `sysUpTime`. |
| 2.7 | Live from PostgreSQL. The import asks for a `grafana-postgresql-datasource` (`${DS_POSTGRES}`). |
| 3.1.1 | Partial. FortiManager and FortiAnalyzer firmware, hostname, and serial from `/sys/status`. FortiAnalyzer disk and log rate from `FAZ_STATS_URLS`. CPU, memory, EOL/EOS, and recommendations are still a placeholder (SNMP). |
| 3.1.2, 3.1.3 | Placeholder. Planned source: ISE. |
| 4, 4.1, 4.2 | Placeholder. Manual input; could be fed from the ITSM tool later. |
| 5.1, 5.2, 5.3 | Live. Panels copied from `pyops-section5-ci-assets.json` and `pyops-switch-inventory.json`. |

Importing the dashboard asks for Prometheus and for PostgreSQL (`grafana-postgresql-datasource`). Section 2.6 adds a **Switch job** variable: `label_values(up, job)` filtered by `.*switch.*|.*snmp.*`, multi-select. Choose the job your snmp_exporter v0.30.1 uses for the Cisco switches. The panels read that same Prometheus (`${DS_PROMETHEUS}`); this project does not scrape the switches. The availability table uses a `hostname` label when the series has one, otherwise `instance`. SAP code and location are not on the table. They can be joined from NetBox later.

### 2.5 Wireless (WLC SNMP)

`WLC_ENABLED` defaults to false. The collector is read-only SNMP (v2c, or v3 if you set it). It does not change the controller.

Targets come from NetBox: `GET /api/dcim/devices/?role=wireless-controller&status=active` (`WLC_ROLE` changes the role slug). The device name is the `wlc` label. `primary_ip4` is the SNMP target, with the `/prefix` removed. Prefer IPs. DNS inside Docker has failed before. `NETBOX_URL`, `NETBOX_TOKEN`, and `NETBOX_VERIFY_SSL` are the same settings as the switch inventory. `NETBOX_SITE` and `NETBOX_TENANT` filter the query when they are set. A role NetBox rejects with HTTP 400 is logged and skipped.

`config/wlc_targets.yaml` is optional. An entry with the same name replaces that controller's IP. A name NetBox does not return is added.

`config/wireless_lifecycle.yaml` classifies WLC and AP PIDs the same way `config/switch_lifecycle.yaml` classifies switches: exact model, then an announced EoX end-of-sale date (`legacy`), then a family pattern. The shipped patterns are `AIR-CAP*`, `AIR-AP1*`, `AIR-AP2*`, `AIR-AP3*` legacy APs; `C91*`, `CW91*` new APs; `AIR-CT*` legacy WLCs; `C9800*` new WLCs. The exact-model lists are empty. Add a PID there when you need a fallback date. Edit the `family` patterns to change the rules.

WLC and AP model PIDs are written into the month store. The existing Cisco Support collector (`CISCO_API_ENABLED`) looks those PIDs up with the same EoX-by-product-id cache the switches use. Dates are `cisco_eox_end_of_sale_timestamp_seconds` (EoS), `cisco_eox_end_of_vulnerability_support_timestamp_seconds` (EoVSS), and `cisco_eox_end_of_hw_support_timestamp_seconds` (LDoS). `source="api"` wins over `source="yaml"`. On a new database the first Cisco API pass can run before the first WLC poll has saved any PIDs. Restart the exporter after that first poll (the PIDs are already in the state database) or wait for `CISCO_API_INTERVAL`.

Each controller is bulk-walked on its own deadline (`WLC_CONTROLLER_TIMEOUT`, default 600s) with at most `WLC_MAX_PARALLEL` walks at once (default 4), so one slow WLC cannot block the others. `WLC_SNMP_MAX_REPETITIONS` defaults to 10, which AireOS tolerates; a 9800 with about 5,000 APs can be raised toward 20. Client MAC addresses are not stored. The client total is the sum of `bsnDot11EssNumberOfMobileStations`. If that column is missing, the sum of per-radio `bsnAPIfLoadNumOfClients` is used. The mobile-station table is counted only when both of those are absent, and the MACs are discarded. `CISCO-LWAPP-AP-MIB` `cLApName` fills in an AP name when `bsnAPName` is empty. That MIB has no `cLApModel` or `cLApSerialNumber`; model and serial stay on `bsnAPModel` and `bsnAPSerialNumber`. The controller model and serial are `entPhysicalModelName` and `entPhysicalSerialNum` at index 1 (or the first non-empty row). The software version is parsed from `sysDescr`. AireOS often returns only `Cisco Controller` there.

Every `$` in `.env` must be written `$$`. That includes `WLC_SNMP_COMMUNITY` and the SNMPv3 passwords.

Metrics (one series per controller, SSID, or AP; no client MACs):

| Metric | Labels |
|---|---|
| `wlc_up` | `wlc`, `ip` |
| `wlc_info` | `wlc`, `ip`, `model`, `serial`, `version`, `class`, `rule` |
| `wlc_ap_count` | `wlc` |
| `wlc_client_count` | `wlc` |
| `wlc_ssid_info` | `wlc`, `ssid`, `status` |
| `wlc_ssid_clients` | `wlc`, `ssid` |
| `wlc_ap_clients` | `wlc`, `ap`, `model` |
| `wlc_ap_info` | `wlc`, `ap`, `model`, `serial` |
| `wlc_ap_model_count` | `model`, `class`, `rule` |
| `wlc_scrape_duration_seconds` | `wlc` |
| `wlc_scrape_success` | `wlc` |

`class` is `legacy`, `new`, or `other`. `rule` is `exact`, `family`, `eox`, or `none`. The dashboard shows `other` as Unclassified.

```bash
# On nttautomation-server, in /opt/arg/pyops-desk, after git pull.
# .env (every $ in a secret is $$):
#   WLC_ENABLED=true
#   WLC_SNMP_COMMUNITY=...
#   WLC_SNMP_VERSION=2c
#   NETBOX_URL=... NETBOX_TOKEN=... NETBOX_VERIFY_SSL=false
# optional: CISCO_API_ENABLED=true and the client id/secret, for EoS / LDoS
docker compose up -d --build exporter runner
docker compose exec runner python /scripts/probe_endpoints.py wlc-targets
docker compose exec runner python /scripts/probe_endpoints.py wlc-snmp <wlc-ip>
curl -s localhost:9877/metrics | grep -E '^wlc_' | head
```

`wlc-targets` prints the NetBox controllers and the YAML overrides (name and IP). `wlc-snmp <ip>` prints sysDescr, the AP count, and the SSID list. Neither command prints the community or the NetBox token.

### 2.6 Switch availability

No new collector. The panels use `up{job=~"$switch_job"}` from the Prometheus that already scrapes the switches with snmp_exporter v0.30.1. Set **Switch job** to that job (the default regex is `.*switch.*|.*snmp.*`; clear the regex in the variable settings if your job name does not match). Availability for the time-picker range is `avg_over_time(up[$__range])*100`. Downtime hours are the rest of that range. The count of switches below 100% and the overall LAN percentage are the other two stats. Reboots (possible power events) are `resets(sysUpTime{job=~"$switch_job"}[$__range])`. The stat and the reboot column are empty when `sysUpTime` is not scraped. The switch name is the `hostname` label when it is present, otherwise `instance`.

### 2.7 Switch SOE

The four tables and the overall stat run on the PostgreSQL datasource selected at import (`${DS_POSTGRES}`, plugin `grafana-postgresql-datasource`). They read `soe_compliance_region_summary`, `soe_compliance_results`, and `soe_compliance_missing_lines`. L3 summary colour is green below 1, semi-dark-orange from 1, yellow from 90, semi-dark-green from 99. L2 uses semi-dark-orange from 80 and `#EAB839` from 90. The overall stat is the average of `avg_compliance_pct` on the latest row per region and tier.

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
docker compose down            # stop (keeps volumes, including the month store);  docker compose down -v  also deletes run history, textfile metrics, and pyops_state.db
```

## 4. API details to verify (assumptions made without access to your systems)

Run `scripts/probe_endpoints.py <source>` and compare. Offline tests (`exporter/tests`) only prove the parsing matches these assumptions.

| Source | Assumption | What to check |
|---|---|---|
| DNAC | `POST /dna/system/api/v1/auth/token` (basic auth) -> `Token`; `GET /dna/intent/api/v1/network-device` (offset 1-based, limit 500; fields `reachabilityStatus, family, serialNumber, platformId`); `GET /dna/intent/api/v1/site-health` (`siteName, networkHealthAverage, numberOfNetworkDevice`) | Newer Catalyst Center releases may deprecate `site-health`/`network-device`; `dnac_site_health_query_success` shows if it fails (devices still work). |
| ISE | MnT `GET /admin/API/mnt/Session/ActiveCount` (+ `PostureCount`) returns XML `<count>`; OpenAPI `GET /api/v1/deployment/node` -> `response[].nodeStatus`; ERS `/ers/config/endpoint?size=1` -> `SearchResult.total` | MnT/OpenAPI must be enabled and the account allowed; OpenAPI needs ISE 3.1+; ERS port (443 vs 9060). `ise_query_success{query}` shows which sub-query fails. |
| Infoblox | WAPI `v2.12` (set `INFOBLOX_WAPI_VERSION` to what your grid supports); `member` -> `node_info[].service_status[]{service,status}`; `range` function fields `dhcp_utilization` (permille 0-1000), `dynamic_hosts`, `total_hosts` | Field names/availability by WAPI version; large grids: `INFOBLOX_MAX_RANGES` caps series. |
| FortiManager | `POST /jsonrpc`; `exec /sys/login/user`; `get /dvmdb/adom`, `/dvmdb/adom/<adom>/device` (`platform_str`, `platform_id`, `os_ver`, `ha_mode`, `ha_slave`). FortiExtenders: ADOM-wide candidates, then per device `extension-controller/extender` with fallback `extender-controller/extender`. `conn_status` 1=up 2=down, `conf_status` 1=insync 2=outofsync, `db_status` 1=modified | Integer codes vary by release (strings are also handled). API token auth needs FMG 7.2.2+. If `fmg_query_success{query="extenders"}` is 0, run `probe_endpoints.py fortimanager-extenders` and paste the key-only output. |
| FortiAnalyzer | JSON-RPC 7.2: `exec /sys/login/user` or bearer `FAZ_API_TOKEN`; `get /sys/status`, `/dvmdb/adom/<adom>/device`. Log search `add/get/delete /logview/adom/<adom>/logsearch`. FortiView `add/get/delete /fortiview/adom/<adom>/<view>/run`. Time strings are local `FAZ_TIMEZONE` (CAT). Disk/log-rate still come from `FAZ_STATS_URLS`. | Field names differ by log type. Run `fortianalyzer-logsearch` and `fortianalyzer-fortiview` and adjust `config/faz_events.yaml` if `faz_query_success` is 0. |
| Cisco Support | Token: `POST https://id.cisco.com/oauth2/default/v1/token` (older: `https://cloudsso.cisco.com/as/token.oauth2`); coverage: `GET https://apix.cisco.com/sn2info/v2/coverage/summary/serial_numbers/{sn,...}`; EoX: `GET https://apix.cisco.com/supporttools/eox/rest/5/EOXBySerialNumber/1/{sn,...}` | Token URL and API version in your API Console app; entitlement (CCO must have the contracts linked); rate limits (calls are batched 25/20 serials and paced by `CISCO_CALL_PAUSE_MS`). Override with `CISCO_TOKEN_URL` / `CISCO_API_BASE`. |
| WLC | SNMP v2c GETBULK. `bsnDot11EssTable`, `bsnAPTable`, `bsnAPIfLoadParametersTable` (AIRESPACE-WIRELESS-MIB), `cLApName` if AP names are missing, `sysDescr`, `entPhysicalModelName.1`, `entPhysicalSerialNum.1`. | `wlc-snmp <ip>` prints sysDescr, the AP count, and the SSIDs. A missing table is skipped. The community is not printed. |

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

`fmg_device_connected` is 1 while the FortiGate is up. Down events and downtime below only move when a poll sees a change, so they are only as precise as `FMG_INTERVAL` (minimum 60 seconds). Power events, reboot counts, and SD-WAN member downtime are in the FortiAnalyzer report below.

```promql
topk(10, ceil(sum by (device, sap_code) (changes(fmg_device_connected[$__range])) / 2))
sum by (device, sap_code) (count_over_time((fmg_device_connected == 0)[$__range:1m]))
```

`changes(...) / 2`, rounded up, is the number of down/up cycles in the dashboard range. The second query is minutes where a 1-minute sample was down. Broadband and LTE downtime from SD-WAN member logs is `faz_link_downtime_seconds` (see the FortiAnalyzer section). The inventory of those links, including vendor text from the interface alias, is already:

```promql
fmg_device_sdwan_link{link=~"bb1|bb2|LTE"}
```

### FortiAnalyzer monthly report

The collector targets FortiAnalyzer 7.2.8 (`FAZVM64-AWS`). Log search and FortiView time bounds are strings in `FAZ_TIMEZONE` (default `Africa/Johannesburg`, which is CAT, UTC+2, no daylight-saving). On this FAZ the ADOM is named `pnp`. The other ADOMs are `pnp-closed`, `pnp-duplicates`, `pnp-staging`, `pnp-bp-root`, and `botswana`. `FAZ_ADOMS=pnp` keeps the exact name. `FAZ_ADOM_MATCH=pnp` also matches any name containing `pnp`, and `FAZ_ADOM_EXCLUDE=closed|duplicates|staging|bp-root` drops those copies. `botswana` is not selected.

Gauges are the total for the last completed window at the last successful poll. They are not counters. Do not use `increase()` on them.

| Gauge | Window | What the number is |
|---|---|---|
| `faz_site_*`, `faz_link_downtime_seconds`, `faz_link_events`, `faz_link_power_events`, `faz_hub_sla_*` | `FAZ_EVENT_WINDOW` (default `24h`) | Count or seconds inside that window |
| `faz_device_cpu_percent`, `faz_device_memory_percent`, `faz_hub_cpu_percent`, `faz_hub_memory_percent`, `faz_hub_sessions` | `FAZ_PERF_WINDOW` (default `1h`) | max and avg of System performance statistics (`action=="perf-stats"`) |
| `faz_fv_*` | `FAZ_FORTIVIEW_WINDOW` (default `7d`) | FortiView total. This FAZ keeps about 7 days of FortiView |

`faz_site_availability_seen_total`, `faz_site_power_seen_total`, and `faz_site_reboot_seen_total` are counters of distinct logs seen since the exporter process started. `increase(...[$__range])` is the count in the dashboard range after the process has been up. It does not include logs from before the process started. A monthly table that must survive a restart should read the gauge when the gauge window matches the report, or keep the exporter up and use `increase()`.

Link downtime pairs a down log with the next up log. An up with no earlier down in the window adds no time. A down that never comes back up is counted until the end of the window. `faz_link_events` is the number of down logs (incidents), not up logs. Divide `faz_link_downtime_seconds` by 60 for minutes.

`faz_query_success{adom,query}` is 1 when that search finished. A 0 on one query does not drop the others. `faz_logsearch_truncated{adom,query}` is 1 when the search hit `FAZ_LOGSEARCH_MAX_ROWS`. `faz_report_via{adom,report,via}` is `fortiview` or `logsearch` (the traffic fallback is capped, so treat `logsearch` numbers as a sample).

#### Deploy and verify

```bash
nano .env    # FAZ_ENABLED=true, FAZ_URL, FAZ_USERNAME, FAZ_PASSWORD (or FAZ_API_TOKEN)
             # FAZ_VERIFY_SSL=false unless you have a CA.
             # FAZ_ADOMS=pnp  FAZ_ADOM_EXCLUDE=closed|duplicates|staging|bp-root
docker compose up -d --build exporter
docker compose exec runner python /scripts/probe_endpoints.py fortianalyzer-login
docker compose exec runner python /scripts/probe_endpoints.py fortianalyzer-logsearch pnp 'subtype=="sdwan"'
docker compose exec runner python /scripts/probe_endpoints.py fortianalyzer-logsearch pnp 'action=="perf-stats"'
docker compose exec runner python /scripts/probe_endpoints.py fortianalyzer-fortiview pnp top-applications
docker compose exec runner python /scripts/probe_endpoints.py fortianalyzer-fortiview pnp top-applications <fortigate-serial> 1
```

The logsearch probe uses the last 1 hour in CAT (timeout 600s, poll every 5s). FortiView takes longer: one device and a 1 hour window was about 155 seconds on 7.2.8, and percentage stays at 0 for most of that. The FortiView probe waits up to 600 seconds, or `FAZ_FORTIVIEW_TIMEOUT` if that is set, and prints percentage only when it changes. Optional arguments are `[devid] [hours]` (`fortianalyzer-fortiview pnp top-applications <serial> 1`). A number in the devid position is treated as hours. Passwords, tokens, and session ids are not printed. If `logdesc` does not match `config/faz_events.yaml`, edit that file (mounted at `/config/faz_events.yaml`) and `docker compose restart exporter`.

`0100022902` (`FortiAnalyzer connection down`, action `disconnect`) is the logging link, not a site outage. `0100022205` is a certificate event. Both are in `exclude_logid` / `exclude_logdesc` and are omitted from site availability. `msg` is URL-decoded before the regexes run.

Event gauges show up after the first `FAZ_EVENT_INTERVAL` (default 15 minutes). Log search waits up to `FAZ_LOGSEARCH_TIMEOUT` (default 600s) and polls every `FAZ_LOGSEARCH_POLL_SECONDS` (default 5). FortiView views run one at a time in the background, never in parallel. Each view waits up to `FAZ_FORTIVIEW_TIMEOUT` (default 1800s) and polls every `FAZ_FORTIVIEW_POLL_SECONDS` (default 10). The pass repeats every `FAZ_FORTIVIEW_INTERVAL` (default 6 hours). Rows from the last successful view stay on `/metrics` while the next run is still polling. `faz_fortiview_duration_seconds{adom,view}` is how long that view took. `faz_fortiview_last_success_timestamp_seconds{adom,view}` is when it last returned. FortiView numeric fields (`bandwidth`, `sessions`, `traffic_in`, `traffic_out`) arrive as strings and are parsed to numbers. The application name is `app_group` on 7.2.8.

```bash
curl -s localhost:9877/metrics | grep -E 'faz_query_success|faz_event_poll_success|faz_fortiview_poll_success'
curl -s localhost:9877/metrics | grep -E '^faz_site_|^faz_link_|^faz_fv_|^faz_device_cpu|^faz_hub_' | head
```

Import `grafana/dashboards/pyops-faz-report.json` (Prometheus datasource uid `pyops-prom`, same as the overview dashboard).

#### PromQL

1.1.1 Site availability. Devices with no matching logs are absent.

```promql
faz_site_availability_events{adom=~"pnp.*"}
faz_site_power_events{adom=~"pnp.*"}
faz_site_reboots{adom=~"pnp.*"}
increase(faz_site_availability_seen_total{adom=~"pnp.*"}[$__range])
increase(faz_site_power_seen_total{adom=~"pnp.*"}[$__range])
increase(faz_site_reboot_seen_total{adom=~"pnp.*"}[$__range])
```

1.1.2 Broadband (`bb1`, `bb2`, `BB-VSAT` unless you change `FAZ_BROADBAND_LINKS`). Vendor is the first `vendor_rules` hit in `config/sdwan_patterns.yaml` on the alias, description, or member name. If nothing matches, the label is the member name.

```promql
topk(10, faz_link_downtime_seconds{kind="broadband"} / 60)
faz_link_events{kind="broadband"}
faz_link_power_events{kind="broadband"}
```

1.1.3 LTE (`FAZ_LTE_LINKS`, default `LTE`):

```promql
topk(10, faz_link_downtime_seconds{kind="lte"} / 60)
faz_link_events{kind="lte"}
faz_link_power_events{kind="lte"}
```

1.1.4 Hubs (`FAZ_HUB_ADOM_MATCH` default `pnp-hubs`, or a device name matching `FAZ_HUB_DEVICE_MATCH`):

```promql
faz_hub_cpu_percent{stat="max"}
faz_hub_memory_percent{stat="max"}
faz_hub_sessions{stat="max"}
faz_hub_sla_latency_ms{stat="avg"}
faz_hub_sla_jitter_ms{stat="avg"}
faz_hub_sla_packetloss_percent{stat="avg"}
```

1.2 FortiView (per ADOM, top `FAZ_TOP_N`). Do not sum these across ADOMs: each series is already a truncated top. Category filters are `appcat=="P2P"`, `appcat=="Video/Audio"`, and `appcat=="Storage.Backup"`.

```promql
faz_fv_app_bytes
faz_fv_app_bytes_ratio
faz_fv_source_bytes
faz_fv_fileshare_bytes
faz_fv_p2p_user_bytes
faz_fv_p2p_user_sessions
faz_fv_video_bytes
faz_fv_video_user_sessions
faz_report_via
```

1.3 Device CPU and memory. The gauge is the current top 10 over `FAZ_PERF_WINDOW`. A device only has history for scrapes where it was inside that top 10:

```promql
faz_device_cpu_percent{stat="max"}
faz_device_cpu_percent{stat="avg"}
faz_device_memory_percent{stat="max"}
faz_device_memory_percent{stat="avg"}
topk(10, max_over_time(faz_device_cpu_percent{stat="max"}[$__range]))
topk(10, max_over_time(faz_device_memory_percent{stat="max"}[$__range]))
```

1.4 Link utilisation. `direction` is `in` or `out`, `stat` is `max` or `avg`, `via` is `fortiview` when an SD-WAN or interface FortiView returned percent fields, otherwise `logs`.

```promql
faz_link_util_percent{stat="max"}
faz_link_util_percent{stat="avg"}
```

`sap_code` is the first four characters of the device name, uppercased, when they are two letters and two digits (same rule as FortiManager).

### Section 2 service availability

`grafana/dashboards/pyops-section2-service-availability.json` is Section 2 of the November 2024 Pick n Pay service report, limited to what FortiManager and FortiAnalyzer can supply. Wireless, switch availability, and switch SOE are not on this dashboard.

Import it and map the Prometheus input to the datasource that scrapes `:9877`. Set the time picker to the report month. The **Month** variable (`label_values(pyops_state_month, month)`) selects the SQLite month for event counts, link downtime, and vendor downtime. Hub health, FortiView, CPU, memory, and link utilisation follow the time picker: they are FAZ window gauges, and `max_over_time(...[$__range])` is the highest sample Prometheus still has.

The exporter keeps those month totals in `/data/pyops_state.db` (volume `exporter-state`). `PYOPS_STATE_MONTHS` (default 4) is the current month plus the previous months. A restart does not zero them. FortiAnalyzer only has about 7 days of logs, so the exporter must stay up through the month to accumulate a full month. A gap longer than `PYOPS_OBSERVE_MAX_GAP_SECONDS` (default 1800) is not invented as uptime or downtime.

Site downtime from FortiManager `conn_status` counts only inside `config/site_operating_hours.yaml` (default 00:00-24:00 every day, including public holidays, until real shop hours are filled in). Link downtime is not clipped to shop hours. HA secondary device records are not separate sites. One site label is the SAP code (first four characters, two letters and two digits) or else the device name. Site type comes from `config/site_types.yaml`.

Link down/up and SLA degradation are paired from FortiAnalyzer SD-WAN logs. The matchers `sdwan_down`, `sdwan_up`, `sla_fail`, and `sla_pass` in `config/faz_events.yaml` are guesses until a real log sample is pasted back from the probe. SLA misses are degradation, not downtime. `FMG_SDWAN_HEALTH_ENABLED=false` skips the optional read-only FortiGate health-check proxy.

The vendor label is the FortiGate interface **description**, not the alias. `vendor_rules` in `config/sdwan_patterns.yaml` map that text onto the report names (Fortigate LTE, DFA Fiber, Vodacom MW, and the rest). An unmatched description is kept as written. An empty description is `unknown`. A FortiExtender LTE interface with no description is `Fortigate LTE`. The same label is used on `fmg_device_sdwan_link`, `pyops_link_*`, and `pyops_vendor_*`. QTY links is the current month's SD-WAN member inventory. A FortiExtender is counted as Fortigate LTE only when that device does not already have an LTE member classified as Fortigate LTE.

```bash
docker compose exec runner python /scripts/probe_endpoints.py fortimanager-descriptions pnp
```

That prints each device name and serial, then the distinct descriptions in the ADOM with counts and the vendor name the exporter will use. Shop hours stay 00:00-24:00 until you edit `config/site_operating_hours.yaml`.

`LINK_SLA_AVAILABILITY_PERCENT` (default 99.5) is a placeholder. A link is `pyops_link_sla_breach` 1 when its availability is strictly below that, unless `config/link_sla.yaml` sets a per-line value. Pattern sizes for section 2.4.1 come from `config/sdwan_pattern_names.yaml`. Small - ntt vsat and Small - vsat are the same link set in the report (`bb1,bb2,VSAT`); the first entry wins. Anything else is labelled with the raw link set.

Edit a yaml file under `config/` and `docker compose restart exporter`.

#### Deploy and verify

```bash
cd /opt/arg/pyops-desk
# FMG_ENABLED=true and FAZ_ENABLED=true, passwords set, $$ for any $
docker compose up -d --build
docker compose ps
docker compose exec exporter python -c "import os,sqlite3; p='/data/pyops_state.db'; print('db', os.path.exists(p), 'bytes', os.path.getsize(p) if os.path.exists(p) else 0)"
curl -s localhost:9877/metrics | grep -E '^pyops_state_month|^pyops_collector_up'
curl -s localhost:9877/metrics | grep -E '^pyops_(site_availability_events|link_downtime_minutes|vendor_links|vendor_downtime_hours_total)' | head
docker compose exec runner python /scripts/probe_endpoints.py fortianalyzer-logsearch pnp 'subtype=="sdwan"'
```

The first scrape creates the database and the current `pyops_state_month` series. Link and site rows appear after the next FortiManager poll (second poll for operating minutes) and the first FortiAnalyzer event poll (`FAZ_EVENT_INTERVAL`, default 15 minutes). If `/data` is not writable (`attempt to write a readonly database`), the volume was created as root:

```bash
docker compose run --rm --user root --entrypoint sh exporter -c 'chown exporter:exporter /data'
docker compose up -d exporter
```

`docker compose down` keeps the month store. `docker compose down -v` deletes it.

#### PromQL

`$month` is `YYYY-MM`. `$adom` is the dashboard ADOM regex (default names containing `pnp`).

2.1.1 Site Availability - Problem sites. Top 10 by event count. Columns: Device name, SAP Code, Power Events, Reboot Count, Event count.

```promql
topk(10, pyops_site_availability_events{month="$month",adom=~"$adom"})
pyops_site_power_events{month="$month",adom=~"$adom"}
pyops_site_reboots{month="$month",adom=~"$adom"}
```

2.1.2 Broadband link availability. Sort by downtime descending, top 10. Columns: Device name, Vendor, Power Events, Event count, Downtime (min).

```promql
topk(10, pyops_link_downtime_minutes{month="$month",adom=~"$adom",kind="broadband"})
pyops_link_power_events{month="$month",adom=~"$adom",kind="broadband"}
pyops_link_down_events{month="$month",adom=~"$adom",kind="broadband"}
```

2.1.3 LTE link Availability. Same basis. Columns: Device name, Event count, Downtime (min).

```promql
topk(10, pyops_link_downtime_minutes{month="$month",adom=~"$adom",kind="lte"})
pyops_link_down_events{month="$month",adom=~"$adom",kind="lte"}
```

2.1.4 SDWAN Hub Performance. Highest sample in the time range. SLA is per member.

```promql
max by (device, sap_code) (max_over_time(faz_hub_cpu_percent{adom=~"$adom",stat="max"}[$__range]))
max by (device, sap_code) (max_over_time(faz_hub_cpu_percent{adom=~"$adom",stat="avg"}[$__range]))
max by (device, sap_code) (max_over_time(faz_hub_memory_percent{adom=~"$adom",stat="max"}[$__range]))
max by (device, sap_code) (max_over_time(faz_hub_memory_percent{adom=~"$adom",stat="avg"}[$__range]))
max by (device, sap_code) (max_over_time(faz_hub_sessions{adom=~"$adom",stat="max"}[$__range]))
max by (device, member, link) (max_over_time(faz_hub_sla_latency_ms{adom=~"$adom",stat="avg"}[$__range]))
max by (device, member, link) (max_over_time(faz_hub_sla_jitter_ms{adom=~"$adom",stat="avg"}[$__range]))
max by (device, member, link) (max_over_time(faz_hub_sla_packetloss_percent{adom=~"$adom",stat="avg"}[$__range]))
```

2.2 Capacity Management. FortiView keeps about 7 days (`*Working space on FortiAnalyser only allows for 7 days`). Do not treat a sum across ADOMs as all traffic; each series is already a top.

```promql
sum by (app) (max_over_time(faz_fv_app_bytes{adom=~"$adom"}[$__range]))
topk(10, sum by (source) (max_over_time(faz_fv_source_bytes{adom=~"$adom"}[$__range])))
topk(10, sum by (app) (max_over_time(faz_fv_fileshare_bytes{adom=~"$adom"}[$__range])))
topk(10, sum by (user) (max_over_time(faz_fv_fileshare_user_bytes{adom=~"$adom"}[$__range])))
topk(10, sum by (user) (max_over_time(faz_fv_p2p_user_bytes{adom=~"$adom"}[$__range])))
topk(10, sum by (user) (max_over_time(faz_fv_p2p_user_sessions{adom=~"$adom"}[$__range])))
topk(10, sum by (app) (max_over_time(faz_fv_video_bytes{adom=~"$adom"}[$__range])))
topk(10, sum by (user) (max_over_time(faz_fv_video_user_bytes{adom=~"$adom"}[$__range])))
topk(10, sum by (user) (max_over_time(faz_fv_video_user_sessions{adom=~"$adom"}[$__range])))
```

2.3.1 CPU and 2.3.2 Memory. Top 10 max, with the matching average. The note on the dashboard is: all devices are performing well within thresholds, below the top 10. A device is only in the history for scrapes where it was inside that poll's top 10.

```promql
topk(10, max by (device, sap_code) (max_over_time(faz_device_cpu_percent{adom=~"$adom",stat="max"}[$__range])))
max by (device, sap_code) (max_over_time(faz_device_cpu_percent{adom=~"$adom",stat="avg"}[$__range]))
topk(10, max by (device, sap_code) (max_over_time(faz_device_memory_percent{adom=~"$adom",stat="max"}[$__range])))
max by (device, sap_code) (max_over_time(faz_device_memory_percent{adom=~"$adom",stat="avg"}[$__range]))
```

2.4 Link Utilization "In" and "Out". Columns: Resource, Max %, Average %. Resource is the device name and member.

```promql
topk(10, max by (resource) (label_join(max_over_time(faz_link_util_percent{adom=~"$adom",direction="in",stat="max"}[$__range]), "resource", " ", "device", "member")))
max by (resource) (label_join(max_over_time(faz_link_util_percent{adom=~"$adom",direction="in",stat="avg"}[$__range]), "resource", " ", "device", "member"))
topk(10, max by (resource) (label_join(max_over_time(faz_link_util_percent{adom=~"$adom",direction="out",stat="max"}[$__range]), "resource", " ", "device", "member")))
max by (resource) (label_join(max_over_time(faz_link_util_percent{adom=~"$adom",direction="out",stat="avg"}[$__range]), "resource", " ", "device", "member"))
```

2.4.x SDWAN Device Sync Status. Columns: ADOM, Devices, Devices Configuration Synchronised.

```promql
sum by (adom) (fmg_adom_devices{adom=~"$adom"})
sum by (adom) (fmg_adom_devices_insync{adom=~"$adom"})
```

2.4.1 SDWAN Template Layout. Columns: SDWAN Pattern Size, Model, bb1, bb2, LTE, BB-VSAT, VSAT, MPLS, and the device count. `fmg_sdwan_layout_devices` carries the pattern-size name.

```promql
sum by (pattern, model, links) (fmg_sdwan_layout_devices{adom=~"$adom"})
max by (model, links, link) (fmg_sdwan_link_combo_link{adom=~"$adom"})
```

2.8 Vendor Availability. Columns: Vendor, QTY Links Deployed, Event count by Vendor, Vendor Average DT (Hrs), Vendor Max DT (Hrs), Vendor Total DT (Hrs). Average is total hours divided by links deployed.

```promql
pyops_vendor_links{month="$month"}
pyops_vendor_events{month="$month"}
pyops_vendor_downtime_hours_avg{month="$month"}
pyops_vendor_downtime_hours_max{month="$month"}
pyops_vendor_downtime_hours_total{month="$month"}
```

Sites. Device Name and Platform, plus the model count for FortiGates and FortiExtenders.

```promql
fmg_device_info{adom=~"$adom"}
sum by (model) (fmg_units_by_model{adom=~"$adom"})
sum by (model) (fmg_extenders_by_model{adom=~"$adom"})
```

Underlying month metrics that are not drawn as their own panels: `pyops_site_operating_minutes`, `pyops_site_downtime_minutes`, `pyops_site_down_events`, `pyops_site_availability_percent` (3 decimals, `100 * (operating - downtime) / operating` for sites with operating time), rollups `pyops_month_site_availability_percent`, `pyops_site_type_*`, `pyops_site_downtime_bucket_sites` (`zero`, `0_30`, `30_240`, `gt_240`), `pyops_link_monitored_minutes`, `pyops_link_degradation_minutes`, `pyops_link_availability_percent`, `pyops_link_experience_percent` (`(monitored - downtime - degradation) / monitored`, clamped at 0), `pyops_link_sla_breach`, `pyops_month_link_availability_percent`, `pyops_month_links_sla_breach`.

```promql
pyops_month_site_availability_percent{month="$month"}
pyops_site_type_availability_percent{month="$month"}
pyops_site_downtime_bucket_sites{month="$month"}
pyops_link_sla_breach{month="$month"} == 1
```

### Section 5 CI asset management

`grafana/dashboards/pyops-section5-ci-assets.json` is Section 5 of the service report. Import it the same way as Section 2 (`${DS_PROMETHEUS}`).

`grafana/dashboards/pyops-switch-inventory.json` (uid `pyops-switch-inventory`, tags include `pyops`) is the switch inventory and lifecycle view of the same series. Import it the same way (`${DS_PROMETHEUS}`). Month, class, model, and role are template variables. Overview counts are `netbox_switches_total`, `netbox_switch_role_devices{role}`, and `pyops_switch_count_month` (`class` is `legacy`, `new`, or `other`; `rule` is `exact`, `family`, `eox`, or `none`). The model table joins end of sale, end of vulnerability support, and last date of support from `cisco_eox_end_of_sale_timestamp_seconds`, `cisco_eox_end_of_vulnerability_support_timestamp_seconds`, and `cisco_eox_end_of_hw_support_timestamp_seconds` (`source="api"`, otherwise `source="yaml"`). The Support row is `cisco_sn_covered`, `cisco_sn_uncovered_devices`, and `cisco_sn_contract_end_timestamp_seconds` (contract end within 90 days). Those series are absent when `CISCO_API_ENABLED` is false, so that row shows No data. NetBox gauges and `pyops_collector_up{source="netbox"}` are absent when `NETBOX_ENABLED` is false. NetBox does not publish a with-serial count.

5.1 Overview is Type | Count for FortiGate models (`fmg_units_by_model`, platform_str such as FortiGate-2600F) and FortiExtender models (`fmg_extenders_by_model`, FXT201E, FXTE11F, FXTE21F, and the rest).

5.2 Sites is Device Name | Platform | Serial Number. Platform is the `model` label on `fmg_device_info` (FortiManager `platform_str`). Serial Number is the `serial` label, the dvmdb device `sn` field. The same serial is printed by `fortimanager-sdwan` and `fortimanager-descriptions`.

5.3 Lifecycle Management tracks hardware licensing and lifespan. Switches come from NetBox (`NETBOX_ENABLED=false` until you set it). The collector GETs `/api/dcim/devices/` with `status=active`, paginates, and keeps devices whose role slug is in `NETBOX_SWITCH_ROLES` (default `access-switch,core-switch`). A role that returns HTTP 400 is logged and skipped, and the other roles are still collected. The slug `switch` is not a role on this NetBox (the choice list is access-switch and core-switch, among others) and that request returns HTTP 400. `NETBOX_SITE` and `NETBOX_TENANT` are optional filters. The part number is the model key, falling back to the device-type model name. Each poll stores the last-seen count for the current month in the same SQLite file (`pyops_switch_count_month`). Four months are kept by default.

`config/switch_lifecycle.yaml` classifies a PID in this order. An exact model entry wins first. Matching is case-insensitive, and a trailing `-K9` is optional, so NetBox `SG300-28PP` matches `SG300-28PP-K9`. Those entries hold the report's end-of-sale, end-of-vulnerability-support, and end-of-hardware-support dates. When `CISCO_API_ENABLED=true` and EoX has announced an end-of-sale date for a PID that has no exact entry, the class is `legacy`. Family rules run after that. `^C9` (Catalyst 9000, including C9200, C9300, C9500, and C9606R) and `^C1000` are `new`. `^WS-C` and `^SG` are `legacy`. Anything else, such as `IGPS-9084GP-LA`, is `other` and is the only thing on the Unclassified models table. The `rule` label is `exact`, `family`, `eox`, or `none`. YAML dates are `cisco_eox_*_timestamp_seconds{pid,source="yaml"}`. A YAML or API date is also published under the NetBox spelling when that spelling differs by a trailing `-K9`, so the legacy table stays on one model row.

When `CISCO_API_ENABLED=true`, the exporter calls the official Cisco Support APIs instead of the sncheck website (that page needs a browser login and is not scraped):

1. Register an app at https://apiconsole.cisco.com (My Apps & Keys, grant type Client Credentials).
2. Enable the EoX API and the Serial Number to Information API on that app.
3. Put the client id and secret in `CISCO_API_CLIENT_ID` and `CISCO_API_CLIENT_SECRET`. The token URL is `https://id.cisco.com/oauth2/default/v1/token` (`grant_type=client_credentials`, no scope). If Cisco changes it, set `CISCO_API_TOKEN_URL` to the URL shown in the console.
4. The token is cached until it expires. EoX is `GET /supporttools/eox/rest/5/EOXByProductID/1/<pids>` in batches of 20, for every switch part number from NetBox and every WLC and AP model PID saved by the WLC collector. Coverage is `GET /sn2info/v2/coverage/summary/serial_numbers/<serials>` in batches of 75, using the NetBox switch serial (AP serials are not sent). HTTP 429 waits for `Retry-After`. Results are cached in the state database and refreshed every `CISCO_API_INTERVAL` seconds (default 86400). An API date replaces the YAML date for that PID. A PID the API does not know keeps the YAML date. An announced end-of-sale date classifies that PID as `legacy` when no exact model entry already classified it (`rule="eox"`).

#### Deploy and verify

```bash
# NETBOX_ENABLED=true NETBOX_URL=https://10.2.96.227 NETBOX_TOKEN=... NETBOX_VERIFY_SSL=false
# optional: CISCO_API_ENABLED=true and the client id/secret
docker compose up -d --build exporter
docker compose exec runner python /scripts/probe_endpoints.py netbox-switches
docker compose exec runner python /scripts/probe_endpoints.py cisco-eox WS-C2960-24-S
docker compose exec runner python /scripts/probe_endpoints.py cisco-sn <serial>
curl -s localhost:9877/metrics | grep -E '^netbox_switches_by_model|^pyops_switch_count_month|^cisco_eox_end_of_sale|^cisco_sn_covered' | head
```

#### PromQL

5.1 Overview. Type | Count.

```promql
sum by (model) (fmg_units_by_model{adom=~"$adom"})
sum by (model) (fmg_extenders_by_model{adom=~"$adom"})
```

5.2 Sites. Device Name | Platform | Serial Number.

```promql
fmg_device_info{adom=~"$adom"}
```

5.3 Legacy and New Switch tables. `class` is `legacy`, `new`, or `other`. `rule` is `exact` (a model line in the YAML), `family` (a prefix rule), `eox` (an announced end-of-sale date), or `none`. Unclassified (`class="other"`) is models that matched none of those. Month columns are the `month` label. End of sale, end of vulnerability support, and end of hardware support prefer `source="api"` and fall back to `source="yaml"`.

```promql
pyops_switch_count_month{class="legacy"}
pyops_switch_count_month{class="new"}
pyops_switch_count_month{class="other"}
max by (pid) (cisco_eox_end_of_sale_timestamp_seconds{source="api"})
  or max by (pid) (cisco_eox_end_of_sale_timestamp_seconds{source="yaml"})
max by (pid) (cisco_eox_end_of_vulnerability_support_timestamp_seconds{source="api"})
  or max by (pid) (cisco_eox_end_of_vulnerability_support_timestamp_seconds{source="yaml"})
max by (pid) (cisco_eox_end_of_hw_support_timestamp_seconds{source="api"})
  or max by (pid) (cisco_eox_end_of_hw_support_timestamp_seconds{source="yaml"})
cisco_eox_migration_pid
```

5.3 Support coverage. Device | Serial | PID | Covered | Contract end | Warranty end, and uncovered devices per model.

```promql
cisco_sn_covered
cisco_sn_contract_end_timestamp_seconds
cisco_sn_warranty_end_timestamp_seconds
cisco_sn_uncovered_devices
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
| Grafana panels empty | Import `grafana/dashboards/pyops-overview.json`, `grafana/dashboards/pyops-faz-report.json`, and `grafana/dashboards/pyops-section2-service-availability.json`. The Section 2 import asks for a Prometheus datasource. Overview and the FAZ report expect uid `pyops-prom`. Check Explore for `pyops_collector_up`. Section 2 event and vendor tables stay empty until the second FortiManager poll and the first FAZ event poll; pick `$month` after `pyops_state_month` exists. FAZ disk/log panels need `faz_stats_available 1`. FortiView tables stay empty until the first view finishes (`FAZ_FORTIVIEW_TIMEOUT` can be 30 minutes; the pass repeats every 6 hours). |
| "permission denied" on docker | Add yourself to the docker group (`sudo usermod -aG docker $USER`, re-login) or prefix with `sudo`. |

## 6. Developer notes

* Offline tests (no network, no devices): `cd exporter && python -m pytest tests -q` or `python -m unittest discover -s tests -v` (`test_monthstate.py` covers hour clipping, link pairing, SLA math, and SQLite restart)
* One-shot print of metrics: `docker compose run --rm exporter python -m pyops_exporter --once`
* Add a source: new module in `exporter/pyops_exporter/collectors/`, subclass `Collector`, add to `collectors/__init__.py`, add `<PREFIX>_*` vars to `.env.example`.
* All code changes go through pull requests (no auto-merge).
