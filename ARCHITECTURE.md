# PyOps Desk - Architecture proposal

Self-hosted, Docker Compose based environment where Phindani can **run, schedule and manage Python scripts** that
collect data from Cisco DNA Center, Cisco ISE, Infoblox, FortiManager, FortiAnalyzer and the Cisco Support APIs, and
expose the results as **Prometheus metrics** for the Prometheus and Grafana you already run. Everything is read-only against the network.

## 1. Overview

```mermaid
flowchart LR
  subgraph host["Linux host (nttautomation-server / ntt-retool-01) - docker compose"]
    direction TB
    subgraph core["core services"]
      EXP["exporter<br/>pyops_exporter :9877/metrics<br/>one collector per source,<br/>own interval + cached result"]
      RUN["runner<br/>APScheduler + FastAPI UI :8088<br/>runs scripts/*.py on cron<br/>/metrics + textfile dir"]
    end
    ENV[(".env  chmod 600<br/>credentials, never committed")]
    SER[("config/serials.txt")]
  end
  PROM["your existing Prometheus<br/>scrape :9877 and :8088"]
  GRAF["your Grafana<br/>import pyops-overview.json<br/>and pyops-section2-service-availability.json"]
  DNAC[Cisco DNA Center]:::src
  ISE[Cisco ISE]:::src
  IB[Infoblox WAPI]:::src
  FMG["FortiManager<br/>197.98.193.232 /jsonrpc"]:::src
  FAZ[FortiAnalyzer]:::src
  CSC["Cisco Support APIs<br/>apix.cisco.com (OAuth2)"]:::src

  ENV -.-> EXP
  ENV -.-> RUN
  SER -.-> EXP
  EXP -->|read-only GET / JSON-RPC get| DNAC & ISE & IB & FMG & FAZ
  EXP -->|serials from DNAC inventory| CSC
  RUN -. ad-hoc scripts .-> DNAC & ISE & IB & FMG & FAZ
  PROM -->|scrape 60s| EXP
  PROM -->|scrape 60s| RUN
  GRAF -->|PromQL| PROM
  USER(["Phindani (browser)"]) --> RUN
  USER --> GRAF
  classDef src fill:#eef,stroke:#88a;
```

Two containers only: the exporter and the runner. They publish `EXPORTER_BIND:EXPORTER_PORT` (default `0.0.0.0:9877`) and `RUNNER_BIND:RUNNER_PORT` (default `0.0.0.0:8088`). Prometheus and Grafana are not part of this compose file. Import `grafana/dashboards/pyops-overview.json` into your Grafana. Runner `/metrics` is unauthenticated; the UI is not.

### Connect your existing Prometheus

Paste one section of `prometheus/scrape-snippet.yml` under `scrape_configs`. The exporter job is `scrape_interval: 60s`, `scrape_timeout: 30s`. No `basic_auth` on the runner job.

| Case | Targets |
|---|---|
| (a) Prometheus binary or systemd on this host | `127.0.0.1:9877`, `127.0.0.1:8088` |
| (b) Prometheus container on this host, shared network | `pyops-exporter:9877`, `pyops-runner:8088`. `PROM_DOCKER_NETWORK=<network> docker compose -f docker-compose.yml -f docker-compose.prometheus-net.yml up -d` |
| (c) No shared network, or Prometheus on another host | `<host-ip>:9877`, `<host-ip>:8088`, plus a `hostname` label. Do not put a DNS name in `targets`. |

Confirm with `curl` from the Prometheus host or container (`curl -sf http://<target>/metrics | head`). Reload with `curl -X POST http://<prometheus>:9090/-/reload` when `--web.enable-lifecycle` is set; otherwise restart Prometheus. `docs/example-alerts.yml` is an example only; copy rules into the rule file you already load.

## 2. Scheduler / runner with a web UI - recommendation

| Option | Pros | Cons for this job |
|---|---|---|
| **APScheduler + FastAPI (chosen, ~300 lines, `runner/`)** | Same Python image/libs as the scripts; cron in `schedules.yaml`; "Run now", logs, run history in a tiny UI; exposes job metrics and a **textfile directory** so any script can publish Prometheus metrics; nothing extra to learn or patch; verifiable offline | Minimal UI (no user management, no DAGs) - basic auth only |
| Dagu | Nice YAML DAGs + UI, single binary | Its image has no Python/requests; you end up building a custom image anyway; another syntax to maintain |
| Cronicle | Rich UI, multi-server | Node.js stack, own DB, script environment is outside the container you want to control |
| Rundeck | Enterprise features, ACLs, audit | Java, heavy (1-2 GB RAM), overkill for one engineer's scripts |

**Default: the small APScheduler + FastAPI runner.** It is the lightest thing that satisfies "run, schedule and manage
Python scripts" and it keeps dependencies identical to the exporter. If the team later wants DAGs, RBAC or audit,
Dagu or Rundeck can be added alongside without touching the exporter.

## 3. Metrics pattern

**Unified exporter, one container (`exporter/`)**: a Python package with one collector module per source
(`dnac, ise, infoblox, fortimanager, fortianalyzer, cisco_support, netbox, wlc`).

* Each collector runs in its **own thread on its own interval** (DNAC 5 min, ISE 2 min, Cisco Support 6 h, ...),
  stores the result in a cache, and `/metrics` just serves the cache - so Prometheus scrapes are instant and never
  hammer the appliances (and Cisco's rate limits).
* **Per-source enable flags** (`DNAC_ENABLED=true` ...). Disabled sources cost nothing.
* A failed run keeps the previous data until it is older than 3 intervals, then it is dropped (a gap in Grafana is
  better than a stale lie). Partial failures (one sub-query) set `<source>_query_success{query=...}=0`.
* **Self-metrics**: `pyops_collector_up`, `pyops_collector_last_success_timestamp_seconds`,
  `pyops_collector_scrape_duration_seconds`, `pyops_collector_errors_total`, `pyops_collector_runs_total`,
  `pyops_collector_enabled`, `pyops_collector_interval_seconds`.
* **Read-only by construction**: collectors only use GET (or JSON-RPC `get`); POST is used solely for auth/login.
* Ad-hoc scripts in the runner publish their own metrics by writing `/textfile/<name>.prom`
  (helper: `scripts/pyops_helpers.py`), served on the runner's `/metrics`.

**Alternative: one exporter per source.** Prefer it when a source needs a different network path (e.g. an exporter on
a site host that can reach one appliance), a different release cycle or owner, heavy collection that would block the
others, or a stricter blast radius for credentials. The collector classes are self-contained, so splitting later is
just running the same image with only one `*_ENABLED=true` per container.

## 4. Secrets, accounts, TLS, targets

* Credentials live **only in `.env` on the host**, `chmod 600`, never committed (`.gitignore` covers it), never
  pasted in chat. If a secret is ever pasted anywhere, rotate it.
* **Every `$` inside a value must be written as `$$`** in Compose `.env` files (Compose interpolates `$`).
  Single-quoting the value also works, but do not mix styles. (`docker compose config` prints a literal `$` as `$$` - that is normal.)
* **Read-only service accounts** per source (table below), restricted by trusted-host/ACL to the Docker host IP.
* **TLS**: `*_VERIFY_SSL=false` for self-signed appliances (default for network gear; warnings are silenced),
  `true`, or a CA bundle path (`/certs/ca.pem`, put the file in `./certs`) once you have a proper chain.
  Cisco Support APIs default to verify=true (public CA).
* **Targets are IPs with labels**, not hostnames - hostname DNS has failed inside Docker before. Human names come from
  labels (e.g. `hostname`, `adom`). If you must use names, uncomment `dns:` in the compose file.

## 5. Proposed repo / folder layout

```text
pyops-desk/
├── ARCHITECTURE.md  README.md
├── docker-compose.yml          # exporter + runner (published on all interfaces by default)
├── docker-compose.prometheus-net.yml   # optional: join PROM_DOCKER_NETWORK
├── .env.example                # placeholders only  ->  cp to .env, chmod 600
├── .gitignore                  # .env, certs, tarballs
├── config/serials.txt          # extra Cisco serials (optional; DNAC serials are added automatically)
├── config/site_types.yaml      # device-name tokens -> site type
├── config/site_operating_hours.yaml   # shop hours for site downtime (default 24h)
├── config/link_sla.yaml        # per-line availability SLA overrides
├── config/sdwan_pattern_names.yaml    # Section 2.4.1 pattern-size names
├── certs/                      # optional CA bundles for *_VERIFY_SSL=/certs/x.pem
├── docs/example-alerts.yml     # optional rules to copy into your existing Prometheus (not loaded here)
├── exporter/
│   ├── Dockerfile  requirements.txt
│   ├── pyops_exporter/         # base.py (engine/cache/self-metrics), http.py, fortirpc.py, config.py, util.py, main.py
│   │   └── collectors/         # dnac ise infoblox fortimanager fortianalyzer cisco_support availability netbox wlc
│   └── tests/                  # offline tests, including test_monthstate.py
├── runner/
│   ├── Dockerfile  requirements.txt
│   └── app/main.py             # APScheduler + FastAPI UI + /metrics
├── scripts/                    # YOUR scripts (mounted into the runner)
│   ├── schedules.yaml          # cron definitions
│   ├── pyops_helpers.py        # env(), session(), write_metrics()
│   ├── probe_endpoints.py      # read-only API shape probe per source
│   └── example_*.py
├── prometheus/scrape-snippet.yml   # three paste-in scrape jobs for your existing Prometheus
└── grafana/dashboards/
    ├── pyops-overview.json
    ├── pyops-faz-report.json
    └── pyops-section2-service-availability.json   # Word report Section 2; ${DS_PROMETHEUS}
```

The exporter container mounts a named volume at `/data` (`exporter-state`) for `pyops_state.db`. `docker compose down` keeps it. `docker compose down -v` deletes it.

Month-store settings: `PYOPS_STATE_ENABLED` (default true), `PYOPS_STATE_PATH`, `PYOPS_STATE_MONTHS` (default 3), `PYOPS_STATE_INTERVAL`, `PYOPS_OBSERVE_MAX_GAP_SECONDS`, `PYOPS_TIMEZONE`, `PYOPS_SITE_TYPES`, `PYOPS_OPERATING_HOURS`, `PYOPS_LINK_SLA`, `LINK_SLA_AVAILABILITY_PERCENT` (default 99.5, placeholder).

Put this in a Git repo for change tracking; **all code changes go through pull requests, never auto-merged**.

## 6. Read-only access and credentials per source

All values go in `.env` on the host only. Prefer a dedicated service account (e.g. `svc-pyops-ro`) over a personal one.

| Source | Read-only access needed | .env variables |
|---|---|---|
| **Cisco DNA Center** | Local/AAA user with role **OBSERVER**; Intent API over 443 (`/dna/system/api/v1/auth/token`, `/dna/intent/api/v1/network-device`, `site-health`). | `DNAC_ENABLED, DNAC_URL, DNAC_USERNAME, DNAC_PASSWORD, DNAC_VERIFY_SSL, DNAC_INTERVAL, DNAC_DEVICE_DETAIL` |
| **Cisco ISE** | Admin user in a read-only admin group (e.g. *Read Only Admin* + *ERS Operator*). Enable **OpenAPI** and (optional) **ERS** under Administration > System > Settings > API Settings. MnT session APIs (`/admin/API/mnt/...`) need an admin allowed to read MnT. ERS is on 9060 (older) or 443 (newer). | `ISE_ENABLED, ISE_URL, ISE_ERS_URL (optional), ISE_USERNAME, ISE_PASSWORD, ISE_VERIFY_SSL, ISE_INTERVAL` |
| **Infoblox NIOS** | Admin group with **read-only** permissions on grid members and DHCP (ranges/networks) + the *API* login permission; WAPI over 443. | `INFOBLOX_ENABLED, INFOBLOX_URL, INFOBLOX_WAPI_VERSION, INFOBLOX_USERNAME, INFOBLOX_PASSWORD, INFOBLOX_VERIFY_SSL, INFOBLOX_INTERVAL, INFOBLOX_MAX_RANGES` |
| **FortiManager** | Admin with a **read-only admin profile** (Device Manager + System read) and JSON API access, trusted host = this server. User/password (session login) or an **API token** (FMG 7.2.2+). Endpoint `https://197.98.193.232/jsonrpc`, SSL verify off, user `bonginkosi.gama`. Optional SD-WAN health-check is `exec /sys/proxy/json` with `action: get` only, and only when `FMG_SDWAN_HEALTH_ENABLED=true`. | `FMG_ENABLED, FMG_URL, FMG_USERNAME, FMG_PASSWORD, FMG_API_TOKEN, FMG_VERIFY_SSL, FMG_INTERVAL (min 60), FMG_ADOMS, FMG_ADOM_MATCH, FMG_ADOM_EXCLUDE, FMG_EXTENDERS_ENABLED, FMG_SDWAN_ENABLED, FMG_SDWAN_HEALTH_ENABLED, FMG_DEVICE_DETAIL_INTERVAL, FMG_DEVICE_DETAIL_WORKERS, FMG_SDWAN_PATTERNS, FMG_SDWAN_PATTERN_NAMES, FMG_EXTENDER_MODEL_MAP` |
| **FortiAnalyzer** | Same pattern: read-only admin profile, JSON API enabled, trusted host. User/password session or bearer `FAZ_API_TOKEN`. Read-only log search and FortiView tasks are created and deleted; logs and configuration are not changed. | `FAZ_ENABLED, FAZ_URL, FAZ_USERNAME, FAZ_PASSWORD, FAZ_API_TOKEN, FAZ_VERIFY_SSL, FAZ_INTERVAL, FAZ_STATS_URLS, FAZ_ADOM_MATCH, FAZ_ADOM_EXCLUDE, FAZ_ADOMS, FAZ_TIMEZONE, FAZ_BACKGROUND, FAZ_EVENTS_ENABLED, FAZ_EVENT_INTERVAL, FAZ_EVENT_WINDOW, FAZ_PERF_WINDOW, FAZ_FORTIVIEW_ENABLED, FAZ_FORTIVIEW_INTERVAL, FAZ_FORTIVIEW_TIMEOUT, FAZ_FORTIVIEW_POLL_SECONDS, FAZ_FORTIVIEW_WINDOW, FAZ_TOP_N, FAZ_WORKERS, FAZ_HUB_ADOM_MATCH, FAZ_HUB_DEVICE_MATCH, FAZ_BROADBAND_LINKS, FAZ_LTE_LINKS, FAZ_EVENTS_FILE, FAZ_HTTP_TIMEOUT, FAZ_LOGSEARCH_TIMEOUT, FAZ_LOGSEARCH_POLL_SECONDS, FAZ_LOGSEARCH_MAX_ROWS` |
| **Cisco Support APIs** (Serial Number to Information, EoX) | An app registered at the **Cisco API Console** (apiconsole.cisco.com > My Apps & Keys) with grant type *Client Credentials* and the *Serial Number to Information* and *EoX* APIs enabled. The CCO ID that owns the app needs the support-contract association Cisco requires for coverage lookups. Gives a client id + secret. | `CISCO_ENABLED, CISCO_CLIENT_ID, CISCO_CLIENT_SECRET, CISCO_TOKEN_URL, CISCO_API_BASE, CISCO_INTERVAL, CISCO_SN2INFO_ENABLED, CISCO_EOX_ENABLED, CISCO_SERIALS_FILE, CISCO_SERIALS_FROM_DNAC` |
| **Cisco WLC** | SNMP v2c read-only community, or SNMPv3 authPriv. GET and GETBULK only. Controllers are discovered from NetBox (`role=wireless-controller`) and optional `config/wlc_targets.yaml`. | `WLC_ENABLED, WLC_ROLE, WLC_SNMP_COMMUNITY, WLC_SNMP_VERSION, WLC_SNMP_V3_*, WLC_SNMP_TIMEOUT, WLC_SNMP_RETRIES, WLC_SNMP_MAX_REPETITIONS, WLC_INTERVAL, WLC_MAX_PARALLEL, WLC_CONTROLLER_TIMEOUT` |

> **Why not https://cway.cisco.com/sncheck/?** That page is a **logged-in web UI** (needs a CCO session), so it cannot
> be called reliably from a script and scraping it would break on login/MFA changes. The official **Cisco Support APIs**
> (Serial Number to Information for coverage/warranty, EoX for end-of-life dates) use OAuth2 client credentials and are
> the recommended route; that is what the `cisco_support` collector uses.

## 7. Metric names by source

| Source | Metrics |
|---|---|
| exporter self | `pyops_exporter_info, pyops_collector_{enabled,up,interval_seconds,last_success_timestamp_seconds,scrape_duration_seconds}, pyops_collector_{errors,runs}_total` |
| DNAC | `dnac_devices_total, dnac_devices{reachability,family}, dnac_device_reachable{hostname,mgmt_ip,serial,role,sw_version,family}, dnac_site_health_score{site,site_type}, dnac_site_devices{...}, dnac_site_health_query_success` |
| ISE | `ise_active_sessions, ise_posture_sessions, ise_node_connected{hostname,ip,roles,services}, ise_nodes_total, ise_endpoints_total, ise_query_success{query}` |
| Infoblox | `infoblox_dhcp_range_utilization_ratio{network_view,network,range}, infoblox_dhcp_range_dynamic_hosts, infoblox_dhcp_range_total_hosts, infoblox_dhcp_ranges_total, infoblox_dhcp_ranges_above_utilization{threshold_percent}, infoblox_dhcp_ranges_truncated, infoblox_member_service_working{member,service}, infoblox_member_service_status_info, infoblox_members_total, infoblox_query_success{query}` |
| FortiManager | `fmg_system_info, fmg_adoms_total, fmg_adom_devices{adom}, fmg_adom_devices_insync{adom}, fmg_devices{adom,conn_status,conf_status}, fmg_devices_by_model{adom,model}, fmg_ha_members_by_model{adom,model}, fmg_units_by_model{adom,model}, fmg_device_info{adom,device,serial,model,os_ver,sap_code}, fmg_device_connected{adom,device,ip,serial,sap_code}, fmg_device_up_info{adom,device,sap_code,model}, fmg_device_sync_status, fmg_sync_status_devices, fmg_extenders_by_model, fmg_extender_info, fmg_sdwan_link_combo_devices{adom,model,links}, fmg_sdwan_link_combo_link, fmg_sdwan_layout_devices{adom,pattern,model,links}, fmg_device_sdwan_link{adom,device,sap_code,link,interface,vendor}, fmg_device_sdwan_pattern, fmg_sdwan_pattern_devices, fmg_device_sdwan_template, fmg_sdwan_template_devices, fmg_device_sdwan_template_status, fmg_sdwan_template_status_devices, fmg_device_package_status, fmg_device_config_in_sync, fmg_device_db_modified, fmg_adom_query_success, fmg_query_success{query}` |
| FortiAnalyzer | `faz_system_info, faz_adoms_total, faz_devices_total, faz_adom_devices{adom}, faz_disk_usage_ratio, faz_disk_used_raw, faz_disk_total_raw, faz_log_receive_rate, faz_stats_available, faz_query_success{adom,query}, faz_event_window_seconds, faz_perf_window_seconds, faz_fortiview_window_seconds, faz_event_poll_success, faz_event_poll_timestamp_seconds, faz_fortiview_poll_success, faz_fortiview_poll_timestamp_seconds, faz_fortiview_duration_seconds{adom,view}, faz_fortiview_last_success_timestamp_seconds{adom,view}, faz_logsearch_truncated{adom,query}, faz_site_availability_events{adom,device,sap_code}, faz_site_power_events, faz_site_reboots, faz_site_availability_seen_total, faz_site_power_seen_total, faz_site_reboot_seen_total, faz_link_downtime_seconds{adom,device,sap_code,link,member,vendor,kind}, faz_link_events, faz_link_power_events, faz_device_cpu_percent{adom,device,sap_code,stat}, faz_device_memory_percent, faz_hub_cpu_percent, faz_hub_memory_percent, faz_hub_sessions, faz_hub_sla_latency_ms{adom,device,sap_code,member,link,stat}, faz_hub_sla_jitter_ms, faz_hub_sla_packetloss_percent, faz_link_util_percent{adom,device,sap_code,link,member,vendor,direction,stat,via}, faz_fv_app_bytes{adom,app,category}, faz_fv_app_bytes_ratio, faz_fv_source_bytes{adom,source}, faz_fv_fileshare_bytes{adom,app}, faz_fv_fileshare_user_bytes{adom,user}, faz_fv_p2p_user_bytes{adom,user}, faz_fv_p2p_user_sessions, faz_fv_video_bytes{adom,app}, faz_fv_video_user_bytes{adom,user}, faz_fv_video_user_sessions{adom,user}, faz_report_via{adom,report,via}` |
| month store | `pyops_state_month{month}` plus the site, link, and vendor month gauges, and `pyops_switch_count_month{month,model,part_number,manufacturer,class,rule}`. `rule` is `exact`, `family`, `eox`, or `none`. Stored in `/data/pyops_state.db`. `PYOPS_STATE_MONTHS` defaults to 4. |
| NetBox | `netbox_switches_by_model{model,part_number,manufacturer}, netbox_switch_role_devices{role}, netbox_switches_total`. Read-only `GET /api/dcim/devices/`. `NETBOX_ENABLED` defaults to false. |
| Cisco Support (switches) | `cisco_api_query_success{query}, cisco_eox_end_of_sale_timestamp_seconds{pid,source}, cisco_eox_end_of_vulnerability_support_timestamp_seconds, cisco_eox_end_of_hw_support_timestamp_seconds, cisco_eox_migration_pid{pid,migration_pid}, cisco_sn_covered{device,serial,pid,model}, cisco_sn_contract_end_timestamp_seconds, cisco_sn_warranty_end_timestamp_seconds, cisco_sn_uncovered_devices{model}`. `source` is `api` or `yaml`. `CISCO_API_ENABLED` defaults to false. Token URL `https://id.cisco.com/oauth2/default/v1/token`. EoX PIDs are NetBox switch part numbers plus WLC and AP models. |
| WLC | `wlc_up{wlc,ip}, wlc_info{wlc,ip,model,serial,version,class,rule}, wlc_ap_count{wlc}, wlc_client_count{wlc}, wlc_ssid_info{wlc,ssid,status}, wlc_ssid_clients{wlc,ssid}, wlc_ap_clients{wlc,ap,model}, wlc_ap_info{wlc,ap,model,serial}, wlc_ap_model_count{model,class,rule}, wlc_scrape_duration_seconds{wlc}, wlc_scrape_success{wlc}`. Read-only SNMP. `WLC_ENABLED` defaults to false. No client MAC addresses. |
| Cisco Support | `cisco_support_serials_checked, cisco_support_is_covered{serial,hostname,pid}, cisco_support_coverage_end_timestamp_seconds, cisco_support_days_to_coverage_expiry, cisco_support_warranty_end_timestamp_seconds, cisco_eox_announced, cisco_eox_end_of_sale_timestamp_seconds, cisco_eox_end_of_sw_maintenance_timestamp_seconds, cisco_eox_end_of_security_support_timestamp_seconds, cisco_eox_last_date_of_support_timestamp_seconds, cisco_eox_days_to_last_support, cisco_support_query_success{query}` |
| runner | `pyops_runner_job_{last_run_timestamp_seconds,last_success,last_duration_seconds,running}, pyops_runner_job_runs_total{job,status}, pyops_runner_jobs, pyops_runner_scheduled_jobs` + anything scripts write to the textfile dir |

For live expiry use `(cisco_support_coverage_end_timestamp_seconds - time()) / 86400` - the `days_*` gauges are
computed at collection time (every 6 h by default).

## 8. First build step (do this first)

1. Copy `pyops-desk.tar.gz` to the host and extract it to `/opt/arg/pyops-desk` (commands in README section 1).
2. `cp .env.example .env && chmod 600 .env`, then edit **only**: `RUNNER_PASSWORD` and the
   **FortiManager** block (`FMG_ENABLED=true`, `FMG_PASSWORD`; URL and username are already filled in). Start with FortiManager because
   its URL, account and JSON-RPC behaviour are already known, so it proves the collector -> `/metrics` path with the least guesswork.
3. `docker compose up -d --build`, then:
   `curl -s localhost:9877/metrics | grep -E 'pyops_collector_up|^fmg_'` and `curl -s localhost:8088/metrics | head`.
   Add one section of `prometheus/scrape-snippet.yml` to your existing Prometheus and reload it (`curl -X POST http://127.0.0.1:9090/-/reload` when `--web.enable-lifecycle` is set, otherwise restart Prometheus). Import the dashboard JSON into your Grafana.
4. Paste back (secrets removed) the `curl` output or `docker compose logs exporter`. Then enable sources one at a time in this order:
   **DNAC** (also feeds serials) -> **Cisco Support** -> **Infoblox** -> **ISE** -> **FortiAnalyzer**. For each, first run
   `docker compose exec runner python /scripts/probe_endpoints.py <source>` to confirm the API shape on your version.

## 9. Known unknowns (verify on your systems)

See README "API details to verify". The main ones: Cisco token URL (`id.cisco.com` vs the older `cloudsso.cisco.com`),
Serial-Number-to-Information v2 path, ISE MnT/OpenAPI availability per version, Infoblox WAPI version and DHCP utilisation
fields, and FortiAnalyzer disk/log-rate endpoints.
