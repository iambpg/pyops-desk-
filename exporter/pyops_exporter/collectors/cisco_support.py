"""Cisco Support APIs (OAuth2 client credentials) - coverage + EoX by serial number.

Used instead of scraping https://cway.cisco.com/sncheck/ (that is a logged-in web page).

  POST {CISCO_TOKEN_URL}  grant_type=client_credentials   -> access_token
  GET  {CISCO_API_BASE}/sn2info/v2/coverage/summary/serial_numbers/{sn1,sn2,...}        (Serial Number to Information, <=75 per call)
  GET  {CISCO_API_BASE}/supporttools/eox/rest/5/EOXBySerialNumber/1/{sn1,sn2,...}        (EoX by serial, <=20 per call)
"""
from __future__ import annotations

import logging
import time
from pathlib import Path

from ..base import Collector
from ..config import env_bool, env_int, env_str, env_verify, require
from ..http import ApiError, Client
from ..util import chunks, date_to_epoch, days_until, gauge, label

log = logging.getLogger(__name__)


def read_serials_file(path: str) -> dict[str, dict]:
    """File format: one serial per line, optional ',label' (hostname). '#' comments allowed."""
    out: dict[str, dict] = {}
    p = Path(path)
    if not path or not p.is_file():
        return out
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = [x.strip() for x in line.split(",")]
        sn = parts[0].upper()
        if sn:
            out[sn] = {"hostname": parts[1] if len(parts) > 1 and parts[1] else "", "ip": "", "pid": ""}
    return out


class CiscoSupportCollector(Collector):
    name = "cisco_support"
    prefix = "CISCO"
    default_interval = 6 * 3600
    initial_delay = 30.0  # let the DNAC collector populate serials first

    def __init__(self, shared):
        super().__init__(shared)
        self.token = ""
        self.token_exp = 0.0

    # --- auth -----------------------------------------------------------
    def _token(self, cfg, verify, timeout) -> str:
        if self.token and time.time() < self.token_exp - 60:
            return self.token
        tc = Client(env_str("CISCO_TOKEN_URL", "https://id.cisco.com/oauth2/default/v1/token"), verify=verify, timeout=timeout)
        data = tc.post_json(
            "",
            data={"grant_type": "client_credentials", "client_id": cfg["CLIENT_ID"], "client_secret": cfg["CLIENT_SECRET"]},
            headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
        )
        tok = data.get("access_token") if isinstance(data, dict) else None
        if not tok:
            raise ApiError("Cisco token response had no access_token")
        self.token = tok
        self.token_exp = time.time() + float(data.get("expires_in", 3600))
        return tok

    def _get(self, c: Client, path: str):
        """GET with one polite retry on HTTP 429."""
        try:
            return c.get_json(path)
        except ApiError as e:
            if "HTTP 429" in str(e):
                time.sleep(5)
                return c.get_json(path)
            raise

    # --- serial inventory -----------------------------------------------
    def _serials(self) -> dict[str, dict]:
        serials = read_serials_file(env_str("CISCO_SERIALS_FILE", "/config/serials.txt"))
        if env_bool("CISCO_SERIALS_FROM_DNAC", True) and env_bool("DNAC_ENABLED", False):
            deadline = time.time() + 90
            while "dnac_serials" not in self.shared and time.time() < deadline:
                time.sleep(3)
            for sn, meta in (self.shared.get("dnac_serials") or {}).items():
                serials.setdefault(sn, meta)
        cap = env_int("CISCO_MAX_SERIALS", 500)
        if len(serials) > cap:
            log.warning("limiting serials from %d to CISCO_MAX_SERIALS=%d", len(serials), cap)
            serials = dict(list(serials.items())[:cap])
        return serials

    # --- main -------------------------------------------------------------
    def collect(self) -> list:
        cfg = require("CISCO", "CLIENT_ID", "CLIENT_SECRET")
        verify = env_verify("CISCO_VERIFY_SSL", True)
        timeout = env_int("EXPORTER_HTTP_TIMEOUT", 20)
        serials = self._serials()
        qok = gauge("cisco_support_query_success", "1 if the Cisco Support sub-query worked", ["query"])
        n = gauge("cisco_support_serials_checked", "Serial numbers submitted to the Cisco Support APIs")
        n.add_metric([], len(serials))
        fams = [qok, n]
        if not serials:
            raise ApiError("no serial numbers: fill config/serials.txt or enable DNAC with CISCO_SERIALS_FROM_DNAC=true")

        token = self._token(cfg, verify, timeout)
        base = env_str("CISCO_API_BASE", "https://apix.cisco.com")
        c = Client(base, verify=verify, timeout=timeout, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
        any_ok = False
        pause = env_int("CISCO_CALL_PAUSE_MS", 400) / 1000.0

        # ---- coverage ----
        if env_bool("CISCO_SN2INFO_ENABLED", True):
            try:
                covered = gauge("cisco_support_is_covered", "1 if the serial has active coverage", ["serial", "hostname", "pid"])
                cov_end = gauge("cisco_support_coverage_end_timestamp_seconds", "Coverage end date (UTC epoch)", ["serial", "hostname", "pid"])
                cov_days = gauge("cisco_support_days_to_coverage_expiry", "Days until coverage ends at collection time (negative = expired)", ["serial", "hostname", "pid"])
                war_end = gauge("cisco_support_warranty_end_timestamp_seconds", "Warranty end date (UTC epoch)", ["serial", "hostname", "pid"])
                seen = set()
                for batch in chunks(list(serials), 25):
                    data = self._get(c, "/sn2info/v2/coverage/summary/serial_numbers/" + ",".join(batch))
                    for rec in (data.get("serial_numbers") or []) if isinstance(data, dict) else []:
                        sn = str(rec.get("sr_no", "")).upper()
                        if not sn or sn in seen:
                            continue
                        seen.add(sn)
                        meta = serials.get(sn, {})
                        pids = rec.get("base_pid_list") or []
                        pid = label((pids[0].get("base_pid") if pids and isinstance(pids[0], dict) else None) or meta.get("pid"), "")
                        lab = [sn, label(meta.get("hostname"), ""), pid]
                        covered.add_metric(lab, 1 if str(rec.get("is_covered", "")).upper() == "YES" else 0)
                        ce = date_to_epoch(rec.get("coverage_end_date"))
                        if ce is not None:
                            cov_end.add_metric(lab, ce)
                            cov_days.add_metric(lab, days_until(ce))
                        we = date_to_epoch(rec.get("warranty_end_date"))
                        if we is not None:
                            war_end.add_metric(lab, we)
                    time.sleep(pause)
                fams.extend([covered, cov_end, cov_days, war_end])
                qok.add_metric(["sn2info_coverage"], 1)
                any_ok = True
            except ApiError as e:
                log.warning("cisco sn2info failed: %s", e)
                qok.add_metric(["sn2info_coverage"], 0)

        # ---- EoX ----
        if env_bool("CISCO_EOX_ENABLED", True):
            try:
                announced = gauge("cisco_eox_announced", "1 if an End-of-Life announcement exists for the serial's product", ["serial", "hostname", "pid"])
                m_sale = gauge("cisco_eox_end_of_sale_timestamp_seconds", "End-of-sale date (UTC epoch)", ["serial", "hostname", "pid"])
                m_sw = gauge("cisco_eox_end_of_sw_maintenance_timestamp_seconds", "End of SW maintenance releases (UTC epoch)", ["serial", "hostname", "pid"])
                m_sec = gauge("cisco_eox_end_of_security_support_timestamp_seconds", "End of security/vulnerability support (UTC epoch)", ["serial", "hostname", "pid"])
                m_last = gauge("cisco_eox_last_date_of_support_timestamp_seconds", "Last date of support (UTC epoch)", ["serial", "hostname", "pid"])
                m_days = gauge("cisco_eox_days_to_last_support", "Days until last date of support at collection time", ["serial", "hostname", "pid"])
                seen = set()
                for batch in chunks(list(serials), 20):
                    data = self._get(c, "/supporttools/eox/rest/5/EOXBySerialNumber/1/" + ",".join(batch))
                    recs = (data.get("EOXRecord") or []) if isinstance(data, dict) else []
                    for rec in recs:
                        sn = str(rec.get("EOXInputValue", "")).upper()
                        if not sn or sn in seen:
                            continue
                        seen.add(sn)
                        meta = serials.get(sn, {})
                        lab = [sn, label(meta.get("hostname"), ""), label(rec.get("EOLProductID") or meta.get("pid"), "")]
                        if rec.get("EOXError") or not (rec.get("LastDateOfSupport") or rec.get("EndOfSaleDate")):
                            announced.add_metric(lab, 0)
                            continue
                        announced.add_metric(lab, 1)
                        for key, fam in (("EndOfSaleDate", m_sale), ("EndOfSWMaintenanceReleases", m_sw), ("EndOfSecurityVulSupportDate", m_sec), ("LastDateOfSupport", m_last)):
                            e = date_to_epoch(rec.get(key))
                            if e is not None:
                                fam.add_metric(lab, e)
                                if key == "LastDateOfSupport":
                                    m_days.add_metric(lab, days_until(e))
                    time.sleep(pause)
                fams.extend([announced, m_sale, m_sw, m_sec, m_last, m_days])
                qok.add_metric(["eox"], 1)
                any_ok = True
            except ApiError as e:
                log.warning("cisco eox failed: %s", e)
                qok.add_metric(["eox"], 0)

        if not any_ok:
            raise ApiError("all Cisco Support queries failed (check client id/secret, token URL, API entitlements)")
        return fams
