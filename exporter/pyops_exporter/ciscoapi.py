"""Official Cisco Support APIs used for switch lifecycle. Read-only.

Token: POST https://id.cisco.com/oauth2/default/v1/token
       grant_type=client_credentials. No scope is sent; the app's enabled
       APIs (EoX and Serial Number to Information) are the entitlement.
       Confirm the token URL in the Cisco API Console if login fails.

EoX by product ID (up to 20 PIDs):
  GET https://apix.cisco.com/supporttools/eox/rest/5/EOXByProductID/1/<pids>

Coverage by serial (up to 75 serials):
  GET https://apix.cisco.com/sn2info/v2/coverage/summary/serial_numbers/<sns>

Do not scrape https://cway.cisco.com/sncheck/. That page needs a logged-in session.
"""
from __future__ import annotations

import logging
import time
from typing import Optional
from urllib.parse import quote

import requests

from .http import ApiError
from .util import date_to_epoch

log = logging.getLogger(__name__)

DEFAULT_TOKEN_URL = "https://id.cisco.com/oauth2/default/v1/token"
DEFAULT_API_BASE = "https://apix.cisco.com"
EOX_BATCH = 20
SN_BATCH = 75


def fetch_token(session: requests.Session, client_id: str, client_secret: str, token_url: str, timeout: float) -> tuple[str, float]:
    """Return (access_token, expiry_epoch). The secret is not included in errors."""
    try:
        resp = session.post(
            token_url,
            data={"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret},
            headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
            timeout=timeout,
        )
    except requests.RequestException as e:
        raise ApiError(f"Cisco token request failed: {type(e).__name__}") from None
    if resp.status_code >= 400:
        raise ApiError(f"Cisco token HTTP {resp.status_code}")
    try:
        body = resp.json()
    except ValueError:
        raise ApiError("Cisco token response was not JSON")
    token = body.get("access_token") if isinstance(body, dict) else None
    if not token:
        raise ApiError("Cisco token response had no access_token")
    try:
        ttl = float(body.get("expires_in", 3600))
    except (TypeError, ValueError):
        ttl = 3600.0
    return str(token), time.time() + ttl


def get_json(session: requests.Session, url: str, headers: dict, timeout: float, attempts: int = 4) -> dict:
    """GET with polite 429 handling. Retry-After is honoured, capped at 120s."""
    last = "Cisco API failed"
    for attempt in range(attempts):
        try:
            resp = session.get(url, headers=headers, timeout=timeout)
        except requests.RequestException as e:
            raise ApiError(f"Cisco API request failed: {type(e).__name__}") from None
        if resp.status_code == 429:
            retry = resp.headers.get("Retry-After", "")
            try:
                delay = float(retry)
            except (TypeError, ValueError):
                delay = 5.0 * (attempt + 1)
            delay = min(max(delay, 1.0), 120.0)
            log.info("cisco API 429; sleeping %.0fs", delay)
            time.sleep(delay)
            last = "Cisco API HTTP 429"
            continue
        if resp.status_code >= 400:
            raise ApiError(f"Cisco API HTTP {resp.status_code}")
        try:
            body = resp.json()
        except ValueError:
            raise ApiError("Cisco API response was not JSON")
        if not isinstance(body, dict):
            raise ApiError("Cisco API response was not an object")
        return body
    raise ApiError(last)


def _migration_pid(rec: dict) -> str:
    details = rec.get("EOXMigrationDetails") or rec.get("MigrationInformation") or {}
    if isinstance(details, list):
        details = details[0] if details else {}
    if not isinstance(details, dict):
        return ""
    for key in ("MigrationProductId", "MigrationProductID", "migrationProductId"):
        value = details.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    nested = details.get("MigrationInformation")
    if isinstance(nested, dict):
        for key in ("MigrationProductId", "MigrationProductID"):
            value = nested.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def parse_eox_records(body: dict) -> list[dict]:
    """One dict per PID. Records with EOXError and no dates are skipped."""
    out = []
    for rec in body.get("EOXRecord") or []:
        if not isinstance(rec, dict):
            continue
        pid = str(rec.get("EOLProductID") or rec.get("EOXInputValue") or "").strip()
        if not pid:
            continue
        sale = date_to_epoch(rec.get("EndOfSaleDate"))
        vuln = date_to_epoch(rec.get("EndOfSecurityVulSupportDate"))
        hw = date_to_epoch(rec.get("LastDateOfSupport"))
        if rec.get("EOXError") and sale is None and vuln is None and hw is None:
            continue
        out.append({
            "pid": pid,
            "end_of_sale": sale,
            "end_of_vuln": vuln,
            "end_of_hw": hw,
            "migration_pid": _migration_pid(rec),
        })
    return out


def parse_coverage_records(body: dict) -> list[dict]:
    out = []
    for rec in body.get("serial_numbers") or []:
        if not isinstance(rec, dict):
            continue
        serial = str(rec.get("sr_no") or "").strip().upper()
        if not serial:
            continue
        pids = rec.get("base_pid_list") or []
        pid = ""
        if pids and isinstance(pids[0], dict):
            pid = str(pids[0].get("base_pid") or "").strip()
        out.append({
            "serial": serial,
            "pid": pid,
            "covered": str(rec.get("is_covered") or "").strip().upper() == "YES",
            "contract_end": date_to_epoch(rec.get("coverage_end_date")),
            "warranty_end": date_to_epoch(rec.get("warranty_end_date")),
        })
    return out


def eox_url(base: str, pids: list[str]) -> str:
    joined = ",".join(quote(pid, safe="") for pid in pids[:EOX_BATCH])
    return base.rstrip("/") + "/supporttools/eox/rest/5/EOXByProductID/1/" + joined


def coverage_url(base: str, serials: list[str]) -> str:
    joined = ",".join(quote(sn, safe="") for sn in serials[:SN_BATCH])
    return base.rstrip("/") + "/sn2info/v2/coverage/summary/serial_numbers/" + joined


def chunks(seq: list, size: int):
    for i in range(0, len(seq), size):
        yield seq[i : i + size]
