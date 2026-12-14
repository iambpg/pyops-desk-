"""Read-only SNMP bulkwalk of one Cisco WLC.

pysnmp 7 (asyncio, pure Python) so the exporter image stays python:3.12-slim
without libsnmp. Numeric OIDs only, lookupMib off, so nothing is written to
disk. One controller is one engine. A deadline stops a slow walk; the caller
runs controllers concurrently and does not wait on a neighbour.
"""
from __future__ import annotations

import asyncio
import logging
import time

from .wlcparse import (
    AP_CLIENTS,
    AP_MODEL,
    AP_NAME,
    AP_SERIAL,
    CL_AP_NAME,
    ENT_MODEL,
    ENT_MODEL_COL,
    ENT_SERIAL,
    ENT_SERIAL_COL,
    MOBILE_MAC,
    SSID_ADMIN,
    SSID_CLIENTS,
    SSID_NAME,
    SYS_DESCR,
    WlcSample,
    build_sample,
    index_of,
    oid_text,
    pick_entity,
)

log = logging.getLogger(__name__)

# Keep a runaway lexicographic walk from reading the whole agent.
_COLUMN_LIMIT = 100000
_MOBILE_LIMIT = 50000


class SnmpError(Exception):
    pass


def _scrub(text: str, *secrets: str) -> str:
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(str(secret), "***")
    return out


def _render(value):
    from pysnmp.hlapi.asyncio import EndOfMibView, NoSuchInstance, NoSuchObject, Null, OctetString

    if value is None or isinstance(value, (EndOfMibView, NoSuchObject, NoSuchInstance, Null)):
        return None
    if isinstance(value, OctetString):
        raw = bytes(value.asOctets()) if hasattr(value, "asOctets") else bytes(value)
        return raw.decode("utf-8", "replace").replace("\x00", "").strip()
    try:
        return int(value)
    except (TypeError, ValueError):
        return str(value).strip()


def _oid_tuple(name) -> tuple[int, ...]:
    if hasattr(name, "asTuple"):
        return tuple(int(part) for part in name.asTuple())
    text = str(name).strip().lstrip(".")
    return tuple(int(part) for part in text.split(".") if part != "")


def _auth(cfg: dict):
    from pysnmp.hlapi.asyncio import (
        CommunityData,
        UsmUserData,
        usmAesCfb128Protocol,
        usmAesCfb192Protocol,
        usmAesCfb256Protocol,
        usmDESPrivProtocol,
        usmHMAC128SHA224AuthProtocol,
        usmHMAC192SHA256AuthProtocol,
        usmHMAC256SHA384AuthProtocol,
        usmHMAC384SHA512AuthProtocol,
        usmHMACMD5AuthProtocol,
        usmHMACSHAAuthProtocol,
        usmNoAuthProtocol,
        usmNoPrivProtocol,
    )

    version = str(cfg.get("version") or "2c").strip().lower()
    if version in {"2", "2c", "v2", "v2c"}:
        return CommunityData(cfg["community"], mpModel=1)
    auth_proto = {
        "MD5": usmHMACMD5AuthProtocol,
        "SHA": usmHMACSHAAuthProtocol,
        "SHA224": usmHMAC128SHA224AuthProtocol,
        "SHA256": usmHMAC192SHA256AuthProtocol,
        "SHA384": usmHMAC256SHA384AuthProtocol,
        "SHA512": usmHMAC384SHA512AuthProtocol,
        "NONE": usmNoAuthProtocol,
    }
    priv_proto = {
        "DES": usmDESPrivProtocol,
        "AES": usmAesCfb128Protocol,
        "AES128": usmAesCfb128Protocol,
        "AES192": usmAesCfb192Protocol,
        "AES256": usmAesCfb256Protocol,
        "NONE": usmNoPrivProtocol,
    }
    user = cfg.get("v3_user") or ""
    auth_name = str(cfg.get("v3_auth_proto") or "").strip().upper()
    priv_name = str(cfg.get("v3_priv_proto") or "").strip().upper()
    auth_pass = cfg.get("v3_auth_pass") or ""
    priv_pass = cfg.get("v3_priv_pass") or ""
    if auth_pass and not auth_name:
        auth_name = "SHA"
    if priv_pass and not priv_name:
        priv_name = "AES"
    if priv_pass and not auth_pass:
        raise SnmpError("SNMPv3 privacy requires an auth password")
    kwargs = {}
    if auth_name and auth_name != "NONE":
        if auth_name not in auth_proto:
            raise SnmpError(f"unsupported WLC_SNMP_V3_AUTH_PROTO {auth_name}")
        kwargs["authKey"] = auth_pass
        kwargs["authProtocol"] = auth_proto[auth_name]
    if priv_name and priv_name != "NONE":
        if priv_name not in priv_proto:
            raise SnmpError(f"unsupported WLC_SNMP_V3_PRIV_PROTO {priv_name}")
        kwargs["privKey"] = priv_pass
        kwargs["privProtocol"] = priv_proto[priv_name]
    return UsmUserData(user, **kwargs)


def _secrets(cfg: dict) -> tuple[str, ...]:
    return tuple(
        str(cfg.get(key) or "")
        for key in ("community", "v3_auth_pass", "v3_priv_pass")
        if cfg.get(key)
    )


async def _walk(engine, auth, target, column: tuple[int, ...], cfg: dict, deadline: float, *, count_only: bool = False, limit: int = _COLUMN_LIMIT):
    from pysnmp.hlapi.asyncio import ContextData, ObjectIdentity, ObjectType, bulk_walk_cmd

    if time.monotonic() > deadline:
        raise TimeoutError("controller deadline")
    rows: dict[tuple[int, ...], object] = {}
    count = 0
    base = oid_text(column)
    async for error_indication, error_status, _error_index, var_binds in bulk_walk_cmd(
        engine,
        auth,
        target,
        ContextData(),
        0,
        int(cfg.get("max_repetitions") or 10),
        ObjectType(ObjectIdentity(base)),
        lexicographicMode=False,
        ignoreNonIncreasingOid=True,
        lookupMib=False,
    ):
        if time.monotonic() > deadline:
            raise TimeoutError("controller deadline")
        if error_indication:
            raise SnmpError(_scrub(error_indication, *_secrets(cfg)))
        if error_status:
            raise SnmpError(_scrub(f"snmp status {error_status}", *_secrets(cfg)))
        for var_bind in var_binds or ():
            name, raw = var_bind[0], var_bind[1]
            idx = index_of(_oid_tuple(name), column)
            if idx is None:
                continue
            value = _render(raw)
            if value is None:
                continue
            count += 1
            if not count_only:
                rows[idx] = value
            if count >= limit:
                log.warning("snmp walk %s stopped at %d rows", base, limit)
                return count if count_only else rows
    return count if count_only else rows


async def _get(engine, auth, target, oids: list[tuple[int, ...]], cfg: dict, deadline: float) -> dict[tuple[int, ...], object]:
    from pysnmp.hlapi.asyncio import ContextData, ObjectIdentity, ObjectType, get_cmd

    if time.monotonic() > deadline:
        raise TimeoutError("controller deadline")
    error_indication, error_status, _error_index, var_binds = await get_cmd(
        engine,
        auth,
        target,
        ContextData(),
        *[ObjectType(ObjectIdentity(oid_text(oid))) for oid in oids],
        lookupMib=False,
    )
    if error_indication:
        raise SnmpError(_scrub(error_indication, *_secrets(cfg)))
    if error_status:
        raise SnmpError(_scrub(f"snmp status {error_status}", *_secrets(cfg)))
    found = {}
    for var_bind in var_binds or ():
        value = _render(var_bind[1])
        if value is None:
            continue
        found[_oid_tuple(var_bind[0])] = value
    return found


async def _column(engine, auth, target, column, cfg, deadline, *, optional: bool = False, count_only: bool = False, limit: int = _COLUMN_LIMIT):
    try:
        return await _walk(engine, auth, target, column, cfg, deadline, count_only=count_only, limit=limit)
    except TimeoutError:
        raise
    except (SnmpError, OSError) as exc:
        if not optional:
            raise
        log.info("snmp column %s skipped: %s", oid_text(column), _scrub(exc, *_secrets(cfg)))
        return 0 if count_only else {}


async def poll_controller(target: dict, cfg: dict) -> WlcSample:
    """Poll one WLC. Required walks are identity, SSID names, and AP names.

    A missing optional table (clients, LWAPP names, entity index 1) is empty,
    not a failed scrape. The community is never put in the returned error.
    """
    from pysnmp.hlapi.asyncio import SnmpEngine, UdpTransportTarget

    name = target["name"]
    ip = target["ip"]
    started = time.monotonic()
    deadline = started + float(cfg.get("controller_timeout") or 600)
    engine = SnmpEngine()
    try:
        auth = _auth(cfg)
        transport = await UdpTransportTarget.create(
            (ip, int(cfg.get("port") or 161)),
            timeout=float(cfg.get("timeout") or 5),
            retries=int(cfg.get("retries") if cfg.get("retries") is not None else 1),
        )
        try:
            identity = await _get(engine, auth, transport, [SYS_DESCR, ENT_MODEL, ENT_SERIAL], cfg, deadline)
        except (SnmpError, TimeoutError, OSError) as exc:
            return _failed(name, ip, started, exc, cfg)
        sysdescr = str(identity.get(SYS_DESCR) or "")
        model = str(identity.get(ENT_MODEL) or "")
        serial = str(identity.get(ENT_SERIAL) or "")
        if not model:
            model = pick_entity(await _column(engine, auth, transport, ENT_MODEL_COL, cfg, deadline, optional=True))
        if not serial:
            serial = pick_entity(await _column(engine, auth, transport, ENT_SERIAL_COL, cfg, deadline, optional=True))
        if not sysdescr and not model:
            return _failed(name, ip, started, SnmpError("no sysDescr or entity model"), cfg)

        required_ok = True
        error = ""
        ssid_name: dict = {}
        ap_name: dict = {}
        ssid_admin: dict = {}
        ssid_clients: dict | None = None
        ap_model: dict = {}
        ap_serial: dict = {}
        ap_clients: dict | None = None
        cl_ap_name: dict = {}
        mobile = None
        try:
            ssid_name = await _column(engine, auth, transport, SSID_NAME, cfg, deadline)
            ap_name = await _column(engine, auth, transport, AP_NAME, cfg, deadline)
        except (SnmpError, TimeoutError, OSError) as exc:
            required_ok = False
            error = _scrub(exc, *_secrets(cfg))
        if required_ok:
            try:
                ssid_admin = await _column(engine, auth, transport, SSID_ADMIN, cfg, deadline, optional=True)
                ssid_clients = await _column(engine, auth, transport, SSID_CLIENTS, cfg, deadline, optional=True)
                ap_model = await _column(engine, auth, transport, AP_MODEL, cfg, deadline, optional=True)
                ap_serial = await _column(engine, auth, transport, AP_SERIAL, cfg, deadline, optional=True)
                ap_clients = await _column(engine, auth, transport, AP_CLIENTS, cfg, deadline, optional=True)
                if not any(str(value or "").strip() for value in ap_name.values()):
                    cl_ap_name = await _column(engine, auth, transport, CL_AP_NAME, cfg, deadline, optional=True)
                # Client MACs are counted only, and only when the cheaper counters are absent.
                if not ssid_clients and not ap_clients and time.monotonic() + 15 < deadline:
                    mobile = await _column(
                        engine, auth, transport, MOBILE_MAC, cfg, deadline,
                        optional=True, count_only=True, limit=_MOBILE_LIMIT,
                    )
            except TimeoutError:
                log.info("wlc %s optional walks stopped at the deadline", name)
        sample = build_sample(
            name, ip,
            sysdescr=sysdescr, model=model, serial=serial,
            ssid_name=ssid_name, ssid_admin=ssid_admin, ssid_clients=ssid_clients,
            ap_name=ap_name, ap_model=ap_model, ap_serial=ap_serial, ap_clients=ap_clients,
            cl_ap_name=cl_ap_name, mobile_count=mobile,
            up=1, success=1 if required_ok else 0, error=error,
        )
        sample.duration = time.monotonic() - started
        return sample
    except (SnmpError, TimeoutError, OSError, asyncio.TimeoutError) as exc:
        return _failed(name, ip, started, exc, cfg)
    finally:
        try:
            engine.close_dispatcher()
        except Exception:  # noqa: BLE001
            pass


def _failed(name: str, ip: str, started: float, exc: BaseException, cfg: dict) -> WlcSample:
    return build_sample(
        name, ip, up=0, success=0, duration=time.monotonic() - started,
        error=_scrub(exc, *_secrets(cfg)),
    )


async def poll_targets(targets: list[dict], cfg: dict) -> list[WlcSample]:
    parallel = max(1, int(cfg.get("max_parallel") or 1))
    timeout = float(cfg.get("controller_timeout") or 600)
    sem = asyncio.Semaphore(parallel)

    async def one(target: dict) -> WlcSample:
        async with sem:
            try:
                # The walk stops itself at controller_timeout and returns what it has.
                # The wait is a little longer so that return is not cancelled.
                return await asyncio.wait_for(poll_controller(target, cfg), timeout=timeout + 15)
            except (asyncio.TimeoutError, TimeoutError):
                return build_sample(
                    target["name"], target["ip"], up=0, success=0, duration=timeout,
                    error="controller timeout",
                )

    return list(await asyncio.gather(*(one(target) for target in targets)))
