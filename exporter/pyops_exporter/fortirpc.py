"""Minimal FortiManager / FortiAnalyzer JSON-RPC client (shared).

Only 'get' calls are used for data. Session login/logout use 'exec' on /sys/login/user and
/sys/logout - these do not change device or system configuration.
Supports either username+password (session id) or an API token (Authorization: Bearer).
"""
from __future__ import annotations

import itertools
import logging
from typing import Any, Optional

from .http import ApiError, Client

log = logging.getLogger(__name__)


class FortiRpc:
    def __init__(self, client: Client, user: str = "", password: str = "", token: str = ""):
        self.c = client
        self.user, self.password, self.token = user, password, token
        self.session: Optional[str] = None
        self._ids = itertools.count(1)
        if token:
            self.c.session.headers["Authorization"] = f"Bearer {token}"

    def _post(self, method: str, url: str, **extra: Any) -> dict:
        param = {"url": url}
        param.update(extra)
        payload = {"id": next(self._ids), "method": method, "params": [param]}
        if self.session:
            payload["session"] = self.session
        body = self.c.post_json("/jsonrpc", json=payload)
        if not isinstance(body, dict):
            raise ApiError(f"unexpected JSON-RPC reply for {url}")
        return body

    @staticmethod
    def _check(body: dict, url: str) -> dict:
        res = (body.get("result") or [{}])[0]
        status = res.get("status") or {}
        code = status.get("code", 0)
        if code != 0:
            raise ApiError(f"JSON-RPC {url} returned code {code}: {status.get('message', '')}")
        return res

    def login(self) -> None:
        if self.token:
            return
        if not (self.user and self.password):
            raise ApiError("no credentials or API token configured")
        body = self._post("exec", "/sys/login/user", data={"user": self.user, "passwd": self.password})
        self._check(body, "/sys/login/user")
        sid = body.get("session")
        if not sid:
            raise ApiError("login succeeded but no session id returned")
        self.session = sid

    def get(self, url: str, **extra: Any) -> Any:
        body = self._post("get", url, **extra)
        return self._check(body, url).get("data")

    def logout(self) -> None:
        if self.session:
            try:
                self._post("exec", "/sys/logout")
            except Exception as e:  # noqa: BLE001 - best effort
                log.debug("logout failed: %s", e)
            self.session = None

    def __enter__(self):
        self.login()
        return self

    def __exit__(self, *a):
        self.logout()
