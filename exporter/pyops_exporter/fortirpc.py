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
        # FAZ 7.2.8 rejects apiver 3 without this envelope ("Invalid Request", code -32600).
        # FortiManager accepts the same field.
        payload = {"id": next(self._ids), "jsonrpc": "2.0", "method": method, "params": [param]}
        if self.session:
            payload["session"] = self.session
        body = self.c.post_json("/jsonrpc", json=payload)
        if not isinstance(body, dict):
            raise ApiError(f"unexpected JSON-RPC reply for {url}")
        return body

    @staticmethod
    def _result(body: dict, url: str) -> dict:
        """Normalize a JSON-RPC body.

        FortiManager and many FortiAnalyzer `get` calls return `result` as a
        one-element list. FortiAnalyzer 7.2 logsearch and FortiView `add`
        return `result` as an object (`{"tid": ...}`). Both are accepted.
        """
        err = body.get("error")
        if isinstance(err, dict) and ("code" in err or "message" in err):
            # Top-level JSON-RPC error. apiver 3 sends this with no result at all.
            code = err.get("code", "")
            message = err.get("message", "")
            raise ApiError(f"JSON-RPC {url} error {code}: {message}".rstrip())
        raw = body.get("result")
        if isinstance(raw, list):
            res = raw[0] if raw and isinstance(raw[0], dict) else {}
        elif isinstance(raw, dict):
            res = raw
        else:
            raise ApiError(f"unexpected JSON-RPC reply for {url}")
        status = res.get("status") if isinstance(res.get("status"), dict) else {}
        if "code" in status:
            code = status.get("code", 0)
        elif "code" in res and not isinstance(res.get("code"), (dict, list)):
            code = res.get("code", 0)
        else:
            code = 0
        try:
            code_i = int(code)
        except (TypeError, ValueError):
            code_i = 0
        if code_i != 0:
            message = status.get("message", "") if status else res.get("message", "")
            raise ApiError(f"JSON-RPC {url} returned code {code_i}: {message}")
        return res

    def _check(self, body: dict, url: str) -> dict:
        return self._result(body, url)

    def call(self, method: str, url: str, params: Optional[dict] = None, **extra: Any) -> dict:
        """Run a JSON-RPC method and return the full result object (not only data).

        `params` carries keys such as `time-range` that are not valid Python names.
        """
        merged: dict = dict(params or {})
        merged.update(extra)
        return self._result(self._post(method, url, **merged), url)

    def add(self, url: str, params: Optional[dict] = None, **extra: Any) -> dict:
        """Create a read-only task (log search or FortiView). Does not change devices."""
        return self.call("add", url, params, **extra)

    def delete(self, url: str, params: Optional[dict] = None, **extra: Any) -> dict:
        """Delete a log-search or FortiView task. Does not delete logs or configuration."""
        return self.call("delete", url, params, **extra)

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
