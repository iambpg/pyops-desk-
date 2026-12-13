"""Tiny helpers for reading configuration from environment variables."""
from __future__ import annotations

import os
from typing import Union

TRUE = {"1", "true", "yes", "on", "y"}
FALSE = {"0", "false", "no", "off", "n"}


class ConfigError(Exception):
    """Raised when a collector is enabled but its configuration is incomplete."""


def env_str(name: str, default: str = "") -> str:
    val = os.environ.get(name)
    if val is None or val.strip() == "":
        return default
    return val.strip()


def env_bool(name: str, default: bool = False) -> bool:
    val = env_str(name, "")
    if val == "":
        return default
    low = val.lower()
    if low in TRUE:
        return True
    if low in FALSE:
        return False
    return default


def env_int(name: str, default: int) -> int:
    try:
        return int(env_str(name, str(default)))
    except ValueError:
        return default


def env_float(name: str, default: float) -> float:
    try:
        return float(env_str(name, str(default)))
    except ValueError:
        return default


def env_list(name: str, default: str = "") -> list[str]:
    return [p.strip() for p in env_str(name, default).split(",") if p.strip()]


def env_verify(name: str, default: bool = False) -> Union[bool, str]:
    """TLS verification setting.

    true/false, or a path to a CA bundle file (e.g. /certs/internal-ca.pem).
    Default is False because most of these appliances use self-signed certificates.
    """
    val = env_str(name, "")
    if val == "":
        return default
    low = val.lower()
    if low in TRUE:
        return True
    if low in FALSE:
        return False
    return val  # treat as CA bundle path


def require(prefix: str, *names: str) -> dict[str, str]:
    """Return {name: value} for PREFIX_NAME env vars, or raise ConfigError listing what is missing."""
    out, missing = {}, []
    for n in names:
        v = env_str(f"{prefix}_{n}")
        if not v:
            missing.append(f"{prefix}_{n}")
        out[n] = v
    if missing:
        raise ConfigError("missing required settings: " + ", ".join(missing))
    return out
