"""Helpers for ad-hoc scripts run by the PyOps Desk runner. Import with:  from pyops_helpers import ...

* env(name)                       - read a credential/setting from the container env (set via .env)
* session(verify=False)           - requests.Session with timeouts handled by you; SSL warnings silenced when verify=False
* write_metrics(name, text)       - atomically publish Prometheus text to /textfile/<name>.prom (served on the runner's /metrics)
"""
import os
import tempfile

import requests
import urllib3

TEXTFILE_DIR = os.environ.get("PYOPS_TEXTFILE_DIR", "/textfile")


def env(name, default=None, required=False):
    val = os.environ.get(name, default)
    if required and not val:
        raise SystemExit(f"missing environment variable {name} (set it in .env and recreate the container)")
    return val


def session(verify=False):
    if verify is False:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    s = requests.Session()
    s.verify = verify
    return s


def write_metrics(name, text):
    """Write Prometheus exposition text (must end with a newline) atomically."""
    if not text.endswith("\n"):
        text += "\n"
    os.makedirs(TEXTFILE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=TEXTFILE_DIR, prefix=f".{name}.")
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, os.path.join(TEXTFILE_DIR, f"{name}.prom"))
