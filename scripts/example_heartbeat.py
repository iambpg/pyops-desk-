"""Smallest possible scheduled script: publishes a heartbeat metric via the textfile directory."""
import time

from pyops_helpers import write_metrics

now = time.time()
write_metrics(
    "example_heartbeat",
    "# HELP pyops_example_heartbeat_timestamp_seconds Last time example_heartbeat.py ran\n"
    "# TYPE pyops_example_heartbeat_timestamp_seconds gauge\n"
    f"pyops_example_heartbeat_timestamp_seconds {now:.0f}\n",
)
print(f"heartbeat written at {now:.0f}")
