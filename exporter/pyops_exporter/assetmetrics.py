"""Section 5 gauges read from the month store. One place, so the metric names are not repeated."""
from __future__ import annotations

from .lifecycle import load_lifecycle
from .util import gauge, label


def asset_families(store) -> list:
    lifecycle = load_lifecycle()
    return [_switch_counts(store), *_eox(store, lifecycle), *_coverage(store)]


def _switch_counts(store) -> object:
    g = gauge(
        "pyops_switch_count_month",
        "Last-seen switch count for this model in the month (YYYY-MM). class is legacy, new, or other.",
        ["month", "model", "part_number", "manufacturer", "class"],
    )
    for month, model, part, manu, klass, count in store.switch_months():
        g.add_metric([month, model, part, manu or "unknown", klass], count)
    return g


def _add_dates(sale, vuln, hw, pid: str, source: str, row: dict) -> None:
    labels = [pid, source]
    if row.get("end_of_sale"):
        sale.add_metric(labels, row["end_of_sale"])
    if row.get("end_of_vuln"):
        vuln.add_metric(labels, row["end_of_vuln"])
    if row.get("end_of_hw"):
        hw.add_metric(labels, row["end_of_hw"])


def _eox_families():
    sale = gauge("cisco_eox_end_of_sale_timestamp_seconds", "End of sale (UTC epoch). source is api or yaml.", ["pid", "source"])
    vuln = gauge(
        "cisco_eox_end_of_vulnerability_support_timestamp_seconds",
        "End of vulnerability/security support (UTC epoch). source is api or yaml.",
        ["pid", "source"],
    )
    hw = gauge(
        "cisco_eox_end_of_hw_support_timestamp_seconds",
        "End of hardware support, LastDateOfSupport (UTC epoch). source is api or yaml.",
        ["pid", "source"],
    )
    mig = gauge("cisco_eox_migration_pid", "1 when Cisco published a migration PID for this product", ["pid", "migration_pid"])
    return sale, vuln, hw, mig


def _eox(store, lifecycle) -> list:
    """YAML dates and API dates in one family. Grafana prefers source=api."""
    sale, vuln, hw, mig = _eox_families()
    for entry in lifecycle.entries():
        _add_dates(sale, vuln, hw, entry.model, "yaml", {
            "end_of_sale": entry.end_of_sale, "end_of_vuln": entry.end_of_vuln, "end_of_hw": entry.end_of_hw,
        })
    for row in store.eox_rows():
        if not any(row.get(key) for key in ("end_of_sale", "end_of_vuln", "end_of_hw", "migration_pid")):
            continue
        _add_dates(sale, vuln, hw, row["pid"], "api", row)
        if row.get("migration_pid"):
            mig.add_metric([row["pid"], row["migration_pid"]], 1)
    return [sale, vuln, hw, mig]


def _coverage(store) -> list:
    covered = gauge("cisco_sn_covered", "1 if the serial has active Cisco coverage", ["device", "serial", "pid", "model"])
    contract = gauge("cisco_sn_contract_end_timestamp_seconds", "Coverage contract end (UTC epoch)", ["device", "serial", "pid"])
    warranty = gauge("cisco_sn_warranty_end_timestamp_seconds", "Warranty end (UTC epoch)", ["device", "serial", "pid"])
    uncovered: dict[str, int] = {}
    for row in store.coverage_rows():
        device = label(row.get("device") or "", "")
        serial = row["serial"]
        pid = label(row.get("pid") or "", "")
        model = label(row.get("model") or pid, "unknown")
        covered.add_metric([device, serial, pid, model], 1 if row.get("covered") else 0)
        if row.get("contract_end"):
            contract.add_metric([device, serial, pid], row["contract_end"])
        if row.get("warranty_end"):
            warranty.add_metric([device, serial, pid], row["warranty_end"])
        if not row.get("covered"):
            uncovered[model] = uncovered.get(model, 0) + 1
    gap = gauge("cisco_sn_uncovered_devices", "Switches whose Cisco coverage is not active, by model", ["model"])
    for model, n in sorted(uncovered.items()):
        gap.add_metric([model], n)
    return [covered, contract, warranty, gap]
