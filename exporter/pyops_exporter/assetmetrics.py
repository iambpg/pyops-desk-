"""Section 5 gauges read from the month store. One place, so the metric names are not repeated."""
from __future__ import annotations

from .config import env_bool
from .lifecycle import announced_sale_pids, has_announced_sale, load_lifecycle, load_wireless_lifecycle, pid_forms
from .util import gauge, label


def asset_families(store) -> list:
    lifecycle = load_lifecycle()
    wireless = load_wireless_lifecycle()
    rows = store.switch_months()
    return [_switch_counts(store, lifecycle, rows), *_eox(store, lifecycle, rows, extra=[wireless]), *_coverage(store)]


def _inventory_spellings(rows) -> dict[str, str]:
    """Uppercase PID -> the spelling NetBox stored, so dates join the count row."""
    found: dict[str, str] = {}
    for _month, model, part, _manu, _klass, _count in rows:
        for value in (model, part):
            text = str(value or "").strip()
            if text:
                found.setdefault(text.upper(), text)
    return found


def _date_pids(pid: str, spellings: dict[str, str]) -> list[str]:
    """Publish a date on the inventory spelling, including an optional -K9 twin.

    When neither spelling is in the inventory, keep the original PID.
    """
    chosen = []
    seen = set()
    for form in pid_forms(pid):
        shown = spellings.get(form)
        if shown and shown not in seen:
            chosen.append(shown)
            seen.add(shown)
    if chosen:
        return chosen
    text = str(pid or "").strip()
    return [text] if text else []


def _switch_counts(store, lifecycle, rows) -> object:
    announced = announced_sale_pids(store.eox_rows(), env_bool("CISCO_API_ENABLED"))
    g = gauge(
        "pyops_switch_count_month",
        "Last-seen switch count for this model in the month (YYYY-MM). "
        "class is legacy, new, or other. rule is exact, family, eox, or none.",
        ["month", "model", "part_number", "manufacturer", "class", "rule"],
    )
    for month, model, part, manu, _stored, count in rows:
        klass, rule = lifecycle.match(
            part,
            model,
            announced_eos=has_announced_sale(part, model, announced),
        )
        g.add_metric([month, model, part, manu or "unknown", klass, rule or "none"], count)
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


def _eox(store, lifecycle, rows, extra=None) -> list:
    """YAML dates and API dates in one family. Grafana prefers source=api.

    A trailing -K9 is optional, so a YAML or API PID is also published under the
    spelling NetBox or the WLC collector stored. That keeps each lifecycle table
    on one model row. Wireless YAML dates come from config/wireless_lifecycle.yaml.
    """
    sale, vuln, hw, mig = _eox_families()
    spellings = _inventory_spellings(rows)
    for pid in store.wireless_pids():
        text = str(pid or "").strip()
        if text:
            spellings.setdefault(text.upper(), text)
    for spec in (lifecycle, *(extra or [])):
        for entry in spec.entries():
            dates = {
                "end_of_sale": entry.end_of_sale, "end_of_vuln": entry.end_of_vuln, "end_of_hw": entry.end_of_hw,
            }
            for pid in _date_pids(entry.model, spellings):
                _add_dates(sale, vuln, hw, pid, "yaml", dates)
    for row in store.eox_rows():
        if not any(row.get(key) for key in ("end_of_sale", "end_of_vuln", "end_of_hw", "migration_pid")):
            continue
        for pid in _date_pids(row["pid"], spellings):
            _add_dates(sale, vuln, hw, pid, "api", row)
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
