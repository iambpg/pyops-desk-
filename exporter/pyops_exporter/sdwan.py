"""SD-WAN link detection and optional pattern labels.

Link rules and pattern names come from config/sdwan_patterns.yaml.
Detected link sets are the result; pattern names are labels applied on an
exact match (or via template_map).
"""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field

log = logging.getLogger(__name__)

# Stable order for the links label. Matches the checkmark columns.
LINK_ORDER = ("bb1", "bb2", "LTE", "BB-VSAT", "VSAT", "MPLS")

_INSTALL_COMPACT = {
    "synchronized": "synchronized",
    "insync": "synchronized",
    "sync": "synchronized",
    "installed": "synchronized",
    "modified": "modified",
    "mod": "modified",
    "outofsync": "out of sync",
    "pending": "pending",
    "neverinstalled": "pending",
    "unknown": "unknown",
}


@dataclass
class Pattern:
    name: str
    model: re.Pattern
    links: frozenset


@dataclass
class SdwanSpec:
    rules: list[tuple[str, list[re.Pattern]]] = field(default_factory=list)
    template_map: list[tuple[re.Pattern, str]] = field(default_factory=list)
    patterns: list[Pattern] = field(default_factory=list)
    # (vendor name, regexes). First match wins. Used by the FortiAnalyzer report.
    vendor_rules: list[tuple[str, list[re.Pattern]]] = field(default_factory=list)


def resolve_patterns_path() -> str:
    """FMG_SDWAN_PATTERNS, else the mounted file, else the copy in the repo."""
    from .config import env_str

    explicit = env_str("FMG_SDWAN_PATTERNS")
    if explicit:
        return explicit
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "config", "sdwan_patterns.yaml"))
    for path in ("/config/sdwan_patterns.yaml", repo, "config/sdwan_patterns.yaml"):
        if os.path.isfile(path):
            return path
    return ""


def load_sdwan_spec(path: str = "") -> SdwanSpec:
    path = path or resolve_patterns_path()
    if not path:
        log.warning("fmg sdwan pattern file not found; link labels will be unclassified")
        return SdwanSpec()
    try:
        import yaml
    except ImportError:
        log.warning("PyYAML is not installed; SD-WAN pattern file %s was not read", path)
        return SdwanSpec()
    try:
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    except (OSError, yaml.YAMLError) as e:
        log.warning("fmg sdwan pattern file %s unreadable: %s", path, e)
        return SdwanSpec()
    if not isinstance(raw, dict):
        log.warning("fmg sdwan pattern file %s is not a mapping", path)
        return SdwanSpec()
    return _parse_spec(raw)


def _parse_spec(raw: dict) -> SdwanSpec:
    spec = SdwanSpec()
    rules = raw.get("link_rules") or {}
    if isinstance(rules, dict):
        for name, pats in rules.items():
            compiled = []
            items = pats if isinstance(pats, list) else [pats]
            for pat in items:
                if not isinstance(pat, str) or not pat.strip():
                    continue
                try:
                    compiled.append(re.compile(pat, re.IGNORECASE))
                except re.error as e:
                    log.warning("fmg sdwan link rule %s %r is not a regex (%s)", name, pat, e)
            if compiled:
                spec.rules.append((str(name), compiled))
    vendors = raw.get("vendor_rules") or {}
    if isinstance(vendors, dict):
        for name, pats in vendors.items():
            compiled = []
            items = pats if isinstance(pats, list) else [pats]
            for pat in items:
                if not isinstance(pat, str) or not pat.strip():
                    continue
                try:
                    compiled.append(re.compile(pat, re.IGNORECASE))
                except re.error as e:
                    log.warning("sdwan vendor rule %s %r is not a regex (%s)", name, pat, e)
            if compiled:
                spec.vendor_rules.append((str(name), compiled))
    tmap = raw.get("template_map") or {}
    if isinstance(tmap, dict):
        for key, name in tmap.items():
            if not isinstance(key, str) or not isinstance(name, str) or not name.strip():
                continue
            try:
                spec.template_map.append((re.compile(key, re.IGNORECASE), name.strip()))
            except re.error as e:
                log.warning("fmg sdwan template_map %r is not a regex (%s)", key, e)
    for item in raw.get("patterns") or []:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        try:
            model = re.compile(str(item.get("model") or ""), re.IGNORECASE)
        except re.error as e:
            log.warning("fmg sdwan pattern %s model is not a regex (%s)", item.get("name"), e)
            continue
        links = item.get("links") or []
        if isinstance(links, str):
            links = [p.strip() for p in links.split(",") if p.strip()]
        spec.patterns.append(Pattern(str(item["name"]), model, frozenset(str(x) for x in links)))
    return spec


def format_links(links: set[str]) -> str:
    ordered = [name for name in LINK_ORDER if name in links]
    extra = sorted(name for name in links if name not in LINK_ORDER)
    return ",".join(ordered + extra)


def _texts(member: dict) -> str:
    parts = []
    for key in ("interface", "zone", "comment"):
        value = member.get(key)
        if isinstance(value, list):
            parts.extend(str(v) for v in value if v is not None)
        elif isinstance(value, dict):
            if value.get("name"):
                parts.append(str(value["name"]))
        elif value is not None and str(value).strip():
            parts.append(str(value))
    return "\n".join(parts)


def vendor_for_text(text: str, spec: SdwanSpec) -> str:
    """First vendor_rules name whose regex matches text, or ""."""
    if not text or not spec.vendor_rules:
        return ""
    for name, patterns in spec.vendor_rules:
        for cre in patterns:
            if cre.search(text):
                return name
    return ""


def link_for_member(member: dict, spec: SdwanSpec) -> str:
    blob = _texts(member)
    if not blob:
        return ""
    for name, patterns in spec.rules:
        for cre in patterns:
            if cre.search(blob):
                return name
    return ""


def links_from_members(members: list, spec: SdwanSpec) -> list[str]:
    found = []
    for member in members:
        if not isinstance(member, dict):
            continue
        link = link_for_member(member, spec)
        if link and link not in found:
            found.append(link)
    return found


def pattern_name(model: str, links: set[str], templates: list[str], spec: SdwanSpec) -> str:
    for tmpl in templates:
        for cre, name in spec.template_map:
            if cre.fullmatch(tmpl.strip()):
                return name
    for pat in spec.patterns:
        if pat.model.search(model or "") and pat.links == links:
            return pat.name
    return "unclassified"


def normalize_install_status(value) -> str:
    """Map a scope-member status to synchronized / modified / out of sync / pending / unknown.

    Returns "" when the field is absent so the caller can derive a status.
    """
    if value is None or value == "":
        return ""
    if isinstance(value, bool):
        return "unknown"
    if isinstance(value, int):
        return {0: "pending", 1: "synchronized", 2: "out of sync", 3: "modified"}.get(value, "unknown")
    text = str(value).strip().lower().replace("_", "").replace("-", "").replace(" ", "")
    if text.isdigit() or (text.startswith("-") and text[1:].isdigit()):
        return normalize_install_status(int(text))
    return _INSTALL_COMPACT.get(text, "unknown")


def resolve_pattern_names_path() -> str:
    """Optional display names for a model plus an exact link set."""
    from .config import env_str

    explicit = env_str("FMG_SDWAN_PATTERN_NAMES")
    if explicit:
        return explicit
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "config", "sdwan_pattern_names.yaml"))
    for path in ("/config/sdwan_pattern_names.yaml", repo, "config/sdwan_pattern_names.yaml"):
        if os.path.isfile(path):
            return path
    return ""


def load_pattern_names(path: str = "") -> list[Pattern]:
    """Names from config/sdwan_pattern_names.yaml. Empty when the file is absent."""
    path = path or resolve_pattern_names_path()
    if not path or not os.path.isfile(path):
        return []
    try:
        import yaml
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    except (OSError, Exception) as e:  # noqa: BLE001
        log.warning("sdwan pattern names %s unreadable: %s", path, e)
        return []
    if not isinstance(raw, dict):
        return []
    names = []
    for item in raw.get("patterns") or []:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        try:
            model = re.compile(str(item.get("model") or ""), re.IGNORECASE)
        except re.error as e:
            log.warning("sdwan pattern name %s model is not a regex (%s)", item.get("name"), e)
            continue
        links = item.get("links") or []
        if isinstance(links, str):
            links = [part.strip() for part in links.split(",") if part.strip()]
        names.append(Pattern(str(item["name"]), model, frozenset(str(x) for x in links)))
    return names


def layout_label(model: str, links: set[str], spec: SdwanSpec, names: list[Pattern]) -> str:
    """Pattern size for the template-layout table.

    The optional names file wins, then a pattern in sdwan_patterns.yaml.
    An unmatched combination is the raw link set (bb1,LTE), not 'unclassified'.
    """
    for pat in names:
        if pat.model.search(model or "") and pat.links == set(links):
            return pat.name
    named = pattern_name(model, set(links), [], spec)
    if named and named != "unclassified":
        return named
    return format_links(set(links)) or "none"


def derive_template_status(conf: str, db: str) -> str:
    """Status when the wanprof scope member has no install/sync field.

    db_status mod means the device DB has changes that are not installed, so
    that wins over conf_status. insync + nomod is synchronized. Anything we
    cannot decide is pending.
    """
    if db == "mod":
        return "modified"
    if conf == "outofsync":
        return "out of sync"
    if conf == "insync" and db == "nomod":
        return "synchronized"
    return "pending"
