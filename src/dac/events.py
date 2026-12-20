"""Reading events: flat JSON lines (Security-Datasets, Winlogbeat-like exports), JSON arrays, the `Event`/`System`/`EventData`
shape of an EVTX converted to JSON (SigmaHQ's regression data), and zip or tar.gz archives of any of these. Each event becomes
one flat dictionary; Channel, EventID and Provider_Name are always top-level fields when the source has them.

And the log sources: which channel and event IDs a Sigma `logsource` stands for on Windows.
"""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SYSMON = "Microsoft-Windows-Sysmon/Operational"

# Sigma's Windows categories, as Sysmon logs them (the event IDs of the Sysmon documentation)
CATEGORIES: dict[str, tuple[str, tuple[int, ...]]] = {
    "process_creation": (SYSMON, (1,)),  # and Security 4688, see ALSO
    "file_change": (SYSMON, (2,)),
    "network_connection": (SYSMON, (3,)),
    "sysmon_status": (SYSMON, (4, 16)),
    "process_termination": (SYSMON, (5,)),
    "driver_load": (SYSMON, (6,)),
    "image_load": (SYSMON, (7,)),
    "create_remote_thread": (SYSMON, (8,)),
    "raw_access_thread": (SYSMON, (9,)),
    "process_access": (SYSMON, (10,)),
    "file_event": (SYSMON, (11,)),
    "registry_add": (SYSMON, (12,)),
    "registry_delete": (SYSMON, (12,)),
    "registry_set": (SYSMON, (13,)),
    "registry_rename": (SYSMON, (14,)),
    "registry_event": (SYSMON, (12, 13, 14)),
    "create_stream_hash": (SYSMON, (15,)),
    "pipe_created": (SYSMON, (17, 18)),
    "wmi_event": (SYSMON, (19, 20, 21)),
    "dns_query": (SYSMON, (22,)),
    "file_delete": (SYSMON, (23, 26)),
    "clipboard_capture": (SYSMON, (24,)),
    "process_tampering": (SYSMON, (25,)),
    "file_delete_detected": (SYSMON, (26,)),
    "file_block_executable": (SYSMON, (27,)),
    "file_block_shredding": (SYSMON, (28,)),
    "file_executable_detected": (SYSMON, (29,)),
    "ps_module": ("Microsoft-Windows-PowerShell/Operational", (4103,)),
    "ps_script": ("Microsoft-Windows-PowerShell/Operational", (4104,)),
    "ps_classic_start": ("Windows PowerShell", (400,)),
    "ps_classic_provider_start": ("Windows PowerShell", (600,)),
}
# a category that a second channel logs as well (with the fields renamed by `normalise`)
ALSO: dict[str, tuple[str, tuple[int, ...]]] = {"process_creation": ("Security", (4688,))}
# Security 4688 (process creation) names its fields differently from Sysmon 1; the Sysmon names are added
ALIASES_4688 = {"NewProcessName": "Image", "ParentProcessName": "ParentImage"}

SERVICES: dict[str, str] = {
    "security": "Security",
    "system": "System",
    "application": "Application",
    "sysmon": SYSMON,
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "powershell-classic": "Windows PowerShell",
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational",
    "wmi": "Microsoft-Windows-WMI-Activity/Operational",
    "dns-server": "DNS Server",
    "driver-framework": "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
    "bits-client": "Microsoft-Windows-Bits-Client/Operational",
    "windefend": "Microsoft-Windows-Windows Defender/Operational",
    "firewall-as": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "codeintegrity-operational": "Microsoft-Windows-CodeIntegrity/Operational",
    "ntlm": "Microsoft-Windows-NTLM/Operational",
    "applocker": "Microsoft-Windows-AppLocker/EXE and DLL",
    "terminalservices-localsessionmanager": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
}


@dataclass(frozen=True)
class Source:
    """Where a rule looks: channels (compared without case) and, for each, the event IDs (empty: all of the channel)."""

    parts: tuple[tuple[str, tuple[int, ...]], ...]

    def key(self) -> str:
        return " | ".join(ch + ("#" + ",".join(map(str, ids)) if ids else "") for ch, ids in self.parts)


class UnknownSource(ValueError):
    """A logsource this mapping does not cover (another product, or a Windows category with no Sysmon event)."""


def source_of(logsource: dict[str, str]) -> Source:
    product = logsource.get("product")
    if product != "windows":
        raise UnknownSource(f"product '{product}' is not Windows")
    category, service = logsource.get("category"), logsource.get("service")
    if category:
        if category not in CATEGORIES:
            raise UnknownSource(f"category '{category}' has no Windows mapping here")
        parts = [CATEGORIES[category]]
        if category in ALSO:
            parts.append(ALSO[category])
        return Source(tuple(parts))
    if service:
        if service not in SERVICES:
            raise UnknownSource(f"service '{service}' has no Windows mapping here")
        return Source(((SERVICES[service], ()),))
    raise UnknownSource("the logsource names neither a category nor a service")


def event_id(event: dict[str, Any]) -> int | None:
    try:
        return int(event.get("EventID"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def in_source(event: dict[str, Any], source: Source) -> bool:
    channel = str(event.get("Channel", "")).lower()
    return any(channel == ch.lower() and (not ids or event_id(event) in ids) for ch, ids in source.parts)


def flatten_evtx(doc: dict[str, Any]) -> dict[str, Any]:
    return alias(_flatten(doc))


def _flatten(doc: dict[str, Any]) -> dict[str, Any]:
    """`{"Event": {"System": ..., "EventData": ...}}` (an EVTX record as JSON) as one flat event."""
    ev = doc.get("Event", doc)
    system = ev.get("System") or {}
    out: dict[str, Any] = {}
    provider = system.get("Provider") or {}
    attrs = provider.get("#attributes") if isinstance(provider, dict) else None
    if isinstance(attrs, dict) and "Name" in attrs:
        out["Provider_Name"] = attrs["Name"]
    eid = system.get("EventID")
    if isinstance(eid, dict):
        eid = eid.get("#text", eid.get("Value"))
    if eid is not None:
        out["EventID"] = eid
    for k in ("Channel", "Computer", "Level", "Task", "Opcode", "Keywords", "EventRecordID"):
        if k in system and not isinstance(system[k], dict):
            out[k] = system[k]
    for part in ("EventData", "UserData"):
        data = ev.get(part)
        if isinstance(data, dict):
            for k, v in data.items():
                if k == "#attributes":
                    continue
                if isinstance(v, dict) and part == "UserData":
                    for k2, v2 in v.items():
                        if k2 != "#attributes":
                            out[k2] = v2
                else:
                    out[k] = v
    return out


def normalise(doc: Any) -> dict[str, Any] | None:
    if not isinstance(doc, dict):
        return None
    if "Event" in doc and isinstance(doc["Event"], dict):
        return flatten_evtx(doc)
    out = {str(k): v for k, v in doc.items() if k}
    if "Channel" not in out and "channel" in out:
        out["Channel"] = out["channel"]
    if "Provider_Name" not in out and "SourceName" in out:
        out["Provider_Name"] = out["SourceName"]
    return alias(out)


def alias(event: dict[str, Any]) -> dict[str, Any]:
    """A Security 4688 event gets the Sysmon names of its fields too (Image, ParentImage), as process creation rules use."""
    if str(event.get("Channel", "")).lower() == "security" and event_id(event) == 4688:
        for src, dst in ALIASES_4688.items():
            if src in event and dst not in event:
                event[dst] = event[src]
    return event


def parse_text(text: str) -> Iterator[dict[str, Any]]:
    """JSON lines, or one JSON document (a list of events, or one event)."""
    stripped = text.lstrip()
    if not stripped:
        return
    if stripped[0] == "[" or (stripped[0] == "{" and "\n{" not in stripped.rstrip()):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            doc = None
        if doc is not None:
            for d in doc if isinstance(doc, list) else [doc]:
                e = normalise(d)
                if e is not None:
                    yield e
            return
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            e = normalise(json.loads(line))
        except json.JSONDecodeError:
            continue
        if e is not None:
            yield e


def read_bytes(name: str, data: bytes) -> Iterator[dict[str, Any]]:
    low = name.lower()
    if low.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in sorted(z.infolist(), key=lambda i: i.filename):
                if not info.is_dir():
                    yield from read_bytes(info.filename, z.read(info))
    elif low.endswith((".tar.gz", ".tgz", ".tar")):
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            for m in sorted(t.getmembers(), key=lambda m: m.name):
                f = t.extractfile(m) if m.isfile() else None
                if f is not None:
                    yield from read_bytes(m.name, f.read())
    elif low.endswith((".json", ".jsonl", ".ndjson", ".log")):
        yield from parse_text(data.decode("utf-8", errors="replace"))


def read_path(path: str | Path) -> Iterator[dict[str, Any]]:
    """Every event in a file, or in every readable file under a folder (sorted)."""
    p = Path(path)
    files = [p] if p.is_file() else sorted(f for f in p.rglob("*") if f.is_file())
    for f in files:
        yield from read_bytes(f.name, f.read_bytes())
