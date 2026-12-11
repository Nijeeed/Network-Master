"""Persistent state: who is allowed, who is cut off, who is watched."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

Mode = Literal["allow", "block", "watch"]
MODES = ("allow", "block", "watch")

STATE_DIR = Path(
    os.environ.get("NETCUT_STATE_DIR", str(Path.home() / ".local/state/netcut"))
)
STATE_FILE = STATE_DIR / "state.json"


@dataclass
class Entry:
    ip: str
    mac: str
    mode: Mode = "allow"
    vendor: str = ""
    label: str = ""
    first_seen: float = field(default_factory=time.time)
    updated: float = field(default_factory=time.time)

    def touch(self) -> None:
        self.updated = time.time()

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "mac": self.mac,
            "mode": self.mode,
            "vendor": self.vendor,
            "label": self.label,
            "first_seen": self.first_seen,
            "updated": self.updated,
        }

    @classmethod
    def from_dict(cls, raw: dict) -> "Entry":
        mode = str(raw.get("mode", "allow"))
        return cls(
            ip=str(raw["ip"]),
            mac=str(raw["mac"]).lower(),
            mode=mode if mode in MODES else "allow",  # type: ignore[arg-type]
            vendor=str(raw.get("vendor", "")),
            label=str(raw.get("label", "")),
            first_seen=float(raw.get("first_seen", time.time())),
            updated=float(raw.get("updated", time.time())),
        )


@dataclass
class State:
    hosts: dict[str, Entry] = field(default_factory=dict)

    def find(self, token: str) -> Entry | None:
        token = token.strip().lower()
        if token in self.hosts:
            return self.hosts[token]
        for entry in self.hosts.values():
            if entry.mac == token:
                return entry
        return None

    def active(self, mode: Mode | None = None) -> list[Entry]:
        return [
            e
            for e in self.hosts.values()
            if e.mode != "allow" and (mode is None or e.mode == mode)
        ]


def load() -> State:
    if not STATE_FILE.exists():
        return State()
    try:
        raw = json.loads(STATE_FILE.read_text())
    except json.JSONDecodeError:
        backup = STATE_FILE.with_suffix(".json.corrupt")
        STATE_FILE.replace(backup)
        print(f"state was corrupt, moved to {backup} and starting fresh")
        return State()
    state = State()
    for ip, item in (raw.get("hosts") or {}).items():
        try:
            state.hosts[ip] = Entry.from_dict({"ip": ip, **item})
        except (KeyError, TypeError, ValueError):
            continue
    return state


def save(state: State) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        {"version": 1, "hosts": {ip: e.to_dict() for ip, e in state.hosts.items()}},
        indent=2,
        sort_keys=True,
    )
    tmp = STATE_FILE.with_suffix(".json.tmp")
    tmp.write_text(payload)
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATE_FILE)
