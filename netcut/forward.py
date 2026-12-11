"""Turn ip_forward on and off safely, and report rp_filter."""

from __future__ import annotations

from pathlib import Path

SYSCTL = Path("/proc/sys/net/ipv4/ip_forward")
RP_FILTER = Path("/proc/sys/net/ipv4/conf/all/rp_filter")


def _read(path: Path) -> str:
    return path.read_text().strip()


def _write(path: Path, value: str) -> None:
    path.write_text(value + "\n")


class Forwarding:
    """Remembers what ip_forward was before us, so we can put it back."""

    def __init__(self) -> None:
        self.original: str | None = None

    @property
    def enabled(self) -> bool:
        return _read(SYSCTL) == "1"

    def enable(self) -> None:
        if self.original is None:
            self.original = _read(SYSCTL)
        if not self.enabled:
            _write(SYSCTL, "1")
            print("ip_forward: on")

    def disable(self) -> None:
        if self.original is not None and self.original != "1":
            _write(SYSCTL, self.original)
            print("ip_forward: restored")


def rp_filter() -> int:
    return int(_read(RP_FILTER))


def relax_rp_filter() -> None:
    _write(RP_FILTER, "2")

