"""Discover our interface, address, subnet and default gateway."""

from __future__ import annotations

import ipaddress
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Network:
    iface: str
    address: ipaddress.IPv4Interface
    gateway: ipaddress.IPv4Address
    mac: str

    @property
    def subnet(self) -> ipaddress.IPv4Network:
        return self.address.network

    def describe(self) -> str:
        return (
            f"iface     : {self.iface}\n"
            f"address   : {self.address.ip}/{self.address.network.prefixlen}\n"
            f"network   : {self.subnet.with_prefixlen}\n"
            f"broadcast : {self.subnet.broadcast_address}\n"
            f"gateway   : {self.gateway}\n"
            f"our mac   : {self.mac}"
        )


def _ip_json(*args: str) -> list[dict]:
    proc = subprocess.run(
        ["ip", "-j", *args], capture_output=True, text=True, check=True
    )
    return json.loads(proc.stdout or "[]")


def _default_route() -> tuple[str, str]:
    for route in _ip_json("route", "show", "default"):
        if route.get("gateway") and route.get("dev"):
            return route["dev"], route["gateway"]
    raise RuntimeError("no IPv4 default route - are you actually online?")


def _iface_cidr(iface: str) -> str:
    for link in _ip_json("addr", "show", "dev", iface):
        for info in link.get("addr_info", []):
            if info.get("family") == "inet":
                return f"{info['local']}/{info['prefixlen']}"
    raise RuntimeError(f"no IPv4 address configured on {iface}")


def _mac(iface: str) -> str:
    return Path(f"/sys/class/net/{iface}/address").read_text().strip()


def discover() -> Network:
    iface, gw = _default_route()
    net = Network(
        iface=iface,
        address=ipaddress.IPv4Interface(_iface_cidr(iface)),
        gateway=ipaddress.IPv4Address(gw),
        mac=_mac(iface),
    )
    if net.subnet.prefixlen < 16:
        raise RuntimeError(f"/{net.subnet.prefixlen} is huge - check your netmask")
    if net.gateway not in net.subnet:
        raise RuntimeError(f"gateway {net.gateway} is outside {net.subnet}")
    return net


if __name__ == "__main__":
    print(discover().describe())
