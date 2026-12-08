"""Active ARP scan of the local subnet."""

from __future__ import annotations

import ipaddress
import os
import sys
from dataclasses import dataclass

from scapy.all import ARP, Ether, conf, srp

from .netinfo import Network, discover


@dataclass(frozen=True)
class Host:
    ip: ipaddress.IPv4Address
    mac: str
    vendor: str

    def describe(self, gateway: ipaddress.IPv4Address) -> str:
        tag = "   <- gateway" if self.ip == gateway else ""
        return f"{str(self.ip):15} {self.mac}  {self.vendor}{tag}"


def require_root() -> None:
    if os.geteuid() != 0:
        sys.exit("raw sockets need root: sudo .venv/bin/python -m netcut.scan")


def vendor(mac: str) -> str:
    if int(mac.split(":")[0], 16) & 0x02:
        return "randomized"
    try:
        name = conf.manufdb._get_manuf(mac)
    except Exception:
        return "unknown"
    return "unknown" if name.upper() == mac.upper() else name

def arp_request(target: str) -> Ether:
    return Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target)


def arp_scan(net: Network, timeout: float = 2.0) -> list[Host]:
    answered, _ = srp(
        arp_request(str(net.subnet)), iface=net.iface, timeout=timeout, verbose=False
    )
    seen: dict[str, Host] = {}
    for _, reply in answered:
        mac = reply[ARP].hwsrc
        ip = ipaddress.IPv4Address(reply[ARP].psrc)
        if ip == net.address.ip:
            continue
        seen[mac] = Host(ip=ip, mac=mac, vendor=vendor(mac))
    return sorted(seen.values(), key=lambda host: host.ip)

def resolve_mac(ip: ipaddress.IPv4Address, iface: str, timeout: float = 2.0) -> str | None:
    answered, _ = srp(arp_request(str(ip)), iface=iface, timeout=timeout, verbose=False)
    for _, reply in answered:
        return reply[ARP].hwsrc
    return None
if __name__ == "__main__":
    require_root()
    net = discover()
    print(f"scanning {net.subnet} on {net.iface}\n")
    hosts = arp_scan(net)
    for host in hosts:
        print(host.describe(net.gateway))
    print(f"\n{len(hosts)} host(s)")
