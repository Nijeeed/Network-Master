"""Command line entry point."""

from __future__ import annotations

import argparse
import ipaddress
import subprocess
import sys
from pathlib import Path

from scapy.all import ARP, Ether, sendp

from . import __version__, config
from .config import Entry
from .ctl import Runner, human, restore
from .netinfo import Network, discover
from .scan import Host, arp_scan, require_root, resolve_mac, vendor


def _state() -> config.State:
    return config.load()


def _resolve(state: config.State, net: Network, token: str) -> Entry:
    """Accept an IP or a MAC, creating an entry if we have to look it up."""
    token = token.strip().lower()
    entry = state.find(token)
    if entry:
        return entry
    try:
        ip = str(ipaddress.IPv4Address(token))
    except ValueError:
        sys.exit(f"no managed host matches {token}")
    mac = resolve_mac(ipaddress.IPv4Address(ip), net.iface)
    if mac is None:
        sys.exit(f"no ARP reply from {ip} - is it awake and on this subnet?")
    entry = Entry(ip=ip, mac=mac, vendor=vendor(mac))
    state.hosts[ip] = entry
    return entry


def cmd_discover(_: argparse.Namespace) -> None:
    print(discover().describe())


def cmd_scan(_: argparse.Namespace) -> None:
    require_root()
    net = discover()
    state = _state()
    print(f"scanning {net.subnet} on {net.iface}\n")
    hosts = arp_scan(net)
    new = 0
    for host in hosts:
        if host.ip == net.gateway:
            continue
        known = state.find(str(host.ip)) or state.find(host.mac)
        if known:
            known.vendor = host.vendor or known.vendor
            continue
        state.hosts[str(host.ip)] = Entry(ip=str(host.ip), mac=host.mac, vendor=host.vendor)
        new += 1
    config.save(state)
    for host in hosts:
        print(host.describe(net.gateway))
    print(f"\n{len(hosts)} host(s), {new} new, saved to {config.STATE_FILE}")


def _set_mode(args: argparse.Namespace, mode: str) -> None:
    require_root()
    net = discover()
    state = _state()
    entry = _resolve(state, net, args.target)
    if entry.ip == str(net.gateway):
        sys.exit("that is the gateway itself")
    entry.mode = mode  # type: ignore[assignment]
    entry.touch()
    config.save(state)
    if mode == "allow":
        gw_mac = resolve_mac(net.gateway, net.iface)
        if gw_mac:
            restore(net, entry, gw_mac)
    print(f"{entry.ip} ({entry.mac}) -> {mode}")


def cmd_status(_: argparse.Namespace) -> None:
    state = _state()
    if not state.hosts:
        print("no hosts yet - run 'netcut scan'")
        return
    for entry in sorted(state.hosts.values(), key=lambda e: ipaddress.IPv4Address(e.ip)):
        mark = {"allow": " ", "block": "x", "watch": "~"}[entry.mode]
        print(f"[{mark}] {entry.ip:15} {entry.mac}  {entry.label or entry.vendor or '-'}")


def cmd_restore(args: argparse.Namespace) -> None:
    require_root()
    net = discover()
    state = _state()
    gw_mac = resolve_mac(net.gateway, net.iface)
    if not gw_mac:
        sys.exit("cannot resolve gateway")
    targets = state.active() if args.target in (None, "all") else [_resolve(state, net, args.target)]
    for entry in targets:
        restore(net, entry, gw_mac)
        entry.mode = "allow"
        entry.touch()
        print(f"restored {entry.ip}")
    config.save(state)


def cmd_run(args: argparse.Namespace) -> None:
    require_root()
    net = discover()
    dump = Path(args.dump) if args.dump else None
    Runner(net, dump).run()


def cmd_doctor(_: argparse.Namespace) -> None:
    from .forward import rp_filter

    problems = 0
    print(f"netcut {__version__}")
    try:
        net = discover()
        print(f"  interface : {net.iface} ({net.address.ip})")
        print(f"  gateway   : {net.gateway} ({net.mac})")
    except Exception as exc:
        print(f"  discovery : FAILED - {exc}")
        problems += 1
    rp = rp_filter()
    print(f"  rp_filter : {rp}{' (relaxed)' if rp == 2 else ' (fine for same-subnet)'}")
    try:
        sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst="0.0.0.0"), verbose=False)
        print("  send test : ok")
    except OSError as exc:
        print(f"  send test : FAILED - {exc}")
        problems += 1
    try:
        rules = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True).stdout
        if "evpn" in rules:
            print("  vpn chains: present - kill-switch rules may eat our frames")
            print("              stop the VPN daemon, not just the GUI")
            problems += 1
    except FileNotFoundError:
        pass
    print(f"\n{problems} problem(s)" if problems else "\nlooks fine")
    sys.exit(1 if problems else 0)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netcut", description="home network access control")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    for name, fn, text in (
        ("discover", cmd_discover, "show our interface, subnet and gateway"),
        ("scan", cmd_scan, "ARP sweep the subnet and record hosts"),
        ("status", cmd_status, "list managed hosts"),
        ("doctor", cmd_doctor, "check the environment"),
    ):
        sub.add_parser(name, help=text).set_defaults(func=fn)

    for name, mode, text in (
        ("allow", "allow", "let a host back on"),
        ("block", "block", "cut a host off completely"),
        ("watch", "watch", "let a host work but forward and count its traffic"),
    ):
        p = sub.add_parser(name, help=text)
        p.add_argument("target", help="IP or MAC")
        p.set_defaults(func=lambda a, m=mode: _set_mode(a, m))

    p = sub.add_parser("deny", help="alias for block")
    p.add_argument("target")
    p.set_defaults(func=lambda a: _set_mode(a, "block"))

    p = sub.add_parser("restore", help="heal ARP caches")
    p.add_argument("target", nargs="?", default="all")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("run", help="enforce the saved state until Ctrl-C")
    p.add_argument("--dump", metavar="DIR", help="write captured traffic to DIR")
    p.set_defaults(func=cmd_run)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    try:
        args.func(args)
    except RuntimeError as exc:
        sys.exit(str(exc))
