"""Local network discovery and metadata-only packet monitoring for NetMapper."""

from __future__ import annotations

import ipaddress
import socket
import threading
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Callable

from scapy.config import conf
from scapy.error import Scapy_Exception
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet
from scapy.sendrecv import sniff, srp


@dataclass(frozen=True)
class Device:
    ip_address: str
    mac_address: str
    hostname: str
    vendor: str


@dataclass(frozen=True)
class PacketRecord:
    timestamp: str
    source: str
    destination: str
    protocol: str
    length: int
    summary: str


def _active_ipv4_network() -> tuple[str, ipaddress.IPv4Network]:
    """Return the default-route interface and its directly connected IPv4 subnet."""
    iface, source, _gateway = conf.route.route("0.0.0.0")
    source_ip = ipaddress.IPv4Address(source)

    for network_address, netmask, _gw, route_iface, route_source, _metric in conf.route.routes:
        if route_iface != iface or route_source != source or not netmask:
            continue
        mask_address = ipaddress.IPv4Address(int(netmask))
        network = ipaddress.IPv4Network(
            (int(network_address), str(mask_address)),
            strict=False,
        )
        if source_ip in network and network.prefixlen < 32:
            return str(iface), network

    raise RuntimeError("Could not determine the connected IPv4 subnet for the default interface.")


def _lookup_vendor(mac_address: str) -> str:
    manufdb = getattr(conf, "manufdb", None)
    if manufdb is None:
        return "Unknown"
    try:
        vendor = manufdb._get_manuf(mac_address)
    except (AttributeError, KeyError, ValueError):
        return "Unknown"
    return str(vendor) if vendor else "Unknown"


def _lookup_hostname(ip_address: str) -> str:
    try:
        return socket.gethostbyaddr(ip_address)[0]
    except (socket.herror, socket.gaierror, TimeoutError):
        return "Unknown"


def scan_local_subnet(timeout: float = 2.0) -> tuple[str, list[Device]]:
    """Discover responding hosts on the directly connected default-route subnet."""
    iface, network = _active_ipv4_network()
    if network.num_addresses > 4096:
        raise ValueError(
            f"The detected subnet {network} has too many addresses to scan safely "
            "(maximum: 4096)."
        )

    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
    answered, _unanswered = srp(
        request,
        timeout=timeout,
        verbose=False,
        iface=iface,
        retry=1,
    )

    devices: list[Device] = []
    for _sent, received in answered:
        ip_address = received[ARP].psrc
        mac_address = received[ARP].hwsrc.lower()
        devices.append(
            Device(
                ip_address=ip_address,
                mac_address=mac_address,
                hostname=_lookup_hostname(ip_address),
                vendor=_lookup_vendor(mac_address),
            )
        )

    devices.sort(key=lambda device: ipaddress.IPv4Address(device.ip_address))
    return str(network), devices


def _classify_packet(packet: Packet) -> tuple[str, str, str, int] | None:
    if IP in packet:
        layer = packet[IP]
        source, destination = layer.src, layer.dst
    elif IPv6 in packet:
        layer = packet[IPv6]
        source, destination = layer.src, layer.dst
    else:
        return None

    if TCP in packet:
        transport = packet[TCP]
        ports = {int(transport.sport), int(transport.dport)}
        if 53 in ports:
            protocol = "DNS"
        elif ports.intersection({443, 8443}):
            protocol = "HTTPS"
        elif ports.intersection({80, 8080}):
            protocol = "HTTP"
        elif 22 in ports:
            protocol = "SSH"
        else:
            protocol = "TCP"
    elif UDP in packet:
        transport = packet[UDP]
        protocol = "DNS" if 53 in (int(transport.sport), int(transport.dport)) else "UDP"
    elif ICMP in packet:
        protocol = "ICMP"
    else:
        return None

    length = len(packet)
    return source, destination, protocol, length


class PacketSniffer:
    """Runs Scapy capture on a daemon thread and reports packet metadata."""

    def __init__(
        self,
        on_packet: Callable[[PacketRecord], None],
        on_error: Callable[[str], None],
    ) -> None:
        self._on_packet = on_packet
        self._on_error = on_error
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._counts: Counter[str] = Counter()
        self._counts_lock = threading.Lock()
        self._iface: str | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def counts(self) -> dict[str, int]:
        with self._counts_lock:
            return dict(self._counts)

    def start(self) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        self._counts.clear()
        try:
            self._iface, _network = _active_ipv4_network()
        except (RuntimeError, ValueError, OSError, Scapy_Exception) as exc:
            self._on_error(str(exc))
            return

        self._thread = threading.Thread(
            target=self._capture,
            name="NetMapperPacketSniffer",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _capture(self) -> None:
        try:
            while not self._stop_event.is_set():
                sniff(
                    iface=self._iface,
                    prn=self._handle_packet,
                    store=False,
                    timeout=1,
                )
        except (RuntimeError, ValueError, OSError, Scapy_Exception) as exc:
            if not self._stop_event.is_set():
                self._on_error(str(exc))

    def _handle_packet(self, packet: Packet) -> None:
        result = _classify_packet(packet)
        if result is None:
            return
        source, destination, protocol, length = result
        record = PacketRecord(
            timestamp=datetime.now().strftime("%H:%M:%S"),
            source=source,
            destination=destination,
            protocol=protocol,
            length=length,
            summary=f"{protocol} traffic from {source} to {destination}",
        )
        with self._counts_lock:
            self._counts[protocol] += 1
            self._counts["Total"] += 1
        self._on_packet(record)
