"""NetMapper desktop interface."""

from __future__ import annotations

import ctypes
import csv
import os
import platform
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import customtkinter as ctk
from scapy.error import Scapy_Exception

from scanner import Device, PacketRecord, PacketSniffer, scan_local_subnet


PROTOCOLS = ("All", "DNS", "HTTPS", "HTTP", "SSH", "TCP", "UDP", "ICMP")
MAX_VISIBLE_PACKETS = 300
MAX_EXPORTED_PACKETS = 10_000


def _is_elevated() -> bool:
    system = platform.system()
    if system == "Windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    if system in {"Linux", "Darwin"}:
        return hasattr(os, "geteuid") and os.geteuid() == 0
    return True


def _npcap_available() -> bool:
    if platform.system() != "Windows":
        return True
    windows = os.environ.get("WINDIR", r"C:\Windows")
    candidates = (
        os.path.join(windows, "System32", "Npcap", "wpcap.dll"),
        os.path.join(windows, "System32", "wpcap.dll"),
        os.path.join(windows, "SysWOW64", "Npcap", "wpcap.dll"),
        os.path.join(windows, "SysWOW64", "wpcap.dll"),
    )
    return any(os.path.isfile(path) for path in candidates)


def startup_warnings() -> list[str]:
    warnings: list[str] = []
    if not _is_elevated():
        if platform.system() == "Windows":
            warnings.append("NetMapper is not running as Administrator.")
        else:
            warnings.append("NetMapper is not running as root.")
    if not _npcap_available():
        warnings.append("Npcap was not found. Install Npcap to enable packet capture on Windows.")
    return warnings


class NetMapperApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title("NetMapper")
        self.geometry("1180x780")
        self.minsize(980, 650)

        self._events: queue.Queue[tuple[str, object]] = queue.Queue()
        self._devices: list[Device] = []
        self._packets: list[PacketRecord] = []
        self._visible_packet_ids: list[str] = []
        self._scan_running = False
        self._sniffer = PacketSniffer(
            on_packet=lambda packet: self._events.put(("packet", packet)),
            on_error=lambda error: self._events.put(("sniffer_error", error)),
        )

        self._configure_theme()
        self._build_layout()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(150, self._process_events)

    @staticmethod
    def _configure_theme() -> None:
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

    def _build_layout(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        toolbar = ctk.CTkFrame(self, corner_radius=0)
        toolbar.grid(row=0, column=0, sticky="ew", padx=12, pady=(12, 8))
        toolbar.grid_columnconfigure(4, weight=1)
        ctk.CTkLabel(
            toolbar,
            text="NetMapper",
            font=ctk.CTkFont(size=22, weight="bold"),
        ).grid(row=0, column=0, padx=(14, 22), pady=12)
        self.scan_button = ctk.CTkButton(
            toolbar, text="Scan Network", command=self._start_scan, width=140
        )
        self.scan_button.grid(row=0, column=1, padx=6, pady=10)
        self.sniff_button = ctk.CTkButton(
            toolbar, text="Start Sniffing", command=self._toggle_sniffing, width=140
        )
        self.sniff_button.grid(row=0, column=2, padx=6, pady=10)
        ctk.CTkLabel(toolbar, text="Protocol:").grid(row=0, column=3, padx=(14, 4))
        self.protocol_filter = ctk.CTkOptionMenu(
            toolbar,
            values=list(PROTOCOLS),
            command=lambda _value: self._refresh_packet_table(),
            width=115,
        )
        self.protocol_filter.set("All")
        self.protocol_filter.grid(row=0, column=4, sticky="w", padx=4, pady=10)
        self.export_button = ctk.CTkButton(
            toolbar,
            text="Export CSV",
            command=self._export_csv,
            width=115,
            fg_color="#287a5b",
            hover_color="#21664c",
        )
        self.export_button.grid(row=0, column=5, padx=(10, 14), pady=10)

        content = ctk.CTkFrame(self, fg_color="transparent")
        content.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 12))
        content.grid_columnconfigure(0, weight=1)
        content.grid_columnconfigure(1, minsize=210)
        content.grid_rowconfigure(0, weight=1)

        workspace = ctk.CTkFrame(content)
        workspace.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        workspace.grid_columnconfigure(0, weight=1)
        workspace.grid_rowconfigure(1, weight=2)
        workspace.grid_rowconfigure(3, weight=3)

        ctk.CTkLabel(
            workspace, text="Discovered devices", font=ctk.CTkFont(size=16, weight="bold")
        ).grid(row=0, column=0, sticky="w", padx=12, pady=(10, 5))
        self.device_table = self._make_tree(
            workspace,
            columns=("ip", "mac", "hostname", "vendor"),
            headings=("IP Address", "MAC Address", "Hostname", "Vendor"),
            widths=(145, 165, 205, 200),
        )
        self.device_table.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))

        ctk.CTkLabel(
            workspace, text="Live packet feed", font=ctk.CTkFont(size=16, weight="bold")
        ).grid(row=2, column=0, sticky="w", padx=12, pady=(2, 5))
        self.packet_table = self._make_tree(
            workspace,
            columns=("time", "protocol", "source", "destination", "length"),
            headings=("Time", "Protocol", "Source", "Destination", "Bytes"),
            widths=(85, 95, 170, 170, 70),
        )
        self.packet_table.grid(row=3, column=0, sticky="nsew", padx=10, pady=(0, 10))

        sidebar = ctk.CTkFrame(content, width=210)
        sidebar.grid(row=0, column=1, sticky="nsew")
        sidebar.grid_propagate(False)
        ctk.CTkLabel(
            sidebar, text="Protocol statistics", font=ctk.CTkFont(size=16, weight="bold")
        ).pack(anchor="w", padx=14, pady=(14, 10))
        self.stat_labels: dict[str, ctk.CTkLabel] = {}
        for protocol in ("Total", "DNS", "HTTPS", "HTTP", "SSH", "TCP", "UDP", "ICMP"):
            row = ctk.CTkFrame(sidebar, fg_color="transparent")
            row.pack(fill="x", padx=12, pady=2)
            ctk.CTkLabel(row, text=protocol, anchor="w").pack(side="left")
            label = ctk.CTkLabel(row, text="0", anchor="e")
            label.pack(side="right")
            self.stat_labels[protocol] = label

        ctk.CTkLabel(
            sidebar, text="Status", font=ctk.CTkFont(size=16, weight="bold")
        ).pack(anchor="w", padx=14, pady=(22, 6))
        self.status_label = ctk.CTkLabel(
            sidebar,
            text="Ready. Scan only networks you are authorized to monitor.",
            justify="left",
            wraplength=175,
            anchor="nw",
        )
        self.status_label.pack(fill="x", padx=14, pady=(0, 12))

    @staticmethod
    def _make_tree(
        parent: ctk.CTkFrame,
        columns: tuple[str, ...],
        headings: tuple[str, ...],
        widths: tuple[int, ...],
    ) -> ttk.Treeview:
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "NetMapper.Treeview",
            background="#1c1c1c",
            foreground="#e6e6e6",
            fieldbackground="#1c1c1c",
            rowheight=25,
            borderwidth=0,
        )
        style.configure(
            "NetMapper.Treeview.Heading",
            background="#303030",
            foreground="#f2f2f2",
            relief="flat",
        )
        style.map("NetMapper.Treeview", background=[("selected", "#1f538d")])
        tree = ttk.Treeview(
            parent,
            columns=columns,
            show="headings",
            style="NetMapper.Treeview",
            selectmode="browse",
        )
        for column, heading, width in zip(columns, headings, widths):
            tree.heading(column, text=heading)
            tree.column(column, width=width, minwidth=60, anchor="w", stretch=True)
        scrollbar = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        tree._netmapper_scrollbar = scrollbar  # type: ignore[attr-defined]
        tree.bind("<Configure>", lambda _event: scrollbar.place(
            in_=tree, relx=1.0, rely=0, relheight=1.0, anchor="ne"
        ))
        return tree

    def _start_scan(self) -> None:
        if self._scan_running:
            return
        self._scan_running = True
        self.scan_button.configure(state="disabled", text="Scanning...")
        self.status_label.configure(text="Scanning the active local subnet...")

        def worker() -> None:
            try:
                subnet, devices = scan_local_subnet()
                self._events.put(("scan_result", (subnet, devices)))
            except (RuntimeError, ValueError, OSError, Scapy_Exception) as exc:
                self._events.put(("scan_error", str(exc)))

        threading.Thread(target=worker, name="NetMapperSubnetScan", daemon=True).start()

    def _toggle_sniffing(self) -> None:
        if self._sniffer.is_running:
            self._sniffer.stop()
            self.sniff_button.configure(text="Start Sniffing", fg_color="#1f6aa5")
            self.status_label.configure(text="Stopping packet capture...")
            return
        self._sniffer.start()
        if self._sniffer.is_running:
            self.sniff_button.configure(text="Stop Sniffing", fg_color="#a83232")
            self.status_label.configure(text="Packet capture is running on the active interface.")
            self._update_statistics()

    def _process_events(self) -> None:
        while True:
            try:
                event, payload = self._events.get_nowait()
            except queue.Empty:
                break
            if event == "packet":
                record = payload
                assert isinstance(record, PacketRecord)
                self._packets.append(record)
                if len(self._packets) > MAX_EXPORTED_PACKETS:
                    del self._packets[:-MAX_EXPORTED_PACKETS]
                self._append_packet_row(record)
            elif event == "scan_result":
                subnet, devices = payload
                self._devices = devices
                self._populate_devices()
                self._scan_running = False
                self.scan_button.configure(state="normal", text="Scan Network")
                self.status_label.configure(
                    text=f"Found {len(devices)} device(s) on {subnet}."
                )
            elif event == "scan_error":
                self._scan_running = False
                self.scan_button.configure(state="normal", text="Scan Network")
                self.status_label.configure(text="Network scan failed.")
                messagebox.showerror("Network scan failed", str(payload), parent=self)
            elif event == "sniffer_error":
                self._sniffer.stop()
                self.sniff_button.configure(text="Start Sniffing", fg_color="#1f6aa5")
                self.status_label.configure(text="Packet capture failed.")
                messagebox.showerror("Packet capture failed", str(payload), parent=self)

        if self._sniffer.is_running:
            self._update_statistics()
        elif self.sniff_button.cget("text") == "Stop Sniffing":
            self.sniff_button.configure(text="Start Sniffing", fg_color="#1f6aa5")
        self.after(150, self._process_events)

    def _populate_devices(self) -> None:
        self.device_table.delete(*self.device_table.get_children())
        for device in self._devices:
            self.device_table.insert(
                "", "end",
                values=(device.ip_address, device.mac_address, device.hostname, device.vendor),
            )

    def _append_packet_row(self, record: PacketRecord) -> None:
        if self.protocol_filter.get() not in ("All", record.protocol):
            return
        item = self.packet_table.insert(
            "", 0,
            values=(
                record.timestamp,
                record.protocol,
                record.source,
                record.destination,
                record.length,
            ),
        )
        self._visible_packet_ids.insert(0, item)
        while len(self._visible_packet_ids) > MAX_VISIBLE_PACKETS:
            old_id = self._visible_packet_ids.pop()
            if self.packet_table.exists(old_id):
                self.packet_table.delete(old_id)

    def _refresh_packet_table(self) -> None:
        self.packet_table.delete(*self.packet_table.get_children())
        self._visible_packet_ids.clear()
        selected = self.protocol_filter.get()
        matching = [
            packet for packet in self._packets
            if selected == "All" or packet.protocol == selected
        ]
        for packet in reversed(matching[-MAX_VISIBLE_PACKETS:]):
            self._append_packet_row(packet)

    def _update_statistics(self) -> None:
        counts = self._sniffer.counts
        for protocol, label in self.stat_labels.items():
            label.configure(text=str(counts.get(protocol, 0)))

    def _export_csv(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self,
            title="Export NetMapper data",
            defaultextension=".csv",
            filetypes=(("CSV files", "*.csv"),),
        )
        if not path:
            return
        columns = (
            "Record Type", "Timestamp", "IP Address", "MAC Address", "Hostname",
            "Vendor", "Source", "Destination", "Protocol", "Length", "Summary",
        )
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as file:
                writer = csv.DictWriter(file, fieldnames=columns)
                writer.writeheader()
                for device in self._devices:
                    writer.writerow({
                        "Record Type": "Device",
                        "IP Address": device.ip_address,
                        "MAC Address": device.mac_address,
                        "Hostname": device.hostname,
                        "Vendor": device.vendor,
                    })
                for packet in self._packets:
                    writer.writerow({
                        "Record Type": "Packet",
                        "Timestamp": packet.timestamp,
                        "Source": packet.source,
                        "Destination": packet.destination,
                        "Protocol": packet.protocol,
                        "Length": packet.length,
                        "Summary": packet.summary,
                    })
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc), parent=self)
            return
        self.status_label.configure(text=f"Exported data to {path}")

    def _on_close(self) -> None:
        self._sniffer.stop()
        self.destroy()


def main() -> None:
    ctk.set_appearance_mode("dark")
    app = NetMapperApp()
    warnings = startup_warnings()
    if warnings:
        messagebox.showwarning(
            "NetMapper startup warning",
            "\n\n".join(warnings)
            + "\n\nSome network features may not work until the required permissions "
            "and capture driver are available.",
            parent=app,
        )
    app.mainloop()


if __name__ == "__main__":
    main()
