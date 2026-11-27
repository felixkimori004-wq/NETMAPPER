# NetMapper

NetMapper is a Windows-friendly desktop dashboard for discovering devices on your directly connected IPv4 subnet and viewing live packet metadata.

## Features

- Discover responding devices on the active local subnet with ARP.
- Display IP and MAC addresses, hostnames, and vendor information.
- View live packet metadata and protocol counts for DNS, HTTPS, HTTP, SSH, TCP, UDP, and ICMP.
- Filter the packet feed by protocol and export device and packet records to CSV.
- Scan only the directly connected subnet; scans are limited to 4,096 addresses.
- Capture packet metadata only; payload contents are not collected.

Use NetMapper only on networks you own or are authorized to monitor.

## Dashboard

> **Screenshot placeholder:** Save the live dashboard capture shown in the project conversation to `docs/images/netmapper-dashboard.png`, then uncomment the image reference below.

<!-- ![NetMapper live dashboard](docs/images/netmapper-dashboard.png) -->

## Requirements

- Python 3.10 or later.
- Npcap installed on Windows for packet capture and network discovery.
- Administrator privileges for network features on Windows.

Npcap is a system driver and is not included in the packaged executable.

## Set up and run

From PowerShell in the project directory:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

For network discovery and packet capture, run the terminal or app with Administrator privileges. NetMapper displays a startup warning when required permissions are missing.

## Build a standalone Windows executable

```powershell
py -3 -m pip install -r requirements-build.txt
py -3 -m PyInstaller --clean --noconfirm .\NetMapper.spec
```

The one-file, windowed executable is written to `dist\NetMapper.exe`. It bundles the CustomTkinter theme assets and scanner module and requests Administrator privileges through the Windows UAC manifest. Npcap must still be installed separately.
