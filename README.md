# Advanced Network Sniffer

A Windows-friendly packet metadata monitor built with Python, Scapy, Pandas, Plotly and Streamlit.

## Features

- Capture packets using Scapy
- Show source/destination IP addresses
- Identify TCP, UDP, ICMP and other traffic
- Show source/destination ports and packet sizes
- Display protocol and destination-IP charts
- Export captured metadata to CSV
- Keep the most recent 2,000 packet records in memory

## Requirements

- Windows 10/11
- Python 3.10 or newer
- VS Code (recommended)
- Npcap installed for packet capture on Windows

Install Npcap from the official site: https://npcap.com/#download

During Npcap installation, enable the option to install Npcap in WinPcap API-compatible Mode if the installer offers it. Follow your organization's device policies. Packet capture may require launching VS Code/PowerShell as Administrator.

## Setup

Open PowerShell in this folder:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\setup.ps1
```

## Run

```powershell
.\run.ps1
```

Or, after activating the virtual environment:

```powershell
python -m streamlit run app.py
```

Open the local address printed by Streamlit, usually `http://localhost:8501`.

## Use

1. Choose `Default interface` or a listed network interface.
2. Select **Start capture**.
3. Generate ordinary traffic on your own computer (for example, visit a website).
4. Review packet metadata and charts.
5. Select **Stop capture**.
6. Download the CSV if needed.

## Safety and limitations

- Use only on devices and networks you own or are explicitly authorized to monitor.
- This project displays packet metadata and a short Scapy packet summary. It does not decrypt HTTPS or expose passwords.
- Capturing on Windows requires a working Npcap installation and may require Administrator privileges.
- The dashboard keeps up to 2,000 recent packets in memory. Data is not automatically saved to disk.
- Interface names and capture permissions vary by Windows/Npcap configuration.
