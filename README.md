# IPRadar

IPRadar is a simple and enhanced local network scanner written in Python.
It helps you discover devices connected to your local network and display
useful information in a clean and rich table.

> This tool is for educational purposes and authorized network testing only.

---

## Features

- Scan local network for active devices
- Detect IP address, MAC address and hostname
- Guess device type (router, mobile, computer, etc.)
- Guess operating system based on TTL
- Vendor lookup using MAC address
- Beautiful terminal output using Rich
- Export scan results to CSV

---

## Requirements

- Python 3.8+
- Works on Windows, Linux and macOS

---

## Installation

Clone the repository:

```bash
git clone https://github.com/mr-rakyon/IPRadar.git
cd IPRader
python3 -m venv iprader-env
source iprader-env/bin/activate
python3 IPRader.py -h
