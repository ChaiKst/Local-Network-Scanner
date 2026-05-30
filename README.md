# Local Network Scanner

This project is a local network mapping and analysis tool featuring a modern graphical user interface. It discovers hosts on a subnet, visualizes the topology, tests latency, lists open TCP ports, and exports the findings to a PDF report.

---

## Core Features

1. **Automatic Network Discovery** :
   - Auto-detects the active network interface and the default subnet range.
   - High-speed multi-threaded network sweeping.
2. **Dual-engine Scanning** :
   - **Scapy Mode** : Uses Layer-2 ARP requests (fast and highly accurate, requires Npcap and Administrator privileges on Windows).
   - **Fallback Mode (Sockets + ARP Cache)** : If Npcap or admin rights are missing, the program launches a concurrent socket sweep (64 threads) to wake up active hosts, then parses the system's local ARP cache table (`arp -a`). _This ensures that the tool is robust and runs on all systems without crashing._
3. **Interactive Topology Mapping** :
   - Visual representation of the network topology in a star/hub-and-spoke layout.
   - Distinct symbols for the Gateway (Router), local host (your PC), and other client devices.
   - Clickable canvas nodes that focus selection and update details instantly.
4. **Built-in Utilities** :
   - **Live Latency Test** : Continuous background-threaded ICMP ping loop.
   - **Common Ports Scanner** : Tests common TCP ports (FTP, SSH, Telnet, HTTP, HTTPS, SMB, RDP...) asynchronously without freezing the GUI.
5. **PDF Report** :
   - Generates a PDF summary detailing discovered machines, their MAC addresses, manufacturers, and detected open TCP ports.

---

## File Structure

- `scanner.py` : Main application code (CustomTkinter GUI, scan threads, ping, ports scanner, and PDF builder).
- `oui_db.py` : Offline MAC prefix (OUI) lookup database containing over a thousand prefix mappings to instantly translate hex MACs to vendors (Apple, Samsung, Intel, Cisco...) without internet dependency.
- `requirements.txt` : Third-party Python dependencies.

---

## Installation and Setup

### Prerequisites

Ensure Python 3.8 or higher is installed.

1. Clone or download files into a local folder.
2. Open a terminal in the folder and install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

---

## Usage

To start the graphical application, run:

```bash
python scanner.py
```

### Quick Start Guide

1. The app automatically detects your subnet range. Click **Start Scan**.
2. Discovered hosts populate the topology map in the center and the sidebar list on the left.
3. Click any node on the map or entry in the list to select it.
4. Use the right-hand panel to start a **live ping test** or **scan open TCP ports**.
5. When finished, click **Export PDF Report** to save a compiled report.
