import sys
import os
import time
import socket
import re
import math
import platform
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
import tkinter as tk
from tkinter import messagebox, filedialog
import customtkinter as ctk

from oui_db import lookup_mac

# Global UI Theme Settings
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# Clean, sober dark theme colors
BG_MAIN = "#121212"        
BG_PANEL = "#1c1c1c"       
BORDER_COLOR = "#2a2a2a"   
COLOR_BLUE = "#3b82f6"     
COLOR_GREEN = "#10b981"    
COLOR_GRAY = "#64748b"     
TEXT_LIGHT = "#f3f4f6"     
TEXT_MUTED = "#9ca3af"     

class NetworkScannerApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        # Configure window properties
        self.title("Computer Science Project - Local Network Scanner")
        self.geometry("1200x800")
        self.minsize(1000, 700)
        self.configure(fg_color=BG_MAIN)
        
        # Internal state variables
        self.discovered_hosts = []      
        self.selected_host_ip = None     
        self.scanning_in_progress = False
        self.scan_start_time = 0
        self.scapy_worked = False        
        self.canvas_nodes = {}           
        self.ping_thread_active = False
        
        # Auto-detect local network range
        self.detected_subnet = self.get_default_subnet()
        
        # Create UI components
        self.create_interface()
        
        # Set default state
        self.update_status("Ready", is_active=False)
        self.subnet_entry.insert(0, self.detected_subnet)

    def get_local_ip(self):
        """Finds active local IP address by opening a temporary UDP socket."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
        except Exception:
            ip = "127.0.0.1"
        finally:
            s.close()
        return ip

    def get_default_subnet(self):
        """Generates standard /24 CIDR subnet based on local IP."""
        ip = self.get_local_ip()
        if ip.startswith("127.") or ip == "0.0.0.0":
            return "192.168.1.0/24"
        parts = ip.split(".")
        parts[-1] = "0"
        return ".".join(parts) + "/24"

    def create_interface(self):
        """Sets up the 3-column layout grid with stable column widths."""
        self.grid_columnconfigure(0, weight=0, minsize=290)  
        self.grid_columnconfigure(1, weight=1)              
        self.grid_columnconfigure(2, weight=0, minsize=330)  
        self.grid_rowconfigure(1, weight=1)

        # HEADER PANEL
        self.header_frame = ctk.CTkFrame(self, height=60, fg_color=BG_PANEL, border_color=BORDER_COLOR, border_width=1, corner_radius=0)
        self.header_frame.grid(row=0, column=0, columnspan=3, sticky="ew", padx=0, pady=0)
        self.header_frame.grid_columnconfigure(0, weight=1)
        self.header_frame.grid_columnconfigure(1, weight=1)
        
        header_title = ctk.CTkLabel(
            self.header_frame, 
            text="Local Network Scanner", 
            font=ctk.CTkFont(family="Arial", size=16, weight="bold"),
            text_color=TEXT_LIGHT
        )
        header_title.grid(row=0, column=0, sticky="w", padx=20, pady=10)
        
        self.status_container = ctk.CTkFrame(self.header_frame, fg_color="transparent")
        self.status_container.grid(row=0, column=1, sticky="e", padx=20, pady=10)
        
        self.status_dot = tk.Canvas(self.status_container, width=10, height=10, bg=BG_PANEL, highlightthickness=0)
        self.status_dot.pack(side="left", padx=(0, 8))
        self.status_dot_id = self.status_dot.create_oval(1, 1, 9, 9, fill="#10b981", outline="")
        
        self.status_label = ctk.CTkLabel(
            self.status_container, 
            text="Ready", 
            font=ctk.CTkFont(size=12),
            text_color=TEXT_MUTED
        )
        self.status_label.pack(side="left")

        # LEFT PANEL: CONFIGURATION & DEVICE LIST
        self.left_frame = ctk.CTkFrame(self, fg_color=BG_PANEL, border_color=BORDER_COLOR, border_width=1, corner_radius=8)
        self.left_frame.grid(row=1, column=0, sticky="nsew", padx=(15, 8), pady=15)
        self.left_frame.grid_columnconfigure(0, weight=1)
        self.left_frame.grid_rowconfigure(2, weight=1)
        
        # Scan Configuration Card
        self.config_card = ctk.CTkFrame(self.left_frame, fg_color="transparent")
        self.config_card.grid(row=0, column=0, sticky="ew", padx=15, pady=15)
        
        self.subnet_lbl = ctk.CTkLabel(self.config_card, text="Network Address (CIDR):", font=ctk.CTkFont(size=12, weight="bold"), text_color=TEXT_LIGHT)
        self.subnet_lbl.pack(anchor="w", pady=(0, 4))
        
        self.subnet_entry = ctk.CTkEntry(
            self.config_card, 
            placeholder_text="192.168.1.0/24", 
            font=ctk.CTkFont(family="Consolas", size=12),
            fg_color=BG_MAIN, 
            border_color=BORDER_COLOR,
            text_color=COLOR_BLUE
        )
        self.subnet_entry.pack(fill="x", pady=(0, 10))
        
        self.scan_btn = ctk.CTkButton(
            self.config_card, 
            text="Start Scan", 
            command=self.start_scan_thread,
            font=ctk.CTkFont(weight="bold"),
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            text_color="#ffffff",
            corner_radius=4
        )
        self.scan_btn.pack(fill="x")
        
        self.progress_bar = ctk.CTkProgressBar(self.config_card, height=4, progress_color=COLOR_BLUE, fg_color=BORDER_COLOR)
        self.progress_bar.pack(fill="x", pady=(10, 0))
        self.progress_bar.set(0)
        
        # Local Host IP Display
        self.local_card = ctk.CTkFrame(self.left_frame, fg_color=BG_MAIN, border_color=BORDER_COLOR, border_width=1, corner_radius=4)
        self.local_card.grid(row=1, column=0, sticky="ew", padx=15, pady=10)
        
        self.local_ip_lbl = ctk.CTkLabel(self.local_card, text=f"Your IP: {self.get_local_ip()}", font=ctk.CTkFont(size=11), text_color=TEXT_LIGHT)
        self.local_ip_lbl.pack(anchor="w", padx=10, pady=8)

        # Hosts List Header
        self.hosts_lbl = ctk.CTkLabel(self.left_frame, text="Connected Devices (0)", font=ctk.CTkFont(size=12, weight="bold"), text_color=TEXT_LIGHT)
        self.hosts_lbl.grid(row=2, column=0, sticky="w", padx=15, pady=(10, 4))
        
        # Scrollable Devices List
        self.hosts_list_frame = ctk.CTkScrollableFrame(self.left_frame, fg_color=BG_MAIN, border_color=BORDER_COLOR, border_width=1, corner_radius=4)
        self.hosts_list_frame.grid(row=3, column=0, sticky="nsew", padx=15, pady=(0, 15))
        self.hosts_list_frame.grid_columnconfigure(0, weight=1)

        # CENTER PANEL: TOPOLOGY VISUALIZER
        self.center_frame = ctk.CTkFrame(self, fg_color=BG_PANEL, border_color=BORDER_COLOR, border_width=1, corner_radius=8)
        self.center_frame.grid(row=1, column=1, sticky="nsew", padx=8, pady=15)
        self.center_frame.grid_columnconfigure(0, weight=1)
        self.center_frame.grid_rowconfigure(1, weight=1)
        
        self.canvas_lbl = ctk.CTkLabel(
            self.center_frame, 
            text="Network Topology", 
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=TEXT_LIGHT
        )
        self.canvas_lbl.grid(row=0, column=0, sticky="w", padx=15, pady=(15, 5))
        
        # Topology Canvas
        self.canvas = tk.Canvas(self.center_frame, bg=BG_MAIN, highlightthickness=0)
        self.canvas.grid(row=1, column=0, sticky="nsew", padx=15, pady=(0, 15))
        self.canvas.bind("<Configure>", self.draw_network_map)
        
        # Legend Frame
        self.legend_frame = ctk.CTkFrame(self.center_frame, fg_color="transparent")
        self.legend_frame.grid(row=2, column=0, sticky="ew", padx=15, pady=(0, 15))
        self.create_legend()

        # RIGHT PANEL: DEVICE DETAILS & UTILITIES
        self.right_frame = ctk.CTkFrame(self, fg_color=BG_PANEL, border_color=BORDER_COLOR, border_width=1, corner_radius=8)
        self.right_frame.grid(row=1, column=2, sticky="nsew", padx=(8, 15), pady=15)
        self.right_frame.grid_columnconfigure(0, weight=1)
        self.right_frame.grid_rowconfigure(2, weight=1)
        
        self.details_lbl = ctk.CTkLabel(self.right_frame, text="Device Details", font=ctk.CTkFont(size=12, weight="bold"), text_color=TEXT_LIGHT)
        self.details_lbl.grid(row=0, column=0, sticky="w", padx=15, pady=(15, 8))
        
        # Information Card
        self.info_card = ctk.CTkFrame(self.right_frame, fg_color=BG_MAIN, border_color=BORDER_COLOR, border_width=1, corner_radius=4)
        self.info_card.grid(row=1, column=0, sticky="ew", padx=15, pady=(0, 10))
        
        self.info_labels = {}
        fields = [("IP", "No selection"), ("MAC", "-"), ("Vendor", "-")]
        for idx, (label_name, default_text) in enumerate(fields):
            row = ctk.CTkFrame(self.info_card, fg_color="transparent")
            row.pack(fill="x", padx=10, pady=4)
            
            flabel = ctk.CTkLabel(row, text=label_name + ":", font=ctk.CTkFont(size=11, weight="bold"), text_color=TEXT_MUTED, width=90, anchor="w")
            flabel.pack(side="left")
            
            vlabel = ctk.CTkLabel(row, text=default_text, font=ctk.CTkFont(family="Consolas", size=12), text_color=TEXT_LIGHT, anchor="w", width=180, wraplength=180, justify="left")
            vlabel.pack(side="left", fill="x", expand=True)
            self.info_labels[label_name] = vlabel
            
        # Latency Tester Card
        self.ping_card = ctk.CTkFrame(self.right_frame, fg_color=BG_MAIN, border_color=BORDER_COLOR, border_width=1, corner_radius=4)
        self.ping_card.grid(row=2, column=0, sticky="ew", padx=15, pady=5)
        self.ping_card.grid_columnconfigure(0, weight=1)
        
        ping_title = ctk.CTkLabel(self.ping_card, text="Latency Test (Ping)", font=ctk.CTkFont(size=11, weight="bold"), text_color=TEXT_MUTED)
        ping_title.grid(row=0, column=0, sticky="w", padx=10, pady=(6, 2))
        
        self.ping_btn = ctk.CTkButton(
            self.ping_card, 
            text="Start Ping", 
            command=self.toggle_ping,
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color="#10b981", 
            hover_color="#059669",
            state="disabled",
            height=26,
            corner_radius=4
        )
        self.ping_btn.grid(row=1, column=0, sticky="ew", padx=10, pady=5)
        
        self.ping_status_lbl = ctk.CTkLabel(self.ping_card, text="Inactive", font=ctk.CTkFont(family="Consolas", size=11), text_color=TEXT_MUTED, wraplength=200, justify="left")
        self.ping_status_lbl.grid(row=2, column=0, sticky="w", padx=10, pady=(2, 6))

        # Port Scanner Card
        self.ports_card = ctk.CTkFrame(self.right_frame, fg_color=BG_MAIN, border_color=BORDER_COLOR, border_width=1, corner_radius=4)
        self.ports_card.grid(row=3, column=0, sticky="nsew", padx=15, pady=5)
        self.ports_card.grid_rowconfigure(2, weight=1)
        self.ports_card.grid_columnconfigure(0, weight=1)
        
        ports_title = ctk.CTkLabel(self.ports_card, text="Open Ports (TCP)", font=ctk.CTkFont(size=11, weight="bold"), text_color=TEXT_MUTED)
        ports_title.grid(row=0, column=0, sticky="w", padx=10, pady=(6, 2))
        
        self.port_btn = ctk.CTkButton(
            self.ports_card, 
            text="Scan Ports", 
            command=self.start_port_scan_thread,
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color="#6b7280",
            hover_color="#4b5563",
            state="disabled",
            height=26,
            corner_radius=4
        )
        self.port_btn.grid(row=1, column=0, sticky="ew", padx=10, pady=5)
        
        self.ports_box = ctk.CTkTextbox(
            self.ports_card, 
            fg_color=BG_MAIN, 
            border_color=BORDER_COLOR, 
            border_width=0, 
            font=ctk.CTkFont(family="Consolas", size=11), 
            text_color=COLOR_BLUE,
            height=90
        )
        self.ports_box.grid(row=2, column=0, sticky="nsew", padx=10, pady=(0, 8))
        self.ports_box.insert("0.0", "No scan performed.")
        self.ports_box.configure(state="disabled")
        
        # Export PDF button
        self.pdf_btn = ctk.CTkButton(
            self.right_frame, 
            text="Export PDF Report", 
            command=self.export_pdf_report,
            font=ctk.CTkFont(weight="bold"),
            fg_color="#475569", 
            hover_color="#334155",
            state="disabled",
            corner_radius=4
        )
        self.pdf_btn.grid(row=4, column=0, sticky="ew", padx=15, pady=(10, 15))

    def create_legend(self):
        """Adds map key legend below canvas."""
        types = [(COLOR_GREEN, "Gateway (Router)"), (COLOR_BLUE, "Your PC (Host)"), (COLOR_GRAY, "Other Device")]
        for color, label in types:
            frame = ctk.CTkFrame(self.legend_frame, fg_color="transparent")
            frame.pack(side="left", padx=8)
            
            dot = tk.Canvas(frame, width=10, height=10, bg=BG_PANEL, highlightthickness=0)
            dot.pack(side="left", padx=(0, 4))
            dot.create_oval(1, 1, 9, 9, fill=color, outline="")
            
            lbl = ctk.CTkLabel(frame, text=label, font=ctk.CTkFont(size=10), text_color=TEXT_MUTED)
            lbl.pack(side="left")

    def update_status(self, text, is_active=False):
        """Updates header status indicator dot and string."""
        self.status_label.configure(text=text)
        if is_active:
            self.status_dot.itemconfig(self.status_dot_id, fill="#eab308")  
            self.status_label.configure(text_color="#eab308")
        else:
            self.status_dot.itemconfig(self.status_dot_id, fill="#10b981")  
            self.status_label.configure(text_color=TEXT_MUTED)

    # NETWORK DISCOVERY ENGINE
    def start_scan_thread(self):
        """Runs the network discovery sweep in a background thread."""
        if self.scanning_in_progress:
            return
            
        cidr = self.subnet_entry.get().strip()
        if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$", cidr):
            messagebox.showerror("Invalid Input", "Please enter a valid CIDR network range (e.g. 192.168.1.0/24)")
            return
            
        self.scanning_in_progress = True
        self.scan_start_time = time.time()
        self.scan_btn.configure(state="disabled", text="Scanning...")
        self.pdf_btn.configure(state="disabled")
        self.update_status("Scanning network...", is_active=True)
        self.progress_bar.set(0)
        
        self.canvas_nodes.clear()
        for w in self.hosts_list_frame.winfo_children():
            w.destroy()
            
        t = threading.Thread(target=self.run_network_scan, args=(cidr,), daemon=True)
        t.start()

    def run_network_scan(self, cidr):
        """Main scanner thread trying Scapy first, falling back to sockets if Npcap is missing."""
        hosts = []
        scapy_success = False
        
        # Try Scapy layer 2 raw sockets (requires Npcap + admin)
        try:
            from scapy.all import ARP, Ether, srp
            ans, unans = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=cidr), timeout=2.0, verbose=False)
            scapy_success = True
            for snd, rcv in ans:
                hosts.append({
                    'ip': rcv.psrc,
                    'mac': rcv.hwsrc.upper(),
                    'vendor': lookup_mac(rcv.hwsrc),
                    'status': 'Online',
                    'ports': []
                })
        except Exception as e:
            print(f"Scapy ARP scan failed: {e}. Switching to threaded socket fallback.")
            scapy_success = False

        self.scapy_worked = scapy_success

        # Standard fallback engine: ping sweep + parse native OS ARP cache
        if not scapy_success:
            hosts = self.run_fallback_discovery(cidr)

        self.discovered_hosts = self.clean_hosts_list(hosts)
        self.after(0, self.finish_network_scan)

    def run_fallback_discovery(self, cidr):
        """Sweeps IPs concurrently to populate OS ARP table, then parses 'arp -a'."""
        active_ips = []
        import ipaddress
        
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            ips = [str(ip) for ip in net.hosts()]
        except Exception:
            base = cidr.split("/")[0]
            parts = base.split(".")
            prefix = ".".join(parts[:-1]) + "."
            ips = [prefix + str(i) for i in range(1, 255)]

        total_ips = len(ips)
        
        def ping_worker(ip):
            param = '-n' if platform.system().lower() == 'windows' else '-c'
            timeout_param = '-w' if platform.system().lower() == 'windows' else '-W'
            timeout_val = '200' if platform.system().lower() == 'windows' else '1'
            
            cmd = ['ping', param, '1', timeout_param, timeout_val, ip]
            try:
                res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if res.returncode == 0:
                    return ip
            except Exception:
                pass
            return None

        # Execute 64 threads in parallel
        completed = 0
        with ThreadPoolExecutor(max_workers=64) as executor:
            futures = [executor.submit(ping_worker, ip) for ip in ips]
            for f in futures:
                ip_res = f.result()
                if ip_res:
                    active_ips.append(ip_res)
                completed += 1
                self.after(0, lambda progress=completed/total_ips: self.progress_bar.set(progress))

        arp_devices = self.get_arp_table()
        arp_map = {d['ip']: d['mac'] for d in arp_devices}

        hosts = []
        for ip in active_ips:
            mac = arp_map.get(ip, "Unknown")
            hosts.append({
                'ip': ip,
                'mac': mac,
                'vendor': lookup_mac(mac) if mac != "Unknown" else "Unknown",
                'status': 'Online',
                'ports': []
            })
            
        # Add remaining subnet IPs from native ARP cache
        try:
            net_range = ipaddress.ip_network(cidr, strict=False)
            for dev in arp_devices:
                ip = dev['ip']
                if ip not in active_ips:
                    try:
                        if ipaddress.ip_address(ip) in net_range:
                            hosts.append({
                                'ip': ip,
                                'mac': dev['mac'],
                                'vendor': lookup_mac(dev['mac']),
                                'status': 'Online',
                                'ports': []
                            })
                    except Exception:
                        pass
        except Exception:
            pass

        return hosts

    def get_arp_table(self):
        """Reads and parses system 'arp -a' cache table."""
        devices = []
        try:
            output = subprocess.check_output(["arp", "-a"]).decode("cp1252", errors="ignore")
            pattern = re.compile(r"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\s+([0-9a-fA-F\-]{17})\s+(\w+)")
            for line in output.splitlines():
                match = pattern.search(line)
                if match:
                    ip = match.group(1)
                    mac = match.group(2).replace("-", ":").upper()
                    if not ip.startswith("224.") and not ip.startswith("239.") and not ip.endswith(".255"):
                        devices.append({'ip': ip, 'mac': mac})
        except Exception as e:
            print(f"Error reading ARP cache: {e}")
        return devices

    def clean_hosts_list(self, hosts):
        """Deduplicates and sorts list of discovered host IPs."""
        seen = set()
        cleaned = []
        for h in hosts:
            if h['ip'] not in seen:
                seen.add(h['ip'])
                cleaned.append(h)
                
        def ip_to_tuple(host):
            try:
                return tuple(int(x) for x in host['ip'].split('.'))
            except Exception:
                return (0, 0, 0, 0)
                
        return sorted(cleaned, key=ip_to_tuple)

    def finish_network_scan(self):
        """Updates GUI when background thread scan terminates."""
        self.scanning_in_progress = False
        duration = time.time() - self.scan_start_time
        
        self.progress_bar.set(1.0)
        self.scan_btn.configure(state="normal", text="Start Scan")
        self.hosts_lbl.configure(text=f"Connected Devices ({len(self.discovered_hosts)})")
        
        mode_label = "Scapy" if self.scapy_worked else "Sockets/ARP Fallback"
        self.update_status(f"Scan finished in {duration:.1f}s ({mode_label})", is_active=False)
        
        self.draw_network_map()
        self.populate_hosts_list()
        
        if self.discovered_hosts:
            self.pdf_btn.configure(state="normal")

    # TOPOLOGY CANVAS DRAWING 
    def draw_network_map(self, event=None):
        """Renders static hub-and-spoke network mapping on canvas."""
        self.canvas.delete("all")
        
        w = self.canvas.winfo_width()
        h = self.canvas.winfo_height()
        if w < 50 or h < 50:
            return
            
        cx = w / 2
        cy = h / 2
        max_r = min(cx, cy) - 35
        
        # Faint dashed rings
        for i in range(1, 3):
            r = (max_r / 2) * i
            self.canvas.create_oval(cx - r, cy - r, cx + r, cy + r, outline="#2a2a2a", dash=(2, 4), width=1)

        # Core Router Node
        gw_ip = "Gateway Router"
        if self.discovered_hosts:
            gw_ip = self.discovered_hosts[0]['ip']
            
        self.canvas_nodes[gw_ip] = (cx, cy)
        
        self.canvas.create_oval(cx - 18, cy - 18, cx + 18, cy + 18, fill=BG_PANEL, outline=COLOR_GREEN, width=2, tags="gw_node")
        self.canvas.create_text(cx, cy, text="GW", fill=TEXT_LIGHT, font=("Arial", 9, "bold"))
        self.canvas.create_text(cx, cy + 28, text=gw_ip, fill=TEXT_MUTED, font=("Consolas", 9))
        self.canvas.tag_bind("gw_node", "<Button-1>", lambda e, ip=gw_ip: self.select_host(ip))

        # Discovered hosts positioned radially
        client_hosts = [h for h in self.discovered_hosts if h['ip'] != gw_ip]
        total_clients = len(client_hosts)
        
        if total_clients == 0:
            if not self.scanning_in_progress:
                self.canvas.create_text(cx, cy - 60, text="Click 'Start Scan' to discover devices.", fill=TEXT_MUTED, font=("Arial", 11))
            return

        for i, host in enumerate(client_hosts):
            angle = i * (2 * math.pi / total_clients)
            tier = 1.3 if (i % 2 == 0) else 1.8
            r = (max_r / 2) * tier
            
            hx = cx + r * math.cos(angle)
            hy = cy + r * math.sin(angle)
            
            self.canvas_nodes[host['ip']] = (hx, hy)
            self.canvas.create_line(cx, cy, hx, hy, fill="#242424", width=1)
            
            is_local = (host['ip'] == self.get_local_ip())
            node_color = COLOR_BLUE if is_local else COLOR_GRAY
            
            # Focused host selector rings
            if host['ip'] == self.selected_host_ip:
                self.canvas.create_oval(hx - 16, hy - 16, hx + 16, hy + 16, outline=COLOR_BLUE, width=1.5)
                self.canvas.create_line(cx, cy, hx, hy, fill=COLOR_BLUE, width=1.2)
                
            node_tag = f"node_{host['ip']}"
            self.canvas.create_oval(hx - 11, hy - 11, hx + 11, hy + 11, fill=BG_PANEL, outline=node_color, width=1.5, tags=node_tag)
            
            label_color = TEXT_LIGHT if host['ip'] == self.selected_host_ip else TEXT_MUTED
            self.canvas.create_text(hx, hy + 20, text=host['ip'], fill=label_color, font=("Consolas", 8, "bold"), tags=node_tag)

            self.canvas.tag_bind(node_tag, "<Button-1>", lambda e, ip=host['ip']: self.select_host(ip))

    # SIDEBAR & VIEW ACTIONS
    def populate_hosts_list(self):
        """Fills scroll list panel on the left with discovered host details."""
        for widget in self.hosts_list_frame.winfo_children():
            widget.destroy()

        for host in self.discovered_hosts:
            card = ctk.CTkFrame(self.hosts_list_frame, fg_color=BG_PANEL, border_color=BORDER_COLOR, border_width=1, corner_radius=4)
            card.pack(fill="x", padx=2, pady=3)
            
            is_local = (host['ip'] == self.get_local_ip())
            dot_color = COLOR_BLUE if is_local else COLOR_GRAY
            if host['ip'] == self.discovered_hosts[0]['ip']:
                dot_color = COLOR_GREEN
                
            dot = tk.Canvas(card, width=8, height=8, bg=BG_PANEL, highlightthickness=0)
            dot.pack(side="left", padx=(8, 4))
            dot.create_oval(1, 1, 7, 7, fill=dot_color, outline="")
            
            vendor = host['vendor']
            if len(vendor) > 22:
                vendor = vendor[:20] + ".."
                
            lbl = ctk.CTkLabel(
                card, 
                text=f"{host['ip']}\n{vendor}", 
                font=ctk.CTkFont(family="Consolas", size=11), 
                text_color=TEXT_LIGHT, 
                justify="left",
                anchor="w"
            )
            lbl.pack(side="left", fill="x", expand=True, padx=6, pady=6)
            
            btn = ctk.CTkButton(
                card, 
                text="View", 
                width=45, 
                height=22,
                font=ctk.CTkFont(size=10, weight="bold"),
                fg_color="#374151", 
                hover_color="#4b5563",
                command=lambda ip=host['ip']: self.select_host(ip),
                corner_radius=2
            )
            btn.pack(side="right", padx=8)

    def select_host(self, ip):
        """Focuses target host, loading detailed parameters."""
        self.selected_host_ip = ip
        self.stop_ping()
        
        host = next((h for h in self.discovered_hosts if h['ip'] == ip), None)
        if not host:
            host = {'ip': ip, 'mac': 'Unknown', 'vendor': 'Local Gateway Router', 'ports': []}
            
        self.info_labels["IP"].configure(text=host['ip'])
        self.info_labels["MAC"].configure(text=host['mac'])
        self.info_labels["Vendor"].configure(text=host['vendor'])
        
        self.ping_btn.configure(state="normal")
        self.port_btn.configure(state="normal")
        
        self.ports_box.configure(state="normal")
        self.ports_box.delete("0.0", tk.END)
        if host.get('ports'):
            self.ports_box.insert("0.0", "\n".join([f"Port {p} ({s}) : OPEN" for p, s in host['ports']]))
        else:
            self.ports_box.insert("0.0", "No scan performed.")
        self.ports_box.configure(state="disabled")
        
        self.draw_network_map()

    # PING UTILITY
    def toggle_ping(self):
        if self.ping_thread_active:
            self.stop_ping()
        else:
            self.start_ping()

    def start_ping(self):
        self.ping_thread_active = True
        self.ping_btn.configure(text="Stop Ping", fg_color="#ef4444", hover_color="#dc2626")
        
        target = self.selected_host_ip
        t = threading.Thread(target=self.run_ping_loop, args=(target,), daemon=True)
        t.start()

    def stop_ping(self):
        self.ping_thread_active = False
        self.ping_btn.configure(text="Start Ping", fg_color="#10b981", hover_color="#059669")
        self.ping_status_lbl.configure(text="Inactive", text_color=TEXT_MUTED)

    def run_ping_loop(self, ip):
        """Background process executing subprocess native pings."""
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        timeout_param = '-w' if platform.system().lower() == 'windows' else '-W'
        timeout_val = '1000' if platform.system().lower() == 'windows' else '1'
        
        cmd = ['ping', param, '1', timeout_param, timeout_val, ip]
        pattern = re.compile(r"temps=(\d+)ms|time=(\d+)\.?\d*\s*ms")
        
        while self.ping_thread_active and self.selected_host_ip == ip:
            try:
                res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                if res.returncode == 0:
                    match = pattern.search(res.stdout)
                    if match:
                        ms = int(match.group(1) or match.group(2))
                        color = "#10b981" if ms < 50 else "#f59e0b" if ms < 150 else "#ef4444"
                        status_text = f"Online: {ms} ms"
                    else:
                        status_text = "Online: <1 ms"
                        color = "#10b981"
                    self.after(0, lambda t=status_text, c=color: self.ping_status_lbl.configure(text=t, text_color=c))
                else:
                    self.after(0, lambda: self.ping_status_lbl.configure(text="Timeout / Unreachable", text_color="#ef4444"))
            except Exception:
                pass
            time.sleep(1.0)

    # PORT SCANNER ENGINE
    def start_port_scan_thread(self):
        """Asynchronously tests common ports."""
        target = self.selected_host_ip
        if not target:
            return
            
        self.port_btn.configure(state="disabled", text="Scanning...")
        self.ports_box.configure(state="normal")
        self.ports_box.delete("0.0", tk.END)
        self.ports_box.insert("0.0", "Scanning common TCP ports...\n")
        self.ports_box.configure(state="disabled")
        
        t = threading.Thread(target=self.run_port_scan, args=(target,), daemon=True)
        t.start()

    def run_port_scan(self, ip):
        ports_dict = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 135: "RPC", 139: "NetBIOS", 443: "HTTPS",
            445: "SMB", 3389: "RDP", 8080: "HTTP-Alt"
        }
        
        open_ports = []
        
        def check_port(port, service):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.3)  
            try:
                s.connect((ip, port))
                return port, service, True
            except Exception:
                return port, service, False
            finally:
                s.close()

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(check_port, p, s) for p, s in ports_dict.items()]
            for f in futures:
                port, service, is_open = f.result()
                if is_open:
                    open_ports.append((port, service))

        host = next((h for h in self.discovered_hosts if h['ip'] == ip), None)
        if host:
            host['ports'] = open_ports
            
        self.after(0, lambda: self.finish_port_scan(open_ports))

    def finish_port_scan(self, open_ports):
        self.port_btn.configure(state="normal", text="Scan Ports")
        self.ports_box.configure(state="normal")
        self.ports_box.delete("0.0", tk.END)
        
        if open_ports:
            for port, service in open_ports:
                self.ports_box.insert(tk.END, f"Port {port} ({service}) : OPEN\n")
        else:
            self.ports_box.insert("0.0", "No open ports detected among those tested.")
            
        self.ports_box.configure(state="disabled")

    # PDF GENERATOR MODULE
    def export_pdf_report(self):
        """Builds structured academic-style PDF report."""
        if not self.discovered_hosts:
            return
            
        save_path = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[("PDF Documents", "*.pdf")],
            title="Save PDF Report",
            initialfile="Network_Scan_Report.pdf"
        )
        
        if not save_path:
            return
            
        self.update_status("Generating PDF...", is_active=True)
        
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.lib import colors
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            
            doc = SimpleDocTemplate(save_path, pagesize=letter, leftMargin=40, rightMargin=40, topMargin=40, bottomMargin=40)
            story = []
            styles = getSampleStyleSheet()
            
            title_style = ParagraphStyle(
                'Title', parent=styles['Heading1'], fontSize=18, textColor=colors.HexColor("#1e3a8a"),
                spaceAfter=12, fontName="Helvetica-Bold", alignment=0
            )
            meta_style = ParagraphStyle(
                'Meta', parent=styles['Normal'], fontSize=9, textColor=colors.HexColor("#4b5563"),
                spaceAfter=4, fontName="Helvetica"
            )
            section_style = ParagraphStyle(
                'Section', parent=styles['Heading2'], fontSize=12, textColor=colors.HexColor("#0f172a"),
                spaceBefore=12, spaceAfter=8, fontName="Helvetica-Bold"
            )
            cell_style = ParagraphStyle(
                'Cell', parent=styles['Normal'], fontSize=9, textColor=colors.HexColor("#1e293b"),
                fontName="Helvetica"
            )
            header_cell = ParagraphStyle(
                'HeaderCell', parent=styles['Normal'], fontSize=9, textColor=colors.white,
                fontName="Helvetica-Bold"
            )

            # Title Header
            story.append(Paragraph("Local Network Analysis Report", title_style))
            story.append(Paragraph(f"Generated on: {time.strftime('%d/%m/%Y %H:%M:%S')}", meta_style))
            story.append(Paragraph(f"Target Subnet: {self.subnet_entry.get()} | Discovered Devices: {len(self.discovered_hosts)}", meta_style))
            story.append(Spacer(1, 10))
            
            story.append(Paragraph("Discovered Devices List", section_style))
            
            rows = [[
                Paragraph("IP Address", header_cell), 
                Paragraph("MAC Address", header_cell), 
                Paragraph("Vendor", header_cell), 
                Paragraph("Open TCP Ports", header_cell)
            ]]
            
            for h in self.discovered_hosts:
                p_list = h.get('ports', [])
                p_str = ", ".join([f"{p}({s})" for p, s in p_list]) if p_list else "None detected"
                
                rows.append([
                    Paragraph(h['ip'], cell_style),
                    Paragraph(h['mac'], cell_style),
                    Paragraph(h['vendor'], cell_style),
                    Paragraph(p_str, cell_style)
                ])
                
            table = Table(rows, colWidths=[110, 130, 150, 130])
            
            t_style = [
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#1e3a8a")),
                ('TOPPADDING', (0,0), (-1,-1), 5),
                ('BOTTOMPADDING', (0,0), (-1,-1), 5),
                ('LEFTPADDING', (0,0), (-1,-1), 6),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#d1d5db")),
                ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ]
            for idx in range(1, len(rows)):
                if idx % 2 == 0:
                    t_style.append(('BACKGROUND', (0, idx), (-1, idx), colors.HexColor("#f3f4f6")))
                    
            table.setStyle(TableStyle(t_style))
            story.append(table)
            story.append(Spacer(1, 20))
            doc.build(story)
            self.update_status("Ready", is_active=False)
            messagebox.showinfo("Export Successful", "PDF report generated successfully.")
        except Exception as err:
            self.update_status("PDF Export Failed", is_active=False)
            messagebox.showerror("Export Error", f"Could not export PDF document:\n{err}")

if __name__ == "__main__":
    try:
        if platform.system() == "Windows":
            from ctypes import windll
            windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
        
    app = NetworkScannerApp()
    app.mainloop()
