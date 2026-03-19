# =============================================================================
# Advanced Port Scanner  —  Single File App
# Run:     python scanner_app.py
# Install: pip install customtkinter
# =============================================================================

import csv
import queue
import re
import socket
import struct
import threading
import time
from tkinter import filedialog, messagebox

import customtkinter as ctk

# ── Appearance ────────────────────────────────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

# ── Palette ───────────────────────────────────────────────────────────────────
BG       = "#0f1923"
PANEL    = "#162030"
CARD     = "#1c2a3a"
BORDER   = "#2a3f55"
ACCENT   = "#00b4d8"
GREEN    = "#2ecc71"
ORANGE   = "#f39c12"
RED      = "#e74c3c"
PURPLE   = "#9b59b6"
TEXT     = "#ecf0f1"
MUTED    = "#7f8c8d"
OPEN_ROW = "#0d2818"

# ── Fonts ─────────────────────────────────────────────────────────────────────
F_HEAD  = ("Segoe UI", 14, "bold")
F_BODY  = ("Segoe UI", 13)
F_SMALL = ("Segoe UI", 12)
F_MONO  = ("Consolas", 13)
F_MONOB = ("Consolas", 13, "bold")
F_BIG   = ("Consolas", 26, "bold")


# =============================================================================
#  BANNER GRABBING  —  handles both text and binary protocols
# =============================================================================

# Probes to send per port before reading (empty = just read what arrives)
_PROBES: dict[int, bytes] = {
    21:   b"",                                      # FTP   — sends banner on connect
    22:   b"",                                      # SSH   — sends banner on connect
    23:   b"",                                      # Telnet
    25:   b"",                                      # SMTP
    80:   b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    110:  b"",                                      # POP3
    143:  b"",                                      # IMAP
    443:  b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    3306: b"",                                      # MySQL  — sends handshake
    5432: b"",                                      # PostgreSQL
    6379: b"*1\r\n$4\r\nPING\r\n",                 # Redis
    8080: b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    8443: b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    11211:b"version\r\n",                           # Memcached
    27017:b"\x41\x00\x00\x00\x3a\x00\x00\x00\x00\x00\x00\x00"  # MongoDB hello
          b"\xd4\x07\x00\x00\x00\x00\x00\x00\x61\x64\x6d\x69"
          b"\x6e\x2e\x24\x63\x6d\x64\x00\x00\x00\x00\x00\xff"
          b"\xff\xff\xff\x13\x00\x00\x00\x10\x69\x73\x6d\x61"
          b"\x73\x74\x65\x72\x00\x01\x00\x00\x00\x00",
}

def _safe_decode(raw: bytes) -> str:
    """
    Decode raw bytes from a banner response.

    Strategy:
      1. Try UTF-8 strictly — cleanest result
      2. Try latin-1 — covers all single-byte values losslessly
      3. Replace non-printable bytes with hex escapes (\\xNN)
      4. Strip non-printable ASCII control chars except tab/newline
    """
    if not raw:
        return ""

    # Remove null bytes upfront (common in MySQL / binary protocols)
    raw = raw.replace(b"\x00", b"")

    # Try UTF-8
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        # Fallback: latin-1 is lossless for all 256 byte values
        text = raw.decode("latin-1")

    # Replace non-printable characters (keep printable ASCII + common whitespace)
    cleaned = ""
    for ch in text:
        cp = ord(ch)
        if ch in ("\t", "\r", "\n"):
            cleaned += " "
        elif 0x20 <= cp <= 0x7E or cp >= 0xA0:   # printable ASCII or latin extended
            cleaned += ch
        else:
            cleaned += f"\\x{cp:02x}"             # show binary as \xNN

    # Collapse whitespace and return first meaningful line
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    return lines[0][:100] if lines else ""


def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    """
    Connect to host:port, optionally send a probe, read up to 1 KB,
    and return a clean single-line banner string.
    Handles text AND binary protocol responses correctly.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))

        probe = _PROBES.get(port, b"")   # empty = just listen
        if probe:
            sock.sendall(probe)

        # Read up to 1024 bytes
        raw = b""
        try:
            chunk = sock.recv(1024)
            raw += chunk
        except socket.timeout:
            pass
        sock.close()

        return _safe_decode(raw)

    except Exception:
        return ""


# =============================================================================
#  OS DETECTION  —  TTL-based + banner fingerprinting
# =============================================================================

# TTL thresholds (actual TTL decreases with each hop, so use ranges)
_TTL_OS_MAP = [
    (0,   64,  "Linux / Android"),
    (65,  128, "Windows"),
    (129, 255, "Cisco / Solaris / macOS"),
]

# Banner substring → OS hint
_BANNER_OS_SIGNATURES = [
    # Windows
    (re.compile(r"Windows|IIS|Microsoft|Win32|NTLM", re.I), "Windows"),
    # Linux distros
    (re.compile(r"Ubuntu|Debian|CentOS|Fedora|Red Hat|RHEL|Alpine|Kali", re.I), "Linux"),
    # Generic Unix/Linux
    (re.compile(r"OpenSSH.*[Uu]buntu", re.I),  "Linux (Ubuntu)"),
    (re.compile(r"OpenSSH.*[Dd]ebian", re.I),  "Linux (Debian)"),
    (re.compile(r"OpenSSH.*[Cc]ent",   re.I),  "Linux (CentOS)"),
    (re.compile(r"OpenSSH",            re.I),  "Linux/Unix"),
    # macOS
    (re.compile(r"Darwin|macOS|Mac OS X", re.I), "macOS"),
    # Routers / embedded
    (re.compile(r"MikroTik|RouterOS",  re.I), "MikroTik Router"),
    (re.compile(r"Cisco",             re.I),  "Cisco Device"),
    (re.compile(r"DD-WRT|OpenWrt",    re.I),  "Linux Router"),
    # Database clues
    (re.compile(r"MySQL",             re.I),  "Linux/Windows (MySQL)"),
    (re.compile(r"PostgreSQL",        re.I),  "Linux/Unix (PostgreSQL)"),
    # Web servers
    (re.compile(r"Apache",            re.I),  "Linux/Unix (Apache)"),
    (re.compile(r"nginx",             re.I),  "Linux/Unix (nginx)"),
    (re.compile(r"lighttpd",          re.I),  "Linux (lighttpd)"),
]


def _get_ttl(host: str, timeout: float = 3.0) -> int | None:
    """
    Send a raw ICMP Echo Request and read the TTL from the IP header.
    Falls back to None if ICMP is blocked or permission denied.
    Works on Windows (raw sockets available without root for ICMP).
    """
    ICMP_ECHO = 8
    try:
        # Build ICMP packet
        header = struct.pack("bbHHh", ICMP_ECHO, 0, 0, 1, 1)
        payload = b"portscanner"
        checksum = _icmp_checksum(header + payload)
        header   = struct.pack("bbHHh", ICMP_ECHO, 0, checksum, 1, 1)
        packet   = header + payload

        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.settimeout(timeout)
        sock.sendto(packet, (host, 0))
        raw, _ = sock.recvfrom(1024)
        sock.close()

        # IP header is first 20 bytes; TTL is byte offset 8
        ttl = raw[8]
        return ttl
    except Exception:
        return None


def _icmp_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    s  = (s >> 16) + (s & 0xFFFF)
    s += (s >> 16)
    return ~s & 0xFFFF


def _os_from_ttl(ttl: int | None) -> str:
    if ttl is None:
        return ""
    for lo, hi, name in _TTL_OS_MAP:
        if lo <= ttl <= hi:
            return f"{name}  (TTL={ttl})"
    return f"Unknown  (TTL={ttl})"


def _os_from_banners(banners: list[str]) -> str:
    """Check all collected banners for OS fingerprint signatures."""
    combined = " ".join(banners)
    for pattern, os_name in _BANNER_OS_SIGNATURES:
        if pattern.search(combined):
            return os_name
    return ""


def detect_os(host: str, banners: list[str]) -> str:
    """
    Combine TTL-based and banner-based OS detection.
    Returns a human-readable OS guess string.
    """
    # Banner fingerprint is more specific — try first
    banner_os = _os_from_banners(banners)
    ttl_os    = _os_from_ttl(_get_ttl(host))

    if banner_os and ttl_os:
        return f"{banner_os}  [{ttl_os}]"
    return banner_os or ttl_os or "Unknown"


# =============================================================================
#  SERVICE MAP
# =============================================================================
_SERVICES: dict[int, str] = {
    20:"FTP-Data", 21:"FTP", 22:"SSH", 23:"Telnet", 25:"SMTP",
    53:"DNS", 67:"DHCP", 69:"TFTP", 80:"HTTP", 88:"Kerberos",
    110:"POP3", 111:"RPC", 119:"NNTP", 123:"NTP", 135:"MSRPC",
    137:"NetBIOS", 139:"NetBIOS", 143:"IMAP", 161:"SNMP",
    179:"BGP", 194:"IRC", 389:"LDAP", 443:"HTTPS", 445:"SMB",
    465:"SMTPS", 500:"IPSec", 514:"Syslog", 587:"SMTP-Submit",
    631:"IPP", 636:"LDAPS", 993:"IMAPS", 995:"POP3S",
    1080:"SOCKS", 1194:"OpenVPN", 1433:"MSSQL", 1521:"Oracle",
    1723:"PPTP", 2049:"NFS", 2181:"Zookeeper", 3306:"MySQL",
    3389:"RDP", 4444:"Metasploit", 5000:"Dev/Flask", 5432:"PostgreSQL",
    5900:"VNC", 5984:"CouchDB", 6379:"Redis", 6443:"Kubernetes",
    8080:"HTTP-Alt", 8443:"HTTPS-Alt", 8888:"Jupyter", 9000:"SonarQube",
    9090:"Prometheus", 9200:"Elasticsearch", 9300:"Elasticsearch",
    11211:"Memcached", 27017:"MongoDB", 27018:"MongoDB",
}

def get_service(port: int) -> str:
    if port in _SERVICES:
        return _SERVICES[port]
    try:
        return socket.getservbyport(port).upper()
    except Exception:
        return "Unknown"


# =============================================================================
#  TCP PROBE  —  simple, reliable, cross-platform
# =============================================================================
def scan_port(host: str, port: int, timeout: float):
    """Returns (is_open: bool, latency_ms: float)"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        t0     = time.perf_counter()
        result = sock.connect_ex((host, port))
        ms     = (time.perf_counter() - t0) * 1000
        sock.close()
        return (result == 0), ms
    except Exception:
        return False, 0.0


# =============================================================================
#  MAIN APPLICATION
# =============================================================================
class PortScannerApp(ctk.CTk):

    def __init__(self):
        super().__init__()

        # Fix Windows "Failed to create menu window"
        try:
            import tkinter as tk
            self.configure(menu=tk.Menu(self, tearoff=0))
        except Exception:
            pass

        self.title("Advanced Port Scanner")
        self.geometry("1280x780")
        self.minsize(1050, 660)
        self.configure(fg_color=BG)

        self._stop_flag = threading.Event()
        self._results:  list  = []
        self._rows:     list  = []
        self._uiq:      queue.Queue = queue.Queue()
        self._counts    = {"Open": 0, "Closed": 0, "Filtered": 0}
        self._t0        = 0.0

        self._build()
        self._tick()

    # ─────────────────────────────────────────────────────────────────────────
    #  UI Construction
    # ─────────────────────────────────────────────────────────────────────────

    def _build(self):
        self._topbar()
        self._body()
        self._statusbar()

    # ── Top bar ───────────────────────────────────────────────────────────────
    def _topbar(self):
        bar = ctk.CTkFrame(self, fg_color=PANEL,
                           border_color=BORDER, border_width=1, height=60)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        ctk.CTkLabel(bar, text="◈  PORT SCANNER",
                     font=("Segoe UI", 22, "bold"),
                     text_color=ACCENT).pack(side="left", padx=20, pady=10)
        ctk.CTkLabel(bar, text="Network Security Tool",
                     font=F_SMALL, text_color=MUTED).pack(side="left")

        for txt, cmd, w in [
            ("💾  Export CSV", self._export, 125),
            ("🗑  Clear",      self._clear,   90),
        ]:
            ctk.CTkButton(bar, text=txt, command=cmd,
                          fg_color=CARD, hover_color=BORDER,
                          text_color=TEXT, font=F_SMALL,
                          width=w, height=34, corner_radius=6
                          ).pack(side="right", padx=(0, 10), pady=13)

    # ── Body layout ───────────────────────────────────────────────────────────
    def _body(self):
        body = ctk.CTkFrame(self, fg_color=BG)
        body.pack(fill="both", expand=True, padx=10, pady=8)
        body.columnconfigure(0, weight=0)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        left = ctk.CTkFrame(body, fg_color=PANEL,
                            border_color=BORDER, border_width=1,
                            corner_radius=10, width=305)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        left.grid_propagate(False)
        self._left_panel(left)

        right = ctk.CTkFrame(body, fg_color=BG)
        right.grid(row=0, column=1, sticky="nsew")
        right.rowconfigure(1, weight=1)
        right.columnconfigure(0, weight=1)
        self._stats_bar(right)
        self._results_table(right)
        self._progress_bar_widget(right)

    # ── Left control panel ────────────────────────────────────────────────────
    def _left_panel(self, p):
        # ── Buttons pinned to BOTTOM of panel ────────────────────────────────
        btn_bar = ctk.CTkFrame(p, fg_color=PANEL)
        btn_bar.pack(side="bottom", fill="x", padx=0, pady=0)

        ctk.CTkFrame(btn_bar, fg_color=BORDER, height=1).pack(fill="x", padx=12)

        self._start_btn = ctk.CTkButton(
            btn_bar, text="▶  Start Scan", command=self._start,
            fg_color="#1a6b35", hover_color="#25a04e",
            text_color=TEXT, font=F_HEAD,
            width=271, height=40, corner_radius=8)
        self._start_btn.pack(padx=16, pady=(10, 6))

        self._stop_btn = ctk.CTkButton(
            btn_bar, text="■  Stop Scan", command=self._stop,
            fg_color="#6b1a1a", hover_color="#a02525",
            text_color=TEXT, font=F_HEAD,
            width=271, height=40, corner_radius=8, state="disabled")
        self._stop_btn.pack(padx=16, pady=(0, 12))

        # ── Scrollable area for all controls above buttons ────────────────────
        scroll = ctk.CTkScrollableFrame(
            p, fg_color="transparent",
            scrollbar_button_color=BORDER,
            scrollbar_button_hover_color=ACCENT)
        scroll.pack(side="top", fill="both", expand=True)

        # Re-bind helpers to use scroll as parent
        def section(title):
            ctk.CTkLabel(scroll, text=title, font=("Segoe UI", 10, "bold"),
                         text_color=ACCENT).pack(anchor="w", padx=16, pady=(12, 3))
            ctk.CTkFrame(scroll, fg_color=BORDER, height=1).pack(fill="x", padx=12)

        def label(txt):
            ctk.CTkLabel(scroll, text=txt, font=F_SMALL,
                         text_color=MUTED).pack(anchor="w", padx=16, pady=(8, 2))

        def entry_widget(ph="", default=""):
            e = ctk.CTkEntry(scroll, placeholder_text=ph, width=271, height=34,
                             fg_color=CARD, border_color=BORDER,
                             text_color=TEXT, font=F_BODY,
                             placeholder_text_color=MUTED)
            e.pack(padx=16)
            if default:
                e.insert(0, default)
            return e

        # TARGET ──────────────────────────────────────────────────────────────
        section("TARGET")
        label("Host / IP Address")
        self._host = entry_widget("e.g. 192.168.1.1  or  google.com")

        self._resolved_lbl = ctk.CTkLabel(scroll, text="",
                                          font=("Segoe UI", 11), text_color=GREEN)
        self._resolved_lbl.pack(anchor="w", padx=16, pady=(2, 0))

        self._os_lbl = ctk.CTkLabel(scroll, text="",
                                    font=("Segoe UI", 11), text_color=PURPLE)
        self._os_lbl.pack(anchor="w", padx=16, pady=(0, 2))

        # PORT RANGE ──────────────────────────────────────────────────────────
        section("PORT RANGE")

        pr = ctk.CTkFrame(scroll, fg_color="transparent")
        pr.pack(padx=16, pady=(8, 4))
        ctk.CTkLabel(pr, text="From", font=F_SMALL,
                     text_color=MUTED).grid(row=0, column=0, padx=(0, 4))
        ctk.CTkLabel(pr, text="To",   font=F_SMALL,
                     text_color=MUTED).grid(row=0, column=1, padx=(8, 0))
        self._p_start = ctk.CTkEntry(pr, width=128, height=34,
                                     fg_color=CARD, border_color=BORDER,
                                     text_color=TEXT, font=F_MONO)
        self._p_start.insert(0, "1")
        self._p_start.grid(row=1, column=0, padx=(0, 4))
        self._p_end = ctk.CTkEntry(pr, width=128, height=34,
                                   fg_color=CARD, border_color=BORDER,
                                   text_color=TEXT, font=F_MONO)
        self._p_end.insert(0, "1024")
        self._p_end.grid(row=1, column=1, padx=(4, 0))

        presets = ctk.CTkFrame(scroll, fg_color="transparent")
        presets.pack(padx=16, pady=(5, 0))
        for txt, (s, e) in [("1–100",(1,100)), ("1–1K",(1,1000)),
                             ("1–10K",(1,10000)), ("All",(1,65535))]:
            ctk.CTkButton(presets, text=txt, width=64, height=26,
                          fg_color=CARD, hover_color=BORDER,
                          text_color=MUTED, font=("Segoe UI", 11),
                          corner_radius=4,
                          command=lambda s=s, e=e: self._preset(s, e)
                          ).pack(side="left", padx=2)

        # OPTIONS ─────────────────────────────────────────────────────────────
        section("OPTIONS")

        label("Timeout (seconds)")
        self._timeout = entry_widget(default="1.0")

        label("Threads")
        self._thread_val = ctk.CTkLabel(scroll, text="100",
                                        font=F_MONOB, text_color=ACCENT)
        self._thread_val.pack(anchor="w", padx=16)
        self._threads = ctk.CTkSlider(
            scroll, from_=10, to=500,
            fg_color=CARD, progress_color=ACCENT, button_color=ACCENT, width=271,
            command=lambda v: self._thread_val.configure(text=str(int(v))))
        self._threads.set(100)
        self._threads.pack(padx=16, pady=(2, 6))

        self._do_banner = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(scroll, text="Grab service banners",
                        variable=self._do_banner,
                        fg_color=ACCENT, hover_color=ACCENT,
                        text_color=TEXT, font=F_SMALL
                        ).pack(anchor="w", padx=16, pady=(0, 4))

        self._do_os = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(scroll, text="OS detection (TTL + banners)",
                        variable=self._do_os,
                        fg_color=PURPLE, hover_color=PURPLE,
                        text_color=TEXT, font=F_SMALL
                        ).pack(anchor="w", padx=16, pady=(0, 8))

    # ── Stats bar ─────────────────────────────────────────────────────────────
    def _stats_bar(self, p):
        sf = ctk.CTkFrame(p, fg_color=PANEL, border_color=BORDER,
                          border_width=1, corner_radius=8, height=80)
        sf.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        sf.grid_propagate(False)

        self._sv = {}
        for key, val, clr, lab in [
            ("open",     "0",  GREEN,  "Open"),
            ("closed",   "0",  MUTED,  "Closed"),
            ("filtered", "0",  ORANGE, "Filtered"),
            ("scanned",  "0",  TEXT,   "Scanned"),
            ("total",    "—",  MUTED,  "Total"),
            ("elapsed",  "0s", ACCENT, "Time"),
        ]:
            f = ctk.CTkFrame(sf, fg_color="transparent")
            f.pack(side="left", expand=True, fill="both", padx=4, pady=8)
            v = ctk.CTkLabel(f, text=val, font=F_BIG, text_color=clr)
            v.pack()
            ctk.CTkLabel(f, text=lab, font=F_SMALL, text_color=MUTED).pack()
            self._sv[key] = v

    # ── Results table ─────────────────────────────────────────────────────────
    def _results_table(self, p):
        tf = ctk.CTkFrame(p, fg_color=PANEL, border_color=BORDER,
                          border_width=1, corner_radius=8)
        tf.grid(row=1, column=0, sticky="nsew", pady=(0, 6))

        hdr = ctk.CTkFrame(tf, fg_color=CARD, height=36)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)

        for name, w in [("Port",80),("Service",120),("Latency",90),
                        ("OS Hint",160),("Banner",0)]:
            ctk.CTkLabel(hdr, text=name,
                         font=("Segoe UI", 12, "bold"),
                         text_color=MUTED, anchor="w", width=w or 0
                         ).pack(side="left",
                                padx=(16 if name == "Port" else 6, 0),
                                fill="x"    if name == "Banner" else "none",
                                expand=(name == "Banner"))

        self._scroll = ctk.CTkScrollableFrame(
            tf, fg_color=PANEL,
            scrollbar_button_color=BORDER,
            scrollbar_button_hover_color=ACCENT)
        self._scroll.pack(fill="both", expand=True)

    # ── Progress bar ──────────────────────────────────────────────────────────
    def _progress_bar_widget(self, p):
        pf = ctk.CTkFrame(p, fg_color=PANEL, border_color=BORDER,
                          border_width=1, corner_radius=8, height=50)
        pf.grid(row=2, column=0, sticky="ew")
        pf.grid_propagate(False)

        self._pbar = ctk.CTkProgressBar(pf, fg_color=CARD,
                                        progress_color=ACCENT,
                                        height=8, corner_radius=4)
        self._pbar.set(0)
        self._pbar.pack(fill="x", padx=14, pady=(12, 2))
        self._prog_txt = ctk.CTkLabel(pf, text="Ready.",
                                      font=F_SMALL, text_color=MUTED)
        self._prog_txt.pack(side="left", padx=14)
        self._pct_txt = ctk.CTkLabel(pf, text="0%",
                                     font=F_MONOB, text_color=ACCENT)
        self._pct_txt.pack(side="right", padx=14)

    # ── Status bar ────────────────────────────────────────────────────────────
    def _statusbar(self):
        sb = ctk.CTkFrame(self, fg_color=PANEL, border_color=BORDER,
                          border_width=1, height=26)
        sb.pack(fill="x", side="bottom")
        sb.pack_propagate(False)
        self._sb_lbl = ctk.CTkLabel(sb, text="  Ready",
                                    font=("Segoe UI", 11), text_color=MUTED)
        self._sb_lbl.pack(side="left", padx=10)
        ctk.CTkLabel(sb, text="Port Scanner v4.0  ",
                     font=("Segoe UI", 11), text_color=MUTED).pack(side="right")

    # ─────────────────────────────────────────────────────────────────────────
    #  Helpers
    # ─────────────────────────────────────────────────────────────────────────

    def _preset(self, s, e):
        self._p_start.delete(0, "end"); self._p_start.insert(0, str(s))
        self._p_end.delete(0,   "end"); self._p_end.insert(0,   str(e))

    def _status(self, msg, color=MUTED):
        self._sb_lbl.configure(text=f"  {msg}", text_color=color)

    # ─────────────────────────────────────────────────────────────────────────
    #  Scan control
    # ─────────────────────────────────────────────────────────────────────────

    def _start(self):
        # ── Validate ──────────────────────────────────────────────────────────
        raw = self._host.get().strip()
        if not raw:
            messagebox.showerror("Error", "Please enter a target host or IP.")
            return

        try:
            sp = int(self._p_start.get())
            ep = int(self._p_end.get())
            if not (1 <= sp <= 65535 and 1 <= ep <= 65535) or sp > ep:
                raise ValueError
        except ValueError:
            messagebox.showerror("Error", "Invalid port range (1–65535, start ≤ end).")
            return

        try:
            timeout = float(self._timeout.get())
            if timeout <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("Error", "Timeout must be a positive number.")
            return

        # Strip URL artifacts
        raw = raw.replace("https://","").replace("http://","")
        raw = raw.split("/")[0].split(":")[0].strip()

        # DNS resolve
        try:
            ip = socket.gethostbyname(raw)
            self._resolved_lbl.configure(text=f"  ➜  {ip}")
            self._os_lbl.configure(text="  Detecting OS…")
        except socket.gaierror:
            messagebox.showerror("DNS Error", f"Cannot resolve '{raw}'.")
            return

        # Reset UI
        self._clear()
        self._results.clear()
        self._counts   = {"Open": 0, "Closed": 0, "Filtered": 0}
        self._t0       = time.monotonic()
        self._stop_flag.clear()

        self._sv["total"].configure(text=str(ep - sp + 1))
        self._prog_txt.configure(text=f"Scanning {ip}  ·  ports {sp}–{ep}")
        self._status(f"Scanning {ip}  [{sp}–{ep}]  …", ACCENT)
        self._start_btn.configure(state="disabled")
        self._stop_btn.configure(state="normal")

        n_threads  = int(self._threads.get())
        do_banner  = self._do_banner.get()
        do_os      = self._do_os.get()

        threading.Thread(
            target=self._scan_worker,
            args=(ip, sp, ep, n_threads, timeout, do_banner, do_os),
            daemon=True
        ).start()

    def _stop(self):
        self._stop_flag.set()
        self._status("Stopping…", ORANGE)

    # ─────────────────────────────────────────────────────────────────────────
    #  Scan worker (background thread)
    # ─────────────────────────────────────────────────────────────────────────

    def _scan_worker(self, ip, sp, ep, n_threads, timeout, do_banner, do_os):
        work       = queue.Queue()
        total      = ep - sp + 1
        scanned    = [0]
        lock       = threading.Lock()
        all_banners: list[str] = []
        banner_lock = threading.Lock()

        for port in range(sp, ep + 1):
            work.put(port)

        def worker():
            while not self._stop_flag.is_set():
                try:
                    port = work.get_nowait()
                except queue.Empty:
                    break

                is_open, latency_ms = scan_port(ip, port, timeout)

                service = ""
                banner  = ""
                status  = "Closed"

                if is_open:
                    status  = "Open"
                    service = get_service(port)
                    if do_banner:
                        banner = grab_banner(ip, port, timeout=max(timeout, 2.0))
                        if banner:
                            with banner_lock:
                                all_banners.append(banner)
                elif latency_ms >= timeout * 1000 * 0.9:
                    status = "Filtered"

                result = {
                    "port":    port,
                    "status":  status,
                    "service": service,
                    "banner":  banner,
                    "latency": latency_ms,
                    "os":      "",   # filled in after scan
                }

                with lock:
                    scanned[0] += 1
                    done = scanned[0]

                self._uiq.put(("row",      result))
                self._uiq.put(("progress", (done, total)))
                work.task_done()

        threads = [threading.Thread(target=worker, daemon=True)
                   for _ in range(min(n_threads, total))]
        for t in threads: t.start()
        for t in threads: t.join()

        # ── OS detection (runs after scan, uses collected banners + ICMP) ────
        os_guess = ""
        if do_os and not self._stop_flag.is_set():
            os_guess = detect_os(ip, all_banners)

        self._uiq.put(("done", os_guess))

    # ─────────────────────────────────────────────────────────────────────────
    #  UI queue processor (main thread, called every 20 ms)
    # ─────────────────────────────────────────────────────────────────────────

    def _tick(self):
        try:
            while True:
                tag, data = self._uiq.get_nowait()
                if   tag == "row":      self._add_row(data)
                elif tag == "progress": self._update_progress(*data)
                elif tag == "done":     self._finish(data)
        except queue.Empty:
            pass
        finally:
            self.after(20, self._tick)

    def _add_row(self, r: dict):
        self._results.append(r)
        status = r["status"]
        self._counts[status] = self._counts.get(status, 0) + 1
        self._sv["open"    ].configure(text=str(self._counts.get("Open",     0)))
        self._sv["closed"  ].configure(text=str(self._counts.get("Closed",   0)))
        self._sv["filtered"].configure(text=str(self._counts.get("Filtered", 0)))

        if status != "Open":
            return

        bg = OPEN_ROW if len(self._rows) % 2 == 0 else "#0f2215"
        row = ctk.CTkFrame(self._scroll, fg_color=bg, height=32, corner_radius=0)
        row.pack(fill="x")
        row.pack_propagate(False)

        os_hint = r.get("os", "")
        cols = [
            (str(r["port"]),           80,  ACCENT,  "Consolas", "bold"),
            (r["service"] or "—",     120,  TEXT,    "Segoe UI", "normal"),
            (f"{r['latency']:.1f}ms",  90,  MUTED,   "Consolas", "normal"),
            (os_hint or "—",          160,  PURPLE,  "Segoe UI", "normal"),
            (r["banner"]  or "—",       0,  MUTED,   "Consolas", "normal"),
        ]
        for i, (txt, w, clr, fam, wt) in enumerate(cols):
            ctk.CTkLabel(row, text=txt, font=(fam, 12, wt),
                         text_color=clr, anchor="w", width=w or 0
                         ).pack(side="left",
                                padx=(16 if i == 0 else 4, 0),
                                fill="x"    if i == 4 else "none",
                                expand=(i == 4))
        self._rows.append(row)

    def _update_progress(self, done, total):
        pct = done / total if total else 0
        self._pbar.set(pct)
        self._pct_txt.configure(text=f"{pct*100:.1f}%")
        self._sv["scanned"].configure(text=str(done))
        self._sv["elapsed"].configure(text=f"{time.monotonic()-self._t0:.0f}s")

    def _finish(self, os_guess: str):
        elapsed = time.monotonic() - self._t0
        op = self._counts.get("Open",     0)
        cl = self._counts.get("Closed",   0)
        fi = self._counts.get("Filtered", 0)

        self._pbar.set(1)
        self._pct_txt.configure(text="100%")
        self._prog_txt.configure(text=f"Complete  ·  {op} open port(s) found")
        self._status(f"Done — {op} open, {cl} closed, {fi} filtered  ({elapsed:.1f}s)", GREEN)
        self._start_btn.configure(state="normal")
        self._stop_btn.configure(state="disabled")

        # Update OS label and all open-port rows with the OS guess
        if os_guess:
            self._os_lbl.configure(text=f"  OS: {os_guess}")
            for r in self._results:
                if r["status"] == "Open":
                    r["os"] = os_guess
        else:
            self._os_lbl.configure(text="  OS: Could not determine")

        self._show_summary(op, cl, fi, elapsed, os_guess)

    # ─────────────────────────────────────────────────────────────────────────
    #  Summary popup
    # ─────────────────────────────────────────────────────────────────────────

    def _show_summary(self, op, cl, fi, elapsed, os_guess):
        win = ctk.CTkToplevel(self)
        win.title("Scan Results")
        win.geometry("520x480")
        win.resizable(False, False)
        win.configure(fg_color=BG)
        win.grab_set(); win.lift(); win.focus_force()

        try:
            import tkinter as tk
            win.configure(menu=tk.Menu(win, tearoff=0))
        except Exception:
            pass

        # Header
        hf = ctk.CTkFrame(win, fg_color=PANEL,
                          border_color=BORDER, border_width=1, height=56)
        hf.pack(fill="x"); hf.pack_propagate(False)
        ctk.CTkLabel(hf, text="✔  Scan Complete",
                     font=("Segoe UI", 16, "bold"), text_color=GREEN
                     ).pack(side="left", padx=20, pady=14)
        ctk.CTkLabel(hf, text=f"{elapsed:.1f}s",
                     font=F_MONO, text_color=MUTED
                     ).pack(side="right", padx=20)

        # Stat cards
        gf = ctk.CTkFrame(win, fg_color="transparent")
        gf.pack(fill="x", padx=16, pady=12)
        for col, (lab, val, clr) in enumerate([
            ("OPEN",    str(op),      GREEN),
            ("CLOSED",  str(cl),      MUTED),
            ("FILTERED",str(fi),      ORANGE),
            ("TOTAL",   str(op+cl+fi),ACCENT),
        ]):
            cf = ctk.CTkFrame(gf, fg_color=CARD,
                              border_color=BORDER, border_width=1,
                              corner_radius=8)
            cf.grid(row=0, column=col, padx=4, sticky="ew")
            gf.columnconfigure(col, weight=1)
            ctk.CTkLabel(cf, text=val,
                         font=("Consolas", 28, "bold"), text_color=clr
                         ).pack(pady=(12, 0))
            ctk.CTkLabel(cf, text=lab,
                         font=("Segoe UI", 10), text_color=MUTED
                         ).pack(pady=(0, 12))

        # OS detection result
        os_frame = ctk.CTkFrame(win, fg_color=CARD,
                                border_color=BORDER, border_width=1,
                                corner_radius=8, height=40)
        os_frame.pack(fill="x", padx=16, pady=(0, 10))
        os_frame.pack_propagate(False)
        ctk.CTkLabel(os_frame, text="🖥  OS Detected:",
                     font=("Segoe UI", 12, "bold"), text_color=PURPLE
                     ).pack(side="left", padx=14, pady=8)
        ctk.CTkLabel(os_frame, text=os_guess or "Unknown",
                     font=("Segoe UI", 12), text_color=TEXT
                     ).pack(side="left", padx=4)

        # Open ports list
        lf = ctk.CTkFrame(win, fg_color=PANEL,
                          border_color=BORDER, border_width=1, corner_radius=8)
        lf.pack(fill="both", expand=True, padx=16, pady=(0, 10))

        open_ports = [r for r in self._results if r["status"] == "Open"]
        if open_ports:
            ctk.CTkLabel(lf, text="  Open Ports Detected:",
                         font=("Segoe UI", 12, "bold"), text_color=ACCENT
                         ).pack(anchor="w", padx=10, pady=(8, 4))
            sc = ctk.CTkScrollableFrame(lf, fg_color="transparent", height=120)
            sc.pack(fill="both", expand=True, padx=6, pady=(0, 6))
            for r in open_ports:
                rf = ctk.CTkFrame(sc, fg_color=OPEN_ROW,
                                  height=28, corner_radius=4)
                rf.pack(fill="x", pady=2); rf.pack_propagate(False)
                banner_short = (r["banner"] or "")[:45]
                line = (f"  :{r['port']:<6}  {r['service'] or '—':<12}"
                        f"  {banner_short}")
                ctk.CTkLabel(rf, text=line, font=("Consolas", 12),
                             text_color=GREEN).pack(side="left", padx=6)
        else:
            ctk.CTkLabel(lf, text="No open ports found in this range.",
                         font=F_BODY, text_color=MUTED
                         ).pack(expand=True, pady=30)

        ctk.CTkButton(win, text="Close", command=win.destroy,
                      fg_color="#1a6b35", hover_color="#25a04e",
                      text_color=TEXT, font=F_HEAD,
                      width=130, height=38, corner_radius=8
                      ).pack(pady=(0, 14))

    # ─────────────────────────────────────────────────────────────────────────
    #  Clear / Export
    # ─────────────────────────────────────────────────────────────────────────

    def _clear(self):
        for r in self._rows: r.destroy()
        self._rows.clear()
        for k in ("open", "closed", "filtered", "scanned"):
            self._sv[k].configure(text="0")
        self._sv["total"].configure(text="—")
        self._sv["elapsed"].configure(text="0s")
        self._pbar.set(0)
        self._pct_txt.configure(text="0%")
        self._prog_txt.configure(text="Ready.")
        self._resolved_lbl.configure(text="")
        self._os_lbl.configure(text="")
        self._status("Cleared.")

    def _export(self):
        data = [r for r in self._results if r["status"] == "Open"]
        if not data:
            messagebox.showinfo("Export", "No open ports to export.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile="scan_results.csv")
        if not path:
            return
        try:
            fields = ["port", "status", "service", "banner", "latency", "os"]
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
                w.writeheader()
                w.writerows(data)
            messagebox.showinfo("Exported",
                                f"Saved {len(data)} open port(s) to:\n{path}")
        except Exception as e:
            messagebox.showerror("Error", str(e))


# =============================================================================
if __name__ == "__main__":
    import sys

    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    app = PortScannerApp()
    app.mainloop()
