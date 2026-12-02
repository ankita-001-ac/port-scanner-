#!/usr/bin/env python3
"""
myport - TCP connect port scanner with a clean terminal UI. Standard library only.
Use only on systems you own or are explicitly authorized to test.

Interactive:  python myport.py
Direct:       python myport.py -t 127.0.0.1 -p 1-1024 -o report.html
Presets:      -p common | top1000 | all
Banners:      add -b to read service banners from open ports
Reports:      -o file.json | file.csv | file.html
"""

import argparse
import concurrent.futures as cf
import csv
import errno
import html
import ipaddress
import json
import os
import shutil
import socket
import sys
import time
import webbrowser
from datetime import datetime

VERSION = "1.4"

COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 111, 123, 135, 137,
    138, 139, 143, 161, 179, 389, 443, 445, 465, 514, 587, 631, 636,
    993, 995, 1433, 1521, 1723, 1883, 2049, 2375, 3306, 3389, 4444,
    5432, 5900, 5985, 6379, 8000, 8008, 8080, 8443, 9000, 9200, 27017,
]
PRESETS = {
    "common": lambda: sorted(COMMON_PORTS),
    "top1000": lambda: list(range(1, 1001)),
    "all": lambda: list(range(1, 65536)),
}
HTTP_PORTS = {80, 8000, 8008, 8080, 9000}
CLOSED_ERRNOS = {errno.ECONNREFUSED, errno.ECONNRESET}

# Defensive hints: services that are risky when reachable from a network.
RISKY = {
    21: "FTP sends passwords in clear text",
    23: "Telnet is unencrypted, use SSH instead",
    69: "TFTP has no authentication",
    111: "RPC portmapper is exposed",
    135: "Windows RPC is exposed",
    139: "NetBIOS is exposed",
    445: "SMB is exposed, a common attack target",
    1433: "SQL Server is reachable from the network",
    1521: "Oracle database is reachable from the network",
    1883: "MQTT broker, check that it needs a login",
    2049: "NFS is exposed",
    2375: "Docker API without TLS can give full host control",
    3306: "MySQL is reachable from the network",
    3389: "RDP is exposed, restrict it or use a VPN",
    4444: "Port often used by debuggers and backdoors",
    5432: "PostgreSQL is reachable from the network",
    5900: "VNC is exposed, check that it needs a password",
    5985: "WinRM is exposed",
    6379: "Redis is often left without a password",
    9200: "Elasticsearch is exposed",
    27017: "MongoDB is reachable from the network",
}

# ---------------------------------------------------------------- styling --
# Colour, bold and animation switch off when output is piped, when NO_COLOR
# is set, or when --plain is passed.

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except (AttributeError, OSError):
    pass

if os.name == "nt":
    os.system("")  # enables ANSI escape codes on Windows 10+

TTY = sys.stdout.isatty()
STYLE = TTY and not os.environ.get("NO_COLOR")
ANIMATE = STYLE


def paint(text, code):
    return f"\033[{code}m{text}\033[0m" if STYLE else text


def bold(t):   return paint(t, "1")
def accent(t): return paint(t, "1;95")
def dim(t):    return paint(t, "1;90")
def good(t):   return paint(t, "1;92")
def warn(t):   return paint(t, "1;93")
def bad(t):    return paint(t, "1;91")
def shade(t, n): return paint(t, f"1;38;5;{n}")


def clear_line():
    if TTY:
        sys.stdout.write("\r\033[K")


def fmt_time(seconds):
    seconds = int(seconds)
    return f"{seconds // 60}m{seconds % 60:02d}s" if seconds >= 60 else f"{seconds}s"


# --------------------------------------------------------------------- ui --

GLYPHS = {
    "M": ["███╗   ███╗", "████╗ ████║", "██╔████╔██║", "██║╚██╔╝██║", "██║ ╚═╝ ██║", "╚═╝     ╚═╝"],
    "Y": ["██╗   ██╗", "╚██╗ ██╔╝", " ╚████╔╝ ", "  ╚██╔╝  ", "   ██║   ", "   ╚═╝   "],
    "P": ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔═══╝ ", "██║     ", "╚═╝     "],
    "O": [" ██████╗ ", "██╔═══██╗", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
    "R": ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██║  ██║", "╚═╝  ╚═╝"],
    "T": ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "],
}
GRADIENT = [177, 141, 105, 69, 39, 45]  # lavender to cyan


def logo_lines():
    rows = []
    for i in range(6):
        rows.append("".join(GLYPHS[c][i].ljust(len(GLYPHS[c][0])) for c in "MYPORT"))
    return rows


def type_out(text, delay=0.012):
    if not ANIMATE:
        print(text)
        return
    for ch in text:
        sys.stdout.write(ch)
        sys.stdout.flush()
        time.sleep(delay)
    print()


def show_logo():
    """ASCII logo with a gradient. Skipped when output is piped."""
    if not TTY:
        return
    cols = shutil.get_terminal_size((80, 24)).columns
    print()
    if cols >= 62:
        for line, color in zip(logo_lines(), GRADIENT):
            print("  " + shade(line, color))
            if ANIMATE:
                time.sleep(0.05)
    else:
        print(f"  {accent('MYPORT')}")
    print()
    sys.stdout.write("  ")
    type_out(dim(f"tcp port scanner  ·  v{VERSION}"))
    sys.stdout.write("  ")
    type_out(dim("scan only systems you own or are authorized to test"), 0.006)
    print()


def row(*parts):
    """Builds a (plain, styled) pair from (text, style_fn) parts for box()."""
    return "".join(t for t, _ in parts), "".join(f(t) for t, f in parts)


def box(rows, title="", color=accent):
    """Rounded panel. Widths come from the plain text so colours don't break it."""
    inner = max([len(p) for p, _ in rows] + [len(title) + 6, 46])
    head = f"─ {title} " if title else "─"
    lines = [color("╭" + head + "─" * (inner + 2 - len(head)) + "╮")]
    for plain, styled in rows:
        lines.append(color("│") + " " + styled + " " * (inner - len(plain)) + " " + color("│"))
    lines.append(color("╰" + "─" * (inner + 2) + "╯"))
    return "\n".join("  " + line for line in lines)


SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


# ----------------------------------------------------------------- parsing --

def parse_ports(text):
    """Accepts 'common', 'top1000', 'all', or values like 22,80,443 / 1-1024."""
    text = text.strip().lower()
    if text in PRESETS:
        return PRESETS[text]()

    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                low, high = part.split("-", 1)
                start, end = int(low), int(high)
            else:
                start = end = int(part)
        except ValueError:
            raise ValueError(f"Invalid port or range: '{part}'")
        if start > end:
            raise ValueError(f"Range starts after it ends: {part}")
        if start < 1 or end > 65535:
            raise ValueError("Ports must be between 1 and 65535.")
        ports.update(range(start, end + 1))

    if not ports:
        raise ValueError("No ports were provided.")
    return sorted(ports)


def bounded(kind, low, high, label):
    def parse(text):
        try:
            value = kind(text)
        except ValueError:
            raise ValueError(f"{label} must be a number.")
        if not low <= value <= high:
            raise ValueError(f"{label} must be between {low} and {high}.")
        return value
    return parse


def parse_yes_no(text):
    text = text.strip().lower()
    if text in ("y", "yes"):
        return True
    if text in ("n", "no"):
        return False
    raise ValueError("Answer y or n.")


parse_timeout = bounded(float, 0.1, 10, "Timeout")
parse_workers = bounded(int, 1, 500, "Workers")


def resolve(target):
    """Returns (address_family, ip). Supports IPv4 and IPv6."""
    try:
        info = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError(f"Could not resolve '{target}'.")
    family, _, _, _, sockaddr = info[0]
    return family, sockaddr[0]


def is_local(ip):
    addr = ipaddress.ip_address(ip.split("%")[0])
    return addr.is_private or addr.is_loopback or addr.is_link_local


# ---------------------------------------------------------------- scanning --

def service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def grab_banner(sock, port, wait):
    """Reads a short banner from an open port. Sends a HEAD request on HTTP ports."""
    try:
        sock.settimeout(wait)
        if port in HTTP_PORTS:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        data = sock.recv(512)
    except OSError:
        return ""
    lines = data.decode("utf-8", "replace").strip().splitlines()
    if not lines:
        return ""
    line = lines[0]
    if port in HTTP_PORTS:
        for candidate in lines:
            if candidate.lower().startswith("server:"):
                line = candidate
                break
    return "".join(ch for ch in line if ch.isprintable()).strip()[:60]


def scan_one(family, ip, port, timeout, banner):
    """Returns (port, state, latency_ms, banner). State: open | closed | filtered."""
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    started = time.perf_counter()
    try:
        code = sock.connect_ex((ip, port))
        ms = round((time.perf_counter() - started) * 1000, 1)
        if code == 0:
            text = grab_banner(sock, port, min(timeout, 1.0)) if banner else ""
            return port, "open", ms, text
        return port, ("closed" if code in CLOSED_ERRNOS else "filtered"), ms, ""
    except OSError:  # includes socket.timeout
        return port, "filtered", None, ""
    finally:
        sock.close()


def run_scan(target, ports, timeout, workers, banner=False):
    family, ip = resolve(target)
    total = len(ports)
    counts = {"open": 0, "closed": 0, "filtered": 0}
    found = []

    rows = [
        row(("target   ", dim), (target, bold), (f"  ({ip})", dim)),
        row(("ports    ", dim), (str(total), bold), ("   timeout ", dim),
            (f"{timeout}s", bold), ("   workers ", dim), (str(workers), bold)),
    ]
    if banner:
        rows.append(row(("banners  ", dim), ("on", good)))
    print()
    print(box(rows, "scan"))
    print(f"  {dim('Ctrl+C to stop')}")
    print()

    step = max(1, total // 100)
    done = 0
    interrupted = False
    started = time.perf_counter()
    pool = cf.ThreadPoolExecutor(max_workers=workers)

    def draw_progress():
        if not TTY:
            return
        spent = time.perf_counter() - started
        eta = ""
        if done < total and spent > 1:
            eta = f"  eta {fmt_time(spent / done * (total - done))}"
        width = 24
        fill = width * done // total
        bar = accent("━" * fill) + dim("─" * (width - fill))
        spin = accent(SPINNER[int(spent * 12) % len(SPINNER)])
        sys.stdout.write(
            f"\r\033[K  {spin} {bar} {bold(f'{done * 100 // total:>3}%')}  "
            f"{dim(f'{done}/{total}{eta}')}  {good(str(counts['open']))} {dim('open')}"
        )
        sys.stdout.flush()

    try:
        futures = [pool.submit(scan_one, family, ip, p, timeout, banner) for p in ports]
        for future in cf.as_completed(futures):
            port, state, ms, text = future.result()
            done += 1
            counts[state] += 1

            if state == "open":
                svc = service_name(port)
                found.append({"port": port, "state": "open", "service": svc,
                              "latency_ms": ms, "banner": text,
                              "note": RISKY.get(port, "")})
                clear_line()
                dot = warn("●") if port in RISKY else good("●")
                line = f"  {dot} {bold(f'{port:>5}/tcp')}  {bold(f'{svc:<14}')}{dim(f'{ms} ms')}"
                if text:
                    line += f"  {dim(text)}"
                print(line)
                draw_progress()
            elif done % step == 0 or done == total:
                draw_progress()
    except KeyboardInterrupt:
        interrupted = True
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    clear_line()
    elapsed = round(time.perf_counter() - started, 2)
    rate = round(done / elapsed) if elapsed > 0 else done
    found.sort(key=lambda r: r["port"])

    if not found:
        print(f"  {dim('No open ports found.')}")
    print()
    sep = ("  ·  ", dim)
    print(box([
        row((str(counts["open"]), good), (" open", bold), sep,
            (str(counts["closed"]), bold), (" closed", bold), sep,
            (str(counts["filtered"]), bold), (" filtered", bold)),
        row((f"{elapsed}s", dim), sep, (f"{rate} ports/s", dim)),
    ], "stopped" if interrupted else "done", warn if interrupted else good))

    flagged = [r for r in found if r["note"]]
    if flagged:
        print()
        print(box([
            row(("! ", warn), (f"{r['port']:>5}/tcp  ", bold), (r["note"], bold))
            for r in flagged
        ], "heads up", warn))
    print()

    return {
        "target": target,
        "resolved_ip": ip,
        "scan_type": "TCP connect",
        "started_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "duration_seconds": elapsed,
        "completed": not interrupted,
        "summary": counts,
        "results": found,
    }


# ----------------------------------------------------------------- reports --

HTML_TEMPLATE = """<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>myport · __TARGET__</title>
<style>
:root{--bg:#fff;--fg:#1a1a1a;--mut:#6b6b6b;--line:#e8e8e8;--acc:#7c3aed;--ok:#15803d;--warn:#b45309}
@media(prefers-color-scheme:dark){:root{--bg:#111;--fg:#f2f2f2;--mut:#9a9a9a;--line:#2a2a2a;--acc:#a78bfa;--ok:#4ade80;--warn:#fbbf24}}
body{margin:0;background:var(--bg);color:var(--fg);font:500 15px/1.6 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:780px;margin:0 auto;padding:56px 20px}
h1{font-size:22px;margin:0;font-weight:500}h1 span{color:var(--acc)}
.sub{color:var(--mut);margin:4px 0 28px;font-size:14px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-bottom:32px}
.stat{border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.stat b{display:block;font-size:28px;font-weight:500}.stat small{color:var(--mut)}
table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;color:var(--mut);font-weight:500;padding:8px 10px;border-bottom:1px solid var(--line)}
td{padding:11px 10px;border-bottom:1px solid var(--line);vertical-align:top}
.port{color:var(--ok)}.warn{color:var(--warn)}.mut{color:var(--mut)}
.wrap{overflow-x:auto}
footer{margin-top:36px;color:var(--mut);font-size:12px}
</style>
<main>
<h1><span>myport</span> report</h1>
<p class="sub">__TARGET__ (__IP__) · __WHEN__ · __DURATION__s · __STATUS__</p>
<div class="stats">
<div class="stat"><b class="port">__OPEN__</b><small>open</small></div>
<div class="stat"><b>__CLOSED__</b><small>closed</small></div>
<div class="stat"><b>__FILTERED__</b><small>filtered</small></div>
<div class="stat"><b class="warn">__FLAGGED__</b><small>need attention</small></div>
</div>
<div class="wrap">__TABLE__</div>
<footer>Generated by myport v__VERSION__. TCP connect scan, authorized use only.</footer>
</main>
</html>
"""


def build_html(report):
    esc = html.escape
    rows = []
    for r in report["results"]:
        note = f'<span class="warn">{esc(r["note"])}</span>' if r.get("note") else ""
        detail = esc(r.get("banner", ""))
        rows.append(
            f'<tr><td class="port">{r["port"]}/tcp</td><td>{esc(r["service"])}</td>'
            f'<td class="mut">{r["latency_ms"]} ms</td><td class="mut">{detail}</td>'
            f"<td>{note}</td></tr>"
        )
    if rows:
        table = ("<table><tr><th>Port</th><th>Service</th><th>Latency</th>"
                 "<th>Banner</th><th>Notes</th></tr>" + "".join(rows) + "</table>")
    else:
        table = '<p class="mut">No open ports found.</p>'

    s = report["summary"]
    values = {
        "TARGET": esc(report["target"]), "IP": esc(report["resolved_ip"]),
        "WHEN": esc(report["started_at"].replace("T", " ")),
        "DURATION": str(report["duration_seconds"]),
        "STATUS": "complete" if report["completed"] else "stopped early",
        "OPEN": str(s["open"]), "CLOSED": str(s["closed"]),
        "FILTERED": str(s["filtered"]),
        "FLAGGED": str(sum(1 for r in report["results"] if r.get("note"))),
        "TABLE": table, "VERSION": VERSION,
    }
    page = HTML_TEMPLATE
    for key, value in values.items():
        page = page.replace(f"__{key}__", value)
    return page


def save_results(report, filename):
    """Saves .json, .csv, or .html. Returns True on success."""
    try:
        lower = filename.lower()
        if lower.endswith(".csv"):
            with open(filename, "w", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(
                    fh, fieldnames=["port", "state", "service", "latency_ms",
                                    "banner", "note"])
                writer.writeheader()
                writer.writerows(report["results"])
        elif lower.endswith((".html", ".htm")):
            with open(filename, "w", encoding="utf-8") as fh:
                fh.write(build_html(report))
        else:
            with open(filename, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2)
        print(f"  {good('✓')} {bold('Saved to ' + filename)}\n")
        return True
    except OSError as exc:
        print(f"  {bad('✗')} {bold('Could not save: ' + str(exc))}\n")
        return False


# ------------------------------------------------------------- interactive --

def ask(prompt, default=None, parse=str):
    """Prompt until the input is valid. Ctrl+C / Ctrl+D exits cleanly."""
    suffix = f" {dim(f'[{default}]')}" if default is not None else ""
    while True:
        try:
            raw = input(f"  {bold(prompt)}{suffix} {accent('❯')} ").strip()
        except EOFError:
            raise KeyboardInterrupt
        if not raw and default is not None:
            raw = str(default)
        try:
            return parse(raw)
        except ValueError as exc:
            print(f"    {bad(str(exc))}")


def valid_target(text):
    if not text:
        raise ValueError("A target is required.")
    resolve(text)
    return text


def prompt_config():
    while True:
        target = ask("Target", "127.0.0.1", valid_target)
        ip = resolve(target)[1]
        if is_local(ip):
            break
        if ask(f"Do you have permission to scan {ip}? (y/n)", "n", parse_yes_no):
            break
        print(f"    {dim('Pick another target.')}")

    print()
    print(box([
        row(("1  ", accent), ("common ports", bold), ("   50 ports", dim)),
        row(("2  ", accent), ("first 1,000", bold), ("    ports 1-1000", dim)),
        row(("3  ", accent), ("everything", bold), ("     all 65,535 ports", dim)),
        row(("4  ", accent), ("custom", bold), ("         pick your own", dim)),
    ], "profile"))
    print()
    while True:
        choice = ask("Profile", "1")
        if choice in ("1", "2", "3"):
            ports = PRESETS[("common", "top1000", "all")[int(choice) - 1]]()
            break
        if choice == "4":
            ports = ask("Ports (e.g. 22,80,443 or 1-1024)", parse=parse_ports)
            break
        print(f"    {bad('Choose 1, 2, 3, or 4.')}")

    timeout, workers, banner = 0.7, 100, False
    if ask("Advanced options? (y/n)", "n", parse_yes_no):
        timeout = ask("Timeout (s)", timeout, parse_timeout)
        workers = ask("Workers", workers, parse_workers)
        banner = ask("Read service banners? (y/n)", "n", parse_yes_no)

    return {"target": target, "ports": ports, "timeout": timeout,
            "workers": workers, "banner": banner}


def interactive():
    show_logo()
    config = None
    while True:
        if config is None:
            config = prompt_config()
        report = run_scan(**config)

        while True:
            print(f"  {accent('s')} {bold('save')}   {accent('r')} {bold('rescan')}   "
                  f"{accent('n')} {bold('new target')}   {accent('q')} {bold('quit')}")
            action = ask("Next", "q").lower()
            if action in ("s", "save"):
                stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
                name = ask("Filename (.html, .json or .csv)", f"scan-{stamp}.html")
                if "." not in os.path.basename(name):
                    name += ".html"
                if save_results(report, name) and name.lower().endswith((".html", ".htm")):
                    if ask("Open report in browser? (y/n)", "y", parse_yes_no):
                        webbrowser.open("file://" + os.path.abspath(name))
            elif action in ("r", "rescan"):
                break
            elif action in ("n", "new"):
                config = None
                print()
                break
            elif action in ("q", "quit"):
                print(f"\n  {dim('Stay safe.')}\n")
                return
            else:
                print(f"    {bad('Choose s, r, n, or q.')}")


# -------------------------------------------------------------------- main --

def main():
    global STYLE, ANIMATE
    parser = argparse.ArgumentParser(
        description="myport: TCP connect scanner for authorized testing.",
        epilog="Run with no arguments for interactive mode.",
    )
    parser.add_argument("-t", "--target", help="target IP address or hostname")
    parser.add_argument("-p", "--ports",
                        help='ports: "22,80,443", "1-1024", or common|top1000|all '
                             "(default: common)")
    parser.add_argument("--timeout", type=float, default=0.7,
                        help="per-port timeout in seconds (default: 0.7)")
    parser.add_argument("-w", "--workers", type=int, default=100,
                        help="parallel workers, 1-500 (default: 100)")
    parser.add_argument("-b", "--banner", action="store_true",
                        help="read service banners from open ports")
    parser.add_argument("-o", "--output",
                        help="save report to a .html, .json or .csv file")
    parser.add_argument("--no-anim", action="store_true",
                        help="skip the intro animation")
    parser.add_argument("--plain", action="store_true",
                        help="disable colour, bold and animation")
    args = parser.parse_args()

    if args.plain:
        STYLE = ANIMATE = False
    if args.no_anim:
        ANIMATE = False
    if args.ports and not args.target:
        parser.error("--ports requires --target (or run with no arguments).")

    try:
        if not args.target:
            interactive()
            return

        show_logo()
        ports = parse_ports(args.ports or "common")
        timeout = parse_timeout(args.timeout)
        workers = parse_workers(args.workers)
        report = run_scan(args.target, ports, timeout, workers, args.banner)
        if args.output:
            save_results(report, args.output)
        if not report["completed"]:
            sys.exit(130)
    except ValueError as exc:
        print(f"\n  {bad('Error:')} {bold(str(exc))}\n", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n  {dim('Cancelled.')}\n")
        sys.exit(130)


if __name__ == "__main__":
    main()
