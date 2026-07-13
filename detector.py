import os
import math
import time
import psutil
import logging
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from collections import defaultdict
from rich.console import Console
from rich.table import Table
from rich import print as rprint

console = Console()

# ── CONFIG ──────────────────────────────────────────────
WATCH_DIR         = "./test_targets"
CANARY_DIR        = "./canary_files"
LOG_FILE          = "./logs/detections.log"
ENTROPY_THRESHOLD = 7.2
FREQ_THRESHOLD    = 10
TIME_WINDOW       = 5
# ────────────────────────────────────────────────────────

logging.basicConfig(filename=LOG_FILE, level=logging.INFO,
                    format="%(asctime)s - %(message)s")

modification_tracker = defaultdict(list)
alerted_pids = set()


def shannon_entropy(filepath):
    try:
        with open(filepath, "rb") as f:
            data = f.read()
        if not data:
            return 0
        freq = defaultdict(int)
        for byte in data:
            freq[byte] += 1
        entropy = 0
        for count in freq.values():
            p = count / len(data)
            entropy -= p * math.log2(p)
        return round(entropy, 4)
    except:
        return 0


def kill_process(pid):
    try:
        proc = psutil.Process(pid)
        proc.kill()
        rprint(f"[bold red][!] Process {pid} ({proc.name()}) KILLED[/bold red]")
        logging.info(f"KILLED PID {pid}")
    except Exception as e:
        rprint(f"[yellow]Could not kill PID {pid}: {e}[/yellow]")


def isolate_network():
    import platform
    if platform.system() == "Windows":
        os.system("netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound")
        rprint("[bold red][!] NETWORK ISOLATED via Windows Firewall[/bold red]")
    logging.info("NETWORK ISOLATED")


def alert_and_respond(filepath, reason, pid=None):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    console.rule("[bold red]🚨 RANSOMWARE DETECTED 🚨[/bold red]")
    rprint(f"[red]Time     :[/red] {timestamp}")
    rprint(f"[red]File     :[/red] {filepath}")
    rprint(f"[red]Reason   :[/red] {reason}")
    rprint(f"[red]PID      :[/red] {pid if pid else 'Unknown'}")
    logging.info(f"ALERT | File: {filepath} | Reason: {reason} | PID: {pid}")

    if pid and pid not in alerted_pids:
        alerted_pids.add(pid)
        kill_process(pid)
        isolate_network()


def get_file_pid(filepath):
    for proc in psutil.process_iter(['pid', 'name', 'open_files']):
        try:
            files = proc.info.get('open_files') or []
            for f in files:
                if filepath in f.path:
                    return proc.info['pid']
        except:
            continue
    return None


class RansomwareHandler(FileSystemEventHandler):

    def on_modified(self, event):
        if event.is_directory:
            return
        filepath = event.src_path

        # Canary Check
        if CANARY_DIR.replace("./", "") in filepath:
            pid = get_file_pid(filepath)
            alert_and_respond(filepath, "CANARY FILE TOUCHED", pid)
            return

        # Entropy Check
        entropy = shannon_entropy(filepath)
        if entropy >= ENTROPY_THRESHOLD:
            pid = get_file_pid(filepath)
            alert_and_respond(filepath, f"HIGH ENTROPY ({entropy})", pid)
            return

        # Frequency Check
        now = time.time()
        modification_tracker[filepath].append(now)
        modification_tracker[filepath] = [
            t for t in modification_tracker[filepath]
            if now - t <= TIME_WINDOW
        ]
        if len(modification_tracker[filepath]) >= FREQ_THRESHOLD:
            pid = get_file_pid(filepath)
            alert_and_respond(
                filepath,
                f"HIGH FREQUENCY ({len(modification_tracker[filepath])} changes in {TIME_WINDOW}s)",
                pid
            )

    def on_deleted(self, event):
        if event.is_directory:
            return
        filepath = event.src_path
        now = time.time()
        modification_tracker["__deletions__"].append(now)
        recent = [t for t in modification_tracker["__deletions__"]
                  if now - t <= TIME_WINDOW]
        modification_tracker["__deletions__"] = recent
        if len(recent) >= 5:
            alert_and_respond(filepath, f"MASS DELETION ({len(recent)} files in {TIME_WINDOW}s)")


def print_dashboard():
    table = Table(title="🛡️  Ransomware Detection System — ACTIVE", style="bold green")
    table.add_column("Parameter", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("Watching Directory", WATCH_DIR)
    table.add_row("Canary Directory", CANARY_DIR)
    table.add_row("Entropy Threshold", str(ENTROPY_THRESHOLD))
    table.add_row("Frequency Threshold", f"{FREQ_THRESHOLD} changes / {TIME_WINDOW}s")
    table.add_row("Log File", LOG_FILE)
    table.add_row("Status", "[green]MONITORING[/green]")
    console.print(table)


if __name__ == "__main__":
    print_dashboard()
    observer = Observer()
    handler = RansomwareHandler()
    observer.schedule(handler, WATCH_DIR, recursive=True)
    observer.schedule(handler, CANARY_DIR, recursive=True)
    observer.start()
    rprint("\n[green][+] System is live. Press Ctrl+C to stop.[/green]\n")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()