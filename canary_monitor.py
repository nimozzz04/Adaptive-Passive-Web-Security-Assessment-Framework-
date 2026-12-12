"""Non-blocking canary-file monitoring for the Streamlit application.

This module detects file-system events on configured canary files. It does not
terminate processes, restore files, deploy a honeypot, or otherwise mitigate an
incident automatically.
"""

import os
import threading
from typing import Optional

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

MONITOR_DIR = "./protected_directory"
CANARY_FILES = ["000_canary_secure.txt", "aaa_canary_sys.docx"]

_observer: Optional[Observer] = None
_observer_lock = threading.RLock()


def create_canary_files():
    """Create the monitored directory and canary files when absent."""
    os.makedirs(MONITOR_DIR, exist_ok=True)
    for file_name in CANARY_FILES:
        file_path = os.path.join(MONITOR_DIR, file_name)
        if not os.path.exists(file_path):
            with open(file_path, "w", encoding="utf-8") as file_handle:
                file_handle.write("SYSTEM_PROTECTION_KEY_DO_NOT_MODIFY_OR_DELETE_1029384756")


def trigger_honeypot_mitigation(event_type, file_path):
    """Backward-compatible alert hook; this is detection only, not mitigation."""
    print("\n" + "=" * 60)
    print("[CANARY ALERT] Monitored canary file activity detected")
    print(f"Event Type: {event_type}")
    print(f"File: {file_path}")
    print("Action: Alert only. No process blocking or honeypot deployment is implemented.")
    print("=" * 60 + "\n")


class CanaryHandler(FileSystemEventHandler):
    """Report modifications/deletions of the configured canary files."""

    def on_modified(self, event):
        if not event.is_directory and os.path.basename(event.src_path) in CANARY_FILES:
            trigger_honeypot_mitigation("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory and os.path.basename(event.src_path) in CANARY_FILES:
            trigger_honeypot_mitigation("DELETED", event.src_path)


def start_canary_protection_background():
    """Start monitoring without blocking the caller (safe for Streamlit)."""
    global _observer
    with _observer_lock:
        if _observer is not None and _observer.is_alive():
            return {"status": "already_running", "directory": MONITOR_DIR}

        create_canary_files()
        observer = Observer()
        observer.schedule(CanaryHandler(), path=MONITOR_DIR, recursive=False)
        observer.start()
        _observer = observer
        return {"status": "running", "directory": MONITOR_DIR}


def stop_canary_protection():
    """Stop the background observer if it is running."""
    global _observer
    with _observer_lock:
        observer = _observer
        if observer is None or not observer.is_alive():
            _observer = None
            return {"status": "stopped", "already_stopped": True}
        observer.stop()
    observer.join(timeout=3)
    with _observer_lock:
        if not observer.is_alive():
            _observer = None
            return {"status": "stopped", "already_stopped": False}
    return {"status": "stopping", "already_stopped": False}


def is_canary_protection_running():
    with _observer_lock:
        return bool(_observer is not None and _observer.is_alive())


def start_canary_protection():
    """Retain the blocking command-line entry point for legacy CLI use."""
    result = start_canary_protection_background()
    if result["status"] == "already_running":
        print(f"Canary monitoring is already active on: {result['directory']}")
    else:
        print(f"Canary monitoring active on: {result['directory']}")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        stop_canary_protection()


if __name__ == "__main__":
    start_canary_protection()
