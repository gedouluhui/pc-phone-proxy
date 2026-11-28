#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Run a bounded maintenance soak and optionally inject controlled faults."""
import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

import maintenance
import process_identity
import tun_mode


def write_json(path, data):
    temporary = Path(path).with_suffix(".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                         encoding="utf-8")
    os.replace(temporary, path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hours", type=float, default=24.0)
    parser.add_argument("--root", required=True)
    parser.add_argument("--interval", type=int, default=60)
    parser.add_argument("--inject-faults", action="store_true")
    args = parser.parse_args(argv)
    if args.hours <= 0 or args.interval <= 0:
        parser.error("hours and interval must be positive")
    root = Path(args.root)
    config = maintenance.load_config(root / "maintenance.json")
    runner = maintenance.MaintenanceRunner(root, config)
    report_path = root / "maintenance-soak.json"
    done_path = root / "maintenance-soak.DONE"
    started = time.time()
    deadline = started + args.hours * 3600
    report = {"schema": 1, "started_at": started, "hours": args.hours,
              "inject_faults": args.inject_faults, "runs": 0, "changes": 0,
              "events": [], "ok": False}
    node_fault_done = False
    supervisor_fault_done = False
    try:
        while time.time() < deadline:
            try:
                result = runner.run_once("auto")
                report["runs"] += 1
                report["changes"] += int(result.changed)
                report["last_message"] = result.message
            except Exception as error:
                report["events"].append({"at": time.time(), "type": "run_error",
                                         "error": type(error).__name__})
            elapsed = time.time() - started
            if args.inject_faults and not node_fault_done and elapsed >= 3600:
                node_fault_done = True
                try:
                    runner.route.switch("grok", "soak-invalid-node")
                    report["events"].append({"at": time.time(), "type": "grok_node_fault"})
                except Exception as error:
                    report["events"].append({"at": time.time(), "type": "fault_error",
                                             "error": type(error).__name__})
            if args.inject_faults and not supervisor_fault_done and elapsed >= 12 * 3600:
                supervisor_fault_done = True
                try:
                    pid_path = root / "tun_supervisor.pid"
                    record_path = root / "tun_supervisor.pid.identity.json"
                    record = process_identity.load_record(record_path)
                    if record and process_identity.terminate_record(record):
                        tun_mode.start_supervisor()
                        report["events"].append({"at": time.time(),
                                                 "type": "supervisor_restart"})
                except Exception as error:
                    report["events"].append({"at": time.time(), "type": "fault_error",
                                             "error": type(error).__name__})
            report["updated_at"] = time.time()
            write_json(report_path, report)
            time.sleep(max(1, args.interval))
        report["ok"] = True
    except KeyboardInterrupt:
        report["events"].append({"at": time.time(), "type": "interrupted"})
    except Exception as error:
        report["events"].append({"at": time.time(), "type": "fatal",
                                 "error": type(error).__name__})
    finally:
        report["finished_at"] = time.time()
        write_json(report_path, report)
        done_path.write_text("success\n" if report["ok"] else "failed\n", encoding="utf-8")
    print(json.dumps({"ok": report["ok"], "runs": report["runs"],
                      "changes": report["changes"], "events": len(report["events"])},
                     ensure_ascii=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
