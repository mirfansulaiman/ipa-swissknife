#!/usr/bin/env python3
"""Host driver for the decrypt agent.

usage: dump.py HOST BUNDLE_ID AGENT_JS OUT_DIR [SETTLE_SECONDS]

Spawns the app on the Frida server at HOST, loads the agent, and writes each
module's decrypted range to OUT_DIR/<index>.bin. Prints one JSON object per
line on stdout. The app is killed afterwards; it is never uninstalled.
"""
import json
import os
import sys
import time

import frida


def out(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main():
    host, bundle, agent_path, out_dir = sys.argv[1:5]
    settle = float(sys.argv[5]) if len(sys.argv) > 5 else 3.0
    os.makedirs(out_dir, exist_ok=True)
    with open(agent_path, "r", encoding="utf-8") as f:
        source = f.read()

    device = frida.get_device_manager().add_remote_device(host)
    pid = device.spawn([bundle])
    session = device.attach(pid)
    script = session.create_script(source)
    files = {}

    def on_message(message, data):
        if message.get("type") == "error":
            out({"type": "error", "message": message.get("description", "agent error")})
            return
        payload = message.get("payload") or {}
        if payload.get("t") != "chunk" or data is None:
            return
        idx = payload["index"]
        path = os.path.join(out_dir, "%d.bin" % idx)
        mode = "wb" if payload["off"] == 0 else "ab"
        with open(path, mode) as fh:
            fh.write(data)
        files[idx] = payload
        if payload["last"]:
            out({
                "type": "module",
                "path": payload["path"],
                "cputype": payload["cputype"],
                "cpusubtype": payload["cpusubtype"],
                "cryptoff": payload["cryptoff"],
                "cryptsize": payload["cryptsize"],
                "file": path,
            })

    script.on("message", on_message)
    script.load()
    device.resume(pid)
    time.sleep(settle)
    try:
        count = script.exports_sync.dump()
        out({"type": "done", "modules": count})
    finally:
        try:
            device.kill(pid)
        except Exception:
            pass


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # reported once, parsed by the caller
        out({"type": "fatal", "message": str(exc)})
        sys.exit(1)
