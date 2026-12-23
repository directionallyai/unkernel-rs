#!/usr/bin/env python3
"""Boot the Directionally machines image with this host's unkernel-rs and check it answers (`serve`, NDJSON on stdio).

    python3 -I rootfs/host_probe.py <unkernel-rs binary> <rootfs-std-aarch64.erofs>

Checks: aarch64, Alpine 3.22, 100 KB of stdin, exit status, 3 MB of output, python3, open egress to the host's own
loopback service (--net --allow-lan), a timeout that kills the command's children. Exit status 1 on any failure.
"""
import json
import platform
import socket
import subprocess
import sys
import threading
import time

binary, image = sys.argv[1], sys.argv[2]
failures = []


def check(label, ok, seen=""):
    print(f"{'PASS' if ok else 'FAIL'}  {label}" + ("" if ok else f"\n      -> {str(seen)[:600]}"), flush=True)
    if not ok:
        failures.append(label)


# A service on this host's own address, to show --allow-lan reaches the host network.
server = socket.socket()
server.bind(("0.0.0.0", 0))
server.listen(5)
port = server.getsockname()[1]


def serve_http():
    while True:
        try:
            conn, _ = server.accept()
        except OSError:
            return
        conn.recv(4096)
        conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
        conn.close()


threading.Thread(target=serve_http, daemon=True).start()
print(f"host {platform.system()}-{platform.machine()} ({platform.platform()})", flush=True)
proc = subprocess.Popen([binary, "serve", "--net", "--allow-lan", "--cpus", "2", "--mem", "512", "--distro-file", image],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
stderr_tail = []
threading.Thread(target=lambda: [stderr_tail.append(l) for l in proc.stderr], daemon=True).start()
counter = [0]


def call(req, timeout=240):
    counter[0] += 1
    req = dict(req, id=counter[0])
    proc.stdin.write(json.dumps(req) + "\n")
    proc.stdin.flush()
    deadline = time.time() + timeout
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            return {"error": "serve exited: " + "".join(stderr_tail[-5:])}
        data = json.loads(line)
        if data.get("id") == req["id"] and "event" not in data:
            return data
    return {"error": "no reply"}


started = time.time()
r = call({"program": "uname", "args": ["-m"]})
check("boots and runs uname -m = aarch64", r.get("stdout", "").strip() == "aarch64", r)
print(f"      first reply {time.time() - started:.1f}s", flush=True)
if not failures:
    r = call({"cmd": ". /etc/os-release && echo $VERSION_ID"})
    check("userland is Alpine 3.22", r.get("stdout", "").startswith("3.22"), r)
    r = call({"cmd": "cat > /tmp/f; wc -c < /tmp/f", "input": "x" * 100000})
    check("100 KB of stdin arrives", r.get("stdout", "").strip() == "100000", r)
    r = call({"cmd": "exit 7"})
    check("exit status passes through", r.get("exit_code") == 7, r)
    r = call({"cmd": "head -c 3000000 /dev/zero | tr '\\0' y | wc -c"})
    check("3 MB of guest output", r.get("stdout", "").strip() == "3000000", r)
    r = call({"cmd": "python3 -c 'import json,sqlite3;print(json.dumps(1))'"})
    check("python3 and sqlite3 run", r.get("stdout", "").strip() == "1", r)
    r = call({"cmd": f"wget -qO- -T10 http://10.0.2.2:{port}/ 2>&1 | head -c 20"})
    check("guest reaches a service on the host (gateway 10.0.2.2)", "ok" in r.get("stdout", ""), r)
    r = call({"cmd": "(sleep 300 & echo $! > /tmp/pid; sleep 300)", "timeout_ms": 3000})
    check("timeout is reported", "timed out" in str(r.get("error", "")), r)
    r = call({"cmd": "kill -0 $(cat /tmp/pid) 2>/dev/null; echo rc=$?"})
    check("the timed-out command's child is gone", "rc=1" in r.get("stdout", ""), r)
try:
    proc.stdin.write(json.dumps({"shutdown": True}) + "\n")
    proc.stdin.flush()
    proc.wait(10)
except Exception:
    proc.kill()
print(f"\n{'FAILED: ' + ', '.join(failures) if failures else 'all checks passed'}", flush=True)
sys.exit(1 if failures else 0)
