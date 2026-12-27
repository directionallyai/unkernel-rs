#!/usr/bin/env python3
"""Boot the Directionally machines image with this host's unkernel-rs and check it answers (`serve`, NDJSON on stdio).

    python3 -I rootfs/host_probe.py <unkernel-rs binary> <rootfs-std-aarch64.erofs>

Checks: aarch64, Alpine 3.22, 100 KB of stdin, exit status, 3 MB of output, python3, open egress to the host's own
loopback service (--net --allow-lan), a timeout that kills the command's children, the host key service
(`--key-service`: wrap/unwrap/names from the guest, nothing else reachable, keys not in the guest, audit file),
the host object-store proxy (`--store-proxy`: unauthenticated S3 from the guest, signed with the host's credentials, one bucket and prefix). Exit status 1 on any failure.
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
    import base64, hashlib, os as _os
    blob = _os.urandom(2_000_000)
    r = call({"program": "sh", "args": ["-c", "cat > /tmp/b; sha256sum < /tmp/b; cat /tmp/b"],
              "input_b64": base64.b64encode(blob).decode(), "binary": True, "max_output_bytes": 10_000_000})
    got = base64.b64decode(r.get("stdout_b64", ""))
    check("binary-safe stdin and stdout (base64)", got.startswith(hashlib.sha256(blob).hexdigest().encode()) and got.endswith(blob), {k: str(v)[:80] for k, v in r.items()})
    r = call({"cmd": "yes | head -c 5000000", "binary": True, "max_output_bytes": 1000})
    check("output past max_output_bytes is cut, not an error",
          r.get("stdout_truncated") is True and len(base64.b64decode(r.get("stdout_b64", ""))) == 1000 and r.get("exit_code") == 0, {k: str(v)[:80] for k, v in r.items()})
    r = call({"cmd": "exit 7"})
    check("exit status passes through", r.get("exit_code") == 7, r)
    r = call({"cmd": "head -c 3000000 /dev/zero | tr '\\0' y | wc -c"})
    check("3 MB of guest output", r.get("stdout", "").strip() == "3000000", r)
    r = call({"cmd": "python3 -c 'import json,sqlite3;print(json.dumps(1))'"})
    check("python3 and sqlite3 run", r.get("stdout", "").strip() == "1", r)
    r = call({"cmd": f"wget -qO- -T10 http://10.0.2.2:{port}/ 2>&1 | head -c 20"})
    check("guest reaches a service on the host (gateway 10.0.2.2)", "ok" in r.get("stdout", ""), r)
    r = call({"cmd": "walgit --version; git --version"})
    check("the image has walgit and a recent git", "walgit" in r.get("stdout", "") and r.get("exit_code") == 0, r)
    r = call({"cmd": "grep -a -c bucket_prefix /usr/bin/walgit"})
    check("walgit knows `store.bucket_prefix` (a plain key prefix under encryption)", r.get("stdout", "").strip() not in ("", "0"), r)
    r = call({"cmd": "git-lazy-mount --help | head -3; ls -l /dev/fuse"})
    check("the image has git-lazy-mount and /dev/fuse", "git-lazy-mount" in r.get("stdout", "") and "/dev/fuse" in r.get("stdout", "") and r.get("exit_code") == 0, r)
    r = call({"cmd": "git-lazy-mount --help 2>&1 | grep -c -E '^ +status|--wait'"})
    check("git-lazy-mount is the fork (lazy return: `status`, `--wait`)", r.get("stdout", "").strip() not in ("", "0") and r.get("exit_code") == 0, r)
    r = call({"cmd": "(sleep 300 & echo $! > /tmp/pid; sleep 300)", "timeout_ms": 3000})
    check("timeout is reported", "timed out" in str(r.get("error", "")), r)
    r = call({"cmd": "kill -0 $(cat /tmp/pid) 2>/dev/null; echo rc=$?"})
    check("the timed-out command's child is gone", "rc=1" in r.get("stdout", ""), r)
# The host's key service (`--key-service`): a guest wraps and unwraps a data key at 169.254.169.254, nothing else is
# reachable, the keys never reach the guest, and the audit file records the operations without them.
if not failures:
    import base64
    import os
    import tempfile

    master = "ab" * 32
    audit = os.path.join(tempfile.mkdtemp(), "keysvc-audit.jsonl")
    env = dict(os.environ, PROBE_KEYS=json.dumps({"acme/app": f"1:{master}"}))
    kp = subprocess.Popen([binary, "serve", "--cpus", "2", "--mem", "512", "--distro-file", image,
                           "--key-service", "PROBE_KEYS", "--key-service-audit", audit],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    script = r"""
import base64, json, os, urllib.request
B = "http://169.254.169.254"
def call(method, path, body=None, token=None):
    h = {"Authorization": "Bearer " + token} if token else {}
    r = urllib.request.Request(B + path, data=json.dumps(body).encode() if body is not None else None, method=method, headers=h)
    return json.load(urllib.request.urlopen(r, timeout=10))
tok = call("PUT", "/v1/token")["token"]
dek = os.urandom(32); aad = base64.b64encode(b"object").decode()
w = call("POST", "/v1/stores/acme/app/wrap", {"aad": aad, "dek": base64.b64encode(dek).decode()}, tok)
u = call("POST", "/v1/stores/acme/app/unwrap", {"aad": aad, "wrapped": w["wrapped"]}, tok)
n = call("POST", "/v1/stores/acme/app/names/encrypt", {"items": [{"aad": "", "pt": base64.b64encode(b"repos").decode()}]}, tok)
back = call("POST", "/v1/stores/acme/app/names/decrypt", {"items": [{"aad": "", "ct": n["items"][0]}]}, tok)
try:
    urllib.request.urlopen("http://1.1.1.1", timeout=3); out = "egress open"
except Exception:
    out = "egress denied"
print("KEYSVC", base64.b64decode(u["dek"]) == dek, base64.b64decode(back["items"][0]) == b"repos", out, "PROBE_KEYS" in os.environ)
"""
    kp.stdin.write(json.dumps({"id": 1, "program": "python3", "args": ["-c", script], "timeout_ms": 120000}) + "\n")
    kp.stdin.flush()
    got = {}
    while True:
        line = kp.stdout.readline()
        if not line:
            break
        data = json.loads(line)
        if data.get("id") == 1 and "event" not in data:
            got = data
            break
    out = got.get("stdout", "").strip()
    check("key service: wrap, unwrap and names work; other egress is denied; keys not in the guest",
          out == "KEYSVC True True egress denied False", got)
    try:
        kp.stdin.write(json.dumps({"shutdown": True}) + "\n")
        kp.stdin.flush()
        kp.wait(10)
    except Exception:
        kp.kill()
    try:
        text = open(audit, encoding="utf-8").read()
        ops = [json.loads(l)["op"] for l in text.splitlines()]
        check("key service audit file lists the operations and no key material",
              ops[:1] == ["token"] and "wrap" in ops and "unwrap" in ops and master not in text, ops)
    except OSError as e:
        check("key service audit file lists the operations and no key material", False, e)
# The host's object-store proxy (`--store-proxy`): a guest speaks unauthenticated path-style S3 to 169.254.169.254:9000,
# the host signs with its own credentials, only the configured bucket is reachable, and nothing else is.
if not failures:
    import hashlib
    import http.server
    import os
    import threading

    stored, seen_auth = {}, []

    class Stub(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, code, body=b"", extra=()):
            self.send_response(code)
            for k, v in extra:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_PUT(self):
            seen_auth.append(self.headers.get("Authorization", ""))
            data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            stored[self.path] = data
            self._send(200, b"", [("ETag", '"x"')])

        def do_GET(self):
            seen_auth.append(self.headers.get("Authorization", ""))
            if self.path in stored:
                self._send(200, stored[self.path])
            else:
                self._send(404, b"<Error><Code>NoSuchKey</Code></Error>")

        def do_HEAD(self):
            seen_auth.append(self.headers.get("Authorization", ""))
            data = stored.get(self.path)
            if data is None:
                self._send(404)
            else:
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()

    stub = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=stub.serve_forever, daemon=True).start()
    secret = "PROBESECRETvalue1234567890abcdefghijklmn"
    env = dict(os.environ, PROBE_STORE=json.dumps({
        "endpoint": f"http://127.0.0.1:{stub.server_address[1]}", "region": "us-east-1", "bucket": "probe",
        "prefix": "app/", "access_key_id": "PROBEKEY", "secret_access_key": secret}))
    sp = subprocess.Popen([binary, "serve", "--cpus", "2", "--mem", "512", "--distro-file", image,
                           "--store-proxy", "PROBE_STORE"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    script = r"""
import hashlib, os, urllib.error, urllib.request
B = "http://169.254.169.254:9000"
def call(method, path, data=None, headers=None):
    h = {"Authorization": "AWS4-HMAC-SHA256 Credential=GUESTKEY/20260101/us-east-1/s3/aws4_request"}
    h.update(headers or {})
    r = urllib.request.Request(B + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            return resp.status, resp.read(), {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read(), {}
blob = os.urandom(3 * 1024 * 1024 + 17)
put = call("PUT", "/probe/app/blob", blob, {"Content-Type": "application/octet-stream"})
got = call("GET", "/probe/app/blob")
head = call("HEAD", "/probe/app/blob")
other = call("GET", "/otherbucket/app/blob")[0]
outside = call("GET", "/probe/elsewhere/blob")[0]
acl = call("GET", "/probe/app/blob?acl")[0]
try:
    urllib.request.urlopen("http://1.1.1.1", timeout=3); egress = "open"
except Exception:
    egress = "denied"
env = "".join(f"{k}={v}" for k, v in os.environ.items())
print("STORE", put[0], got[0], hashlib.sha256(got[1]).digest() == hashlib.sha256(blob).digest(),
      head[2].get("content-length") == str(len(blob)), other, outside, acl, egress,
      "PROBESECRET" in env or "PROBEKEY" in env)
"""
    sp.stdin.write(json.dumps({"id": 1, "program": "python3", "args": ["-c", script], "timeout_ms": 240000}) + "\n")
    sp.stdin.flush()
    got = {}
    while True:
        line = sp.stdout.readline()
        if not line:
            break
        data = json.loads(line)
        if data.get("id") == 1 and "event" not in data:
            got = data
            break
    out = got.get("stdout", "").strip()
    check("store proxy: a 3 MiB object round-trips unauthenticated; other buckets, prefixes and sub-resources and "
          "other egress are denied; credentials not in the guest",
          out == "STORE 200 200 True True 403 403 403 denied False", got)
    check("store proxy signs with the host's credentials and never forwards the guest's",
          bool(seen_auth) and all("Credential=PROBEKEY/" in a for a in seen_auth)
          and not any("GUESTKEY" in a or secret in a for a in seen_auth), seen_auth[:2])
    try:
        sp.stdin.write(json.dumps({"shutdown": True}) + "\n")
        sp.stdin.flush()
        sp.wait(10)
    except Exception:
        sp.kill()
    stub.shutdown()
# Informational timings (never fail the probe): per-command latency in the booted guest, then a fresh
# `bench` process to show whether the compiled kernel is reused and what a warm start costs.
if not failures:
    import statistics

    for label, req in (("/bin/true", {"program": "/bin/true"}),
                       ("python3 -c pass", {"program": "python3", "args": ["-c", "pass"]})):
        xs = []
        for _ in range(5):
            t = time.time()
            call(req)
            xs.append((time.time() - t) * 1000)
        print(f"      {label}: median {statistics.median(xs):.0f} ms", flush=True)
    try:
        out = subprocess.run([binary, "bench", "--distro-file", image], capture_output=True, text=True, timeout=300).stdout
        for line in out.splitlines():
            if "Module load" in line or "Boot ->" in line:
                print("      " + line.strip(), flush=True)
    except Exception as e:
        print(f"      bench skipped: {e}", flush=True)
try:
    proc.stdin.write(json.dumps({"shutdown": True}) + "\n")
    proc.stdin.flush()
    proc.wait(10)
except Exception:
    proc.kill()
# Informational (never fails the probe, since guests boot normally without one): the install-time RAM checkpoint,
# and how fast a guest comes up from it compared with booting.
if not failures:
    import os
    import tempfile

    flags = ["--net", "--allow-lan", "--cpus", "2", "--mem", "512", "--distro-file", image]
    with tempfile.TemporaryDirectory() as scratch:
        os.chmod(scratch, 0o700) if os.name == "posix" else None
        checkpoint = os.path.join(scratch, "ram.ukmap")
        t = time.time()
        made = subprocess.run([binary, "ram-checkpoint", *flags, "--out", checkpoint], capture_output=True, text=True, timeout=600)
        if made.returncode != 0:
            print(f"      RAM checkpoint: not made on this host ({(made.stderr or made.stdout).strip()[-200:]})", flush=True)
        else:
            def allocated(path):
                """Bytes the file really occupies (a checkpoint is sparse), where the host can tell."""
                try:
                    if os.name == "posix":
                        return os.stat(path).st_blocks * 512
                    import ctypes
                    from ctypes import wintypes
                    high = wintypes.DWORD(0)
                    fn = ctypes.windll.kernel32.GetCompressedFileSizeW
                    fn.restype = wintypes.DWORD
                    low = fn(wintypes.LPCWSTR(path), ctypes.byref(high))
                    return (high.value << 32) | low
                except Exception:
                    return None
            real = allocated(checkpoint)
            print(f"      RAM checkpoint: made in {time.time() - t:.1f} s ({os.path.getsize(checkpoint) >> 20} MiB apparent, "
                  f"{'unknown' if real is None else str(real >> 20) + ' MiB'} allocated on disk)", flush=True)
            for label, extra in (("boot", []), ("restore", ["--ram-snapshot", checkpoint])):
                xs, seen, note = [], "", ""
                for _ in range(3):
                    t = time.time()
                    p = subprocess.Popen([binary, "serve", *flags, *extra], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, text=True)
                    p.stdin.write(json.dumps({"id": 1, "program": "uname", "args": ["-m"]}) + "\n")
                    p.stdin.flush()
                    while True:
                        line = p.stdout.readline()
                        if not line:
                            break
                        data = json.loads(line)
                        if data.get("id") == 1 and "event" not in data:
                            seen = data.get("stdout", "").strip()
                            break
                    xs.append((time.time() - t) * 1000)
                    p.kill()
                    note = p.stderr.read()
                    p.wait()
                used = "not used" not in note
                print(f"      serve -> first reply, {label}: median {statistics.median(xs):.0f} ms  uname={seen!r}"
                      + ("" if label == "boot" or used else "  (checkpoint NOT used: fell back to boot)"), flush=True)
print(f"\n{'FAILED: ' + ', '.join(failures) if failures else 'all checks passed'}", flush=True)
sys.exit(1 if failures else 0)
