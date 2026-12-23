#!/usr/bin/env python3
"""Print manifest.json for the carrier directory given as argv[1].

Same shape as local-vm-worker's (version 2, what local_vm.download_image takes minus the URL): `files` has the root
filesystem, shipped xz-compressed with the hash and size of both the .xz and what it unpacks to; `unkernel` is a table
keyed by host ("linux-x86_64", "macos-arm64", "windows-x86_64", ...), one entry per `unkernel-rs-<host>[.exe]` file
present. Each binary has the pinned kernel built in (--features embed-kernel). `tested` is set for a host only when the
workflow booted this exact binary with this exact image on it before publishing. Sorted and compact, so the same inputs
give the same bytes."""
import hashlib
import json
import os
import sys

TESTED = set(filter(None, os.environ.get("TESTED_HOSTS", "").split(",")))


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


root = sys.argv[1]
hosts = {}
for entry in sorted(os.listdir(root)):
    if entry.startswith("unkernel-rs-"):
        host = entry[len("unkernel-rs-"):].removesuffix(".exe")
        path = os.path.join(root, entry)
        hosts[host] = {"file": entry, "sha256": digest(path), "size": os.path.getsize(path), "tested": host in TESTED}
if not hosts:
    sys.exit("no unkernel-rs-<host> file in " + root)
name = "rootfs-std-aarch64.erofs"
xz, raw = os.path.join(root, name + ".xz"), os.path.join(root, name)
files = {name: {"file": name + ".xz", "sha256": digest(xz), "size": os.path.getsize(xz), "compression": "xz",
                "sha256_out": digest(raw), "size_out": os.path.getsize(raw)}}
print(json.dumps({"version": 2, "files": files, "unkernel": hosts}, sort_keys=True, separators=(",", ":")))
