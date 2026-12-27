# Changelog

Notable changes to `unkernel-rs`. Full commit history and compare links are available on [GitHub Releases](https://github.com/NJannasch/unkernel-rs/releases).

## [Unreleased]

- **walgit `store.bucket_prefix` in the machines image:** the walgit fork (commit `5bb564a`) can put a plain key prefix on the bucket below client-side encryption, so every object name in the bucket starts with it. `store.prefix` sits above encryption and is not visible in the bucket, which cannot serve credentials that only reach one prefix of a shared bucket (the git machine's account storage grant). The image probe checks that the binary knows the setting.

- **Host key service for encrypted-at-rest guests (`--key-service ENV_VAR`):** The guest reaches an HTTP service at `169.254.169.254` (answered in memory by the host, no socket, works with all other egress denied). A program in the guest makes a random data key per object, encrypts the object itself, and asks the host to **wrap**/**unwrap** that key (bound to the object name, the store and the key generation, AES-256-GCM) or to encrypt/decrypt object **names** (deterministic AES-256-SIV, batched). Master keys stay in the host process: `ENV_VAR` holds `{"<store id>": "1:<64 hex>,2:<64 hex>"}`, the highest generation wraps new keys and older ones still unwrap. Session tokens (IMDSv2-style), `--key-service-audit FILE` (JSON lines without key material), `--key-service-rate N` (HTTP 429 past N requests a minute). Library: `unkernel_rs::keysvc`, `NetConfig::key_service`.

- **Host object-store proxy (`--store-proxy ENV_VAR`):** The guest speaks plain, unauthenticated path-style S3 to `http://169.254.169.254:9000` (again answered inside the host, so it works with all other egress denied). The host checks the request, signs it (SigV4) with credentials only it holds and forwards it to the real store (S3, MinIO, moto, ...). `ENV_VAR` holds `{"endpoint", "region", "bucket", "prefix"?, "access_key_id", "secret_access_key", "session_token"?}`. The guest's own authorization and presigned parameters are ignored and replaced; only that bucket (and key prefix) and the object, listing and multipart operations are served (no ACL/policy/lifecycle/delete-objects, no copy from outside the prefix); uploads up to 96 MiB and downloads up to 256 MiB, buffered. Service requests now run on a worker thread and stream large answers back with backpressure, so a slow store no longer stalls the guest's network. Library: `unkernel_rs::storeproxy`, `NetConfig::store_proxy`.

- **`git-lazy-mount` in the machines image:** `/usr/bin/git-lazy-mount` mounts a git remote over FUSE without cloning it; files are fetched as they are read. It is built from our fork (`directionallyai/git-lazy-mount`, branch `lazy-return`, pinned commit; upstream is mohsen1/git-lazy-mount) with fuser's pure-Rust FUSE mount, one static aarch64 musl binary of about 1.5 MB. It works against walgit, which supports the partial clone (`--filter=tree:0`) it relies on. Two changes over upstream, measured in a guest against walgit over HTTP (81 files, 3.2 MB):
  - **The mount returns at once** (30-41 ms instead of 1.06-1.15 s) and clones and sets up in the background; anything that touches the mount waits until setup is done (the first `ls` finishes in about 0.7 s, upstream 1.1 s). `git-lazy-mount status PATH [--wait]` shows `initializing: <phase>` / `ready` / `failed: <reason>` (`--wait` exits non-zero on failure), and `--wait` on the mount command gives the old synchronous behaviour. A failed setup leaves the mount up and every access returns an I/O error.
  - **A directory's blobs are fetched in one batch** instead of two lazy fetches per file (size, then content): a cold read of the 81 files takes about 9 s instead of about 17 s. The first directory read is about 1.3 s slower, later ones about 3x faster.

## [v0.14.0] - 2026-12-23

- **Host-side secret injection & response scrubbing (`--secret`):** Pass `[NAME=]ENV_VAR@host[,host2]` so the guest only sees a random `UK_SECRET_*` placeholder. Real secrets are injected on the host into allowed HTTPS request headers (including `Authorization: Basic` for `git push`), blocked on plaintext HTTP / disallowed hosts / URLs / bodies, and scrubbed length-preservingly from upstream responses.
- **Git worktree hook defense:** Flag writes to `.git/hooks`, `.git/config`, and `.git/index` in the sensitive-path monitor.
- **JIT & vsock hardening:** Reject WebAssembly data segments in `validate_jit_wasm` and enforce `src_cid` matching on guest virtio-vsock frames.

```bash
unkernel-rs exec --secret GITHUB_TOKEN@api.github.com -- sh -c 'wget -qO- --header="Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user'
```

## [v0.13.1] - 2026-12-21

- **Runtime & I/O hardening:** Tightened TLS inspection, remote cache transport, and snapshot integrity validation.
- **Stricter bounds & JIT checks:** Bounded 9P filesystem, buffer, and parsing limits; improved host locking and error propagation; restricted unsupported WebAssembly table and element ops during JIT validation.

## [v0.13.0] - 2026-12-16

- **Pooled live RAM snapshots:** Added `VmPool::from_ram_snapshot` with offline and timeout `RestoreOptions` overrides (#6).
- **Fast snapshot archives & disk checks:** Added uncompressed `UKRM3` RAM snapshots and data disk identity verification (#7).

## [v0.12.0] - 2026-12-12

- **Custom networking hooks:** Added `NetDeviceFactory` support in `VmConfig` and `RamSnapshot::restore_with_options` (#5).
