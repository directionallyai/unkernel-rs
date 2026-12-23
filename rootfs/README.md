# Directionally machines image (aarch64)

`Dockerfile` builds `rootfs-std-aarch64.erofs`: Alpine 3.22 aarch64 with python3, pip, git, jq, curl, sqlite3, bash and
coreutils, for `unkernel-rs ... --distro-file`. Nothing aarch64 is executed in the build (apk `--arch aarch64`), so it
runs on any host. What the unkernel base expects of a distro image, found by reading its `/init`:

- an erofs (or ext4) volume labelled `kwroot` (`mkfs.erofs -L kwroot`);
- `usr/lib/kw-distro` (a lower-case name) and `usr/lib/kw-image` (a version string);
- `/sbin/init` (busybox) and an `/etc/inittab` that starts `/usr/bin/kwbox tty serve`; `kwbox`, `rc`, `net`, `shutdown`
  come from the base layer.

Checked 23 Dec 2026 on linux-x86_64 with unkernel `0.3.0-261130-3ef745b`: boots in about 0.9 s, `uname -m` aarch64, Alpine
3.22.8, Python 3.12.16, `serve` exec, stdin, exit codes, 3 MB output, open egress with `--net --allow-lan` and timeout
kill all behave as with the riscv64 image.
