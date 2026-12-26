# Directionally machines userland for unkernel-rs: Alpine aarch64 with the tools agents reach for, as an uncompressed
# erofs root filesystem (use with `--distro-file`). Installed with apk --arch aarch64: nothing aarch64 is executed, so it
# builds on any host; packages are verified against the aarch64 keys Alpine ships. The kernel, init and exec service come
# from the pinned unkernel bundle's initrd, so none is added here. The base finds the image by its erofs label
# (`kwroot`) and names it from usr/lib/kw-distro; busybox provides /sbin/init. Same package set as local-vm-worker's rootfs-std.
#
#   docker buildx build -f rootfs/Dockerfile --output type=local,dest=out rootfs   ->  out/rootfs-std-aarch64.erofs
ARG ALPINE_IMAGE=alpine:3.22

# walgit (https://github.com/tobi/walgit, the sealed-store fork at a pinned commit): a git server that keeps its
# repositories in an object store and seals every object client-side. Cross-compiled for the guest (aarch64 musl, static,
# stripped, about 12 MB brotli) at /usr/bin/walgit. Nothing aarch64 is executed to build it.
FROM rust:1-bookworm AS walgit
ARG WALGIT_REPO=https://github.com/directionallyai/walgit
ARG WALGIT_REF=88da6ad40336ca4425ac18cdcd5e2128c51c6634
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends protobuf-compiler libprotobuf-dev python3-pip git ca-certificates \
 && pip install --break-system-packages --quiet ziglang && cargo install cargo-zigbuild --locked --quiet
RUN git init -q /src && cd /src && git remote add origin "$WALGIT_REPO" && git fetch -q --depth 1 origin "$WALGIT_REF" \
 && git checkout -q FETCH_HEAD && [ "$(git rev-parse HEAD)" = "$WALGIT_REF" ]
WORKDIR /src
# walgit pins its toolchain (rust-toolchain.toml); rustup picks it up here.
RUN rustup target add aarch64-unknown-linux-musl
ENV CARGO_PROFILE_RELEASE_DEBUG=false CARGO_PROFILE_RELEASE_STRIP=symbols
RUN cargo zigbuild --release --locked --target aarch64-unknown-linux-musl -p walgit-cli \
 && install -D target/aarch64-unknown-linux-musl/release/walgit /out/walgit

# git-lazy-mount (MIT/Apache-2.0): mounts a git remote over FUSE without cloning it; files are fetched as they are read.
# Built from our fork (https://github.com/directionallyai/git-lazy-mount, branch lazy-return, pinned commit; upstream is
# mohsen1/git-lazy-mount): the mount returns at once and sets up in the background (`git-lazy-mount status --wait`), and a
# directory's blobs are fetched in one batch. fuser's pure-Rust mount (no libfuse3) is in the fork's manifest, so the result is
# one static aarch64 musl binary (about 1.5 MB) at /usr/bin/git-lazy-mount.
FROM rust:1-bookworm AS lazymount
ARG GLM_REPO=https://github.com/directionallyai/git-lazy-mount
ARG GLM_REF=9bb118116cef1da11cc70568935783a32a5052eb
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends python3-pip git ca-certificates pkg-config \
 && pip install --break-system-packages --quiet ziglang && cargo install cargo-zigbuild --locked --quiet
RUN git init -q /src && cd /src && git remote add origin "$GLM_REPO" && git fetch -q --depth 1 origin "$GLM_REF" \
 && git checkout -q FETCH_HEAD && [ "$(git rev-parse HEAD)" = "$GLM_REF" ]
WORKDIR /src
RUN grep -q 'default-features = false' Cargo.toml && rustup target add aarch64-unknown-linux-musl
ENV CARGO_PROFILE_RELEASE_DEBUG=false CARGO_PROFILE_RELEASE_STRIP=symbols
RUN cargo zigbuild --release --target aarch64-unknown-linux-musl -p glm-cli --features fuse \
 && install -D target/aarch64-unknown-linux-musl/release/git-lazy-mount /out/git-lazy-mount

FROM ${ALPINE_IMAGE} AS build
ARG SOURCE_DATE_EPOCH=1788613323
ARG MIRROR=https://dl-cdn.alpinelinux.org/alpine/v3.22
RUN apk add --no-cache erofs-utils alpine-keys >/dev/null
RUN set -e; mkdir -p /rt/etc/apk/keys; cp /usr/share/apk/keys/aarch64/* /rt/etc/apk/keys/; \
    printf '%s/main\n%s/community\n' $MIRROR $MIRROR > /rt/etc/apk/repositories; \
    apk --root /rt --arch aarch64 --initdb --no-cache --no-scripts add \
      alpine-baselayout alpine-release alpine-keys apk-tools busybox musl-utils ca-certificates-bundle \
      python3 py3-pip jq curl git sqlite bash coreutils findutils grep sed gawk diffutils less file >/dev/null; \
    apk --root /rt --arch aarch64 info -v 2>/dev/null | sort > /packages-std-aarch64.txt
COPY --from=walgit /out/walgit /rt/usr/bin/walgit
COPY --from=lazymount /out/git-lazy-mount /rt/usr/bin/git-lazy-mount
RUN set -e; cd /rt; \
    for a in $(/bin/busybox --list-full); do [ -e "$a" ] || ln -s /bin/busybox "$a"; done; \
    mkdir -p proc sys dev run tmp root home var work; echo lvx > etc/hostname; \
    [ -e etc/ssl/cert.pem ] || ln -s certs/ca-certificates.crt etc/ssl/cert.pem; \
    mkdir -p usr/lib; echo lvx > usr/lib/kw-distro; echo "lvx-alpine-3.22-aarch64-${SOURCE_DATE_EPOCH}" > usr/lib/kw-image; \
    printf '%s\n' '::sysinit:/usr/lib/kw/rc' '::sysinit:/usr/lib/kw/net' 'hvc0::respawn:/usr/bin/kwbox tty login' \
      '::respawn:/usr/bin/kwbox tty serve' '::ctrlaltdel:/sbin/reboot' '::shutdown:/usr/lib/kw/shutdown' > etc/inittab; \
    printf '[user]\n\tname = agent\n\temail = agent@lvx.invalid\n[safe]\n\tdirectory = *\n[init]\n\tdefaultBranch = main\n' > root/.gitconfig; \
    rm -rf var/log/apk.log var/cache/apk/*; \
    find /rt -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +; \
    mkdir -p /out; \
    mkfs.erofs -L kwroot -T "${SOURCE_DATE_EPOCH}" -U 00000000-0000-0000-0000-000000000000 --all-root /out/rootfs-std-aarch64.erofs /rt >/dev/null; \
    cp /packages-std-aarch64.txt /out/

FROM scratch
COPY --from=build /out/ /
