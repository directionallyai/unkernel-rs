# Directionally machines userland for unkernel-rs: Alpine aarch64 with the tools agents reach for, as an uncompressed
# erofs root filesystem (use with `--distro-file`). Installed with apk --arch aarch64: nothing aarch64 is executed, so it
# builds on any host; packages are verified against the aarch64 keys Alpine ships. The kernel, init and exec service come
# from the pinned unkernel bundle's initrd, so none is added here. The base finds the image by its erofs label
# (`kwroot`) and names it from usr/lib/kw-distro; busybox provides /sbin/init. Same package set as local-vm-worker's rootfs-std.
#
#   docker buildx build -f rootfs/Dockerfile --output type=local,dest=out rootfs   ->  out/rootfs-std-aarch64.erofs
ARG ALPINE_IMAGE=alpine:3.22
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
