#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# run-guest.sh start|stop|status : run the Windows test guest under plain QEMU/KVM with the standard test disks.
#
# Settings (environment, defaults in brackets):
#   BOOT        boot image (qcow2 or raw) with Windows + VMDP installed            [required]
#   WORK        directory for overlays, test disks, QMP socket, logs                [/var/lib/vmdp-tests]
#   OVERLAY=1   run on a qcow2 overlay so BOOT is never modified                    [1]
#   BOOT_BUS    controller of the boot disk: scsi (pvvxscsi), sata or blk           [scsi]
#               Keep it off virtio-blk when you replace pvvxblk, so a bad driver cannot take the boot disk down.
#   FIRMWARE    bios or uefi (uefi needs OVMF_CODE/OVMF_VARS)                       [bios]
#   CPUS, MEM   guest vCPUs / memory                                                [8, 16G]
#   QUEUES      virtio-blk queues of the 'data' and 'trim' disks                    [8]
#   QS          virtqueue size of the 'trim' disk; 16 makes Test-QueueFull fill it  [16]
#   SSH_PORT    host port forwarded to the guest's port 22 (127.0.0.1 only)         [2201]
#   EXTRA       extra QEMU arguments
# Each start saves these in WORK/guest.env; a start without BOOT (run-tests.sh after a power loss) reuses them.
#
# Test disks (sparse raw files in WORK, created on first start; the resize test grows 'data' and 'resz', delete
# WORK/*.raw while the guest is stopped to start over), all virtio-blk -> pvvxblk:
#   data     8 GiB, 512/512, QUEUES queues, iothread      raw load, integrity, write cache, bus reset
#   trim     4 GiB, discard=unmap, queue-size=QS           NTFS T:, durable writer, ReTrim, queue full
#   e512     1 GiB, logical 512 / physical 4096, no serial  sector sizes, page 83 without a serial
#   k4n      1 GiB, 4096/4096, no serial                    4Kn, second load disk
#   errdisk  1 GiB, writes at 100 MiB fail (blkdebug EIO)   Test-FuaError
#   resz     1 GiB, 4 queues, vectors=1                     single-vector MSI-X, online resize (qmp.py resize)
#
# QEMU's stderr goes to WORK/qemu.err: a device the driver misuses is reported there (e.g. "Virtqueue size exceeded").
set -eu
WORK=${WORK:-/var/lib/vmdp-tests}; Q=$WORK/qmp.sock; PID=$WORK/qemu.pid
case ${1:-} in
stop)
    [ -S $Q ] && printf '%s\n' '{"execute":"qmp_capabilities"}' '{"execute":"quit"}' | socat - UNIX-CONNECT:$Q >/dev/null 2>&1 || true
    exit 0 ;;
status)
    [ -f $PID ] && kill -0 "$(cat $PID)" 2>/dev/null && echo "running, pid $(cat $PID)" || echo stopped
    exit 0 ;;
start) ;;
*) sed -n '5,/^set /s/^# //p' "$0"; exit 1 ;;
esac
# Without BOOT (e.g. run-tests.sh restarting QEMU after a power loss), reuse the settings of the last start.
[ -z "${BOOT:-}" ] && [ -f "$WORK/guest.env" ] && . "$WORK/guest.env"
: "${BOOT:?set BOOT to the Windows boot image}"
OVERLAY=${OVERLAY:-1}; BOOT_BUS=${BOOT_BUS:-scsi}; FIRMWARE=${FIRMWARE:-bios}
CPUS=${CPUS:-8}; MEM=${MEM:-16G}; QUEUES=${QUEUES:-8}; QS=${QS:-16}; SSH_PORT=${SSH_PORT:-2201}
mkdir -p $WORK
for v in BOOT OVERLAY BOOT_BUS FIRMWARE OVMF_CODE OVMF_VARS CPUS MEM QUEUES QS SSH_PORT EXTRA; do
    if [ -n "${!v:-}" ]; then printf '%s=%q\n' "$v" "${!v}"; fi
done > "$WORK/guest.env"
if [ -f $PID ] && kill -0 "$(cat $PID)" 2>/dev/null; then echo "already running (pid $(cat $PID))"; exit 1; fi

boot=$BOOT; bootfmt=$(qemu-img info --output=json "$BOOT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["format"])')
if [ "$OVERLAY" = 1 ]; then
    boot=$WORK/boot-overlay.qcow2
    [ -f $boot ] || qemu-img create -q -f qcow2 -b "$(readlink -f "$BOOT")" -F $bootfmt $boot
    bootfmt=qcow2
fi
for d in data:8G trim:4G e512:1G k4n:1G errdisk:1G resz:1G; do
    f=$WORK/${d%%:*}.raw; [ -f $f ] || truncate -s ${d##*:} $f
done
cat > $WORK/errdisk.rules <<'EOF'
# Test-FuaError.ps1 writes at 100 MiB (sector 204800) and 100 MiB + 4 KiB (sector 204808): fail them with EIO.
[inject-error]
event = "pwritev"
errno = "5"
sector = "204800"

[inject-error]
event = "pwritev"
errno = "5"
sector = "204808"
EOF

case $BOOT_BUS in
scsi) bootdev="-device virtio-scsi-pci,id=scsi0 -device scsi-hd,drive=boot,bus=scsi0.0,bootindex=1" ;;
sata) bootdev="-device ide-hd,drive=boot,bus=ide.0,bootindex=1" ;;
blk)  bootdev="-device virtio-blk-pci,drive=boot,bootindex=1" ;;
*) echo "BOOT_BUS must be scsi, sata or blk"; exit 1 ;;
esac
fw=""
if [ "$FIRMWARE" = uefi ]; then
    : "${OVMF_CODE:?set OVMF_CODE}" "${OVMF_VARS:?set OVMF_VARS}"
    [ -f $WORK/vars.fd ] || cp "$OVMF_VARS" $WORK/vars.fd
    fw="-drive if=pflash,format=raw,readonly=on,file=$OVMF_CODE -drive if=pflash,format=raw,file=$WORK/vars.fd"
fi
raw() { echo "-drive file=$WORK/$1.raw,if=none,id=$1,format=raw,cache=none,aio=native${2:+,$2}"; }

: > $WORK/qemu.err
# shellcheck disable=SC2086
nohup qemu-system-x86_64 -name vmdp-test -machine q35,accel=kvm -smp $CPUS -m $MEM $fw \
    -cpu host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex,hv_synic,hv_stimer,hv_time,hv_ipi,hv_runtime,hv_reset \
    -drive file=$boot,if=none,id=boot,format=$bootfmt,cache=none,aio=native,discard=unmap $bootdev \
    -object iothread,id=io1 -object iothread,id=io2 \
    $(raw data) -device virtio-blk-pci,drive=data,id=data,serial=data,num-queues=$QUEUES,iothread=io1 \
    $(raw trim discard=unmap) -device virtio-blk-pci,drive=trim,id=trim,serial=trim,num-queues=$QUEUES,queue-size=$QS,iothread=io2 \
    $(raw e512) -device virtio-blk-pci,drive=e512,id=e512,logical_block_size=512,physical_block_size=4096 \
    $(raw k4n) -device virtio-blk-pci,drive=k4n,id=k4n,logical_block_size=4096,physical_block_size=4096 \
    -blockdev "{\"driver\":\"raw\",\"node-name\":\"errdisk\",\"file\":{\"driver\":\"blkdebug\",\"config\":\"$WORK/errdisk.rules\",\"image\":{\"driver\":\"file\",\"filename\":\"$WORK/errdisk.raw\",\"cache\":{\"direct\":true}}}}" \
    -device virtio-blk-pci,drive=errdisk,id=errdisk,serial=errdisk \
    $(raw resz) -device virtio-blk-pci,drive=resz,id=resz,serial=resz,num-queues=4,vectors=1 \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22 -device virtio-net-pci,netdev=n0 \
    -qmp unix:$Q,server,nowait -display none -vnc 127.0.0.1:1 -pidfile $PID ${EXTRA:-} \
    >>$WORK/qemu.err 2>&1 &
sleep 2
if kill -0 $! 2>/dev/null; then echo "started (pid $!); ssh: 127.0.0.1:$SSH_PORT; qmp: $Q; vnc: 127.0.0.1:5901"; else cat $WORK/qemu.err; exit 1; fi
