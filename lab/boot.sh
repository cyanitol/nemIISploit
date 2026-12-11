#!/bin/bash
# Boot the nemIISploit lab VM (Windows Server 2019 eval, unpatched IIS).
# Uses a qcow2 overlay so the pristine eval VHD stays reusable.
# The unattend files ride on a USB mass-storage image (OOBE scans removable media).
set -e
cd "$(dirname "$0")"

DISK="${DISK:-overlay.qcow2}"
if [ ! -f "$DISK" ]; then
    if [ "$DISK" != "overlay.qcow2" ]; then
        echo "[lab] $DISK not found. Create it first, e.g.:" >&2
        echo "       qemu-img create -f qcow2 -b overlay.qcow2 -F qcow2 $DISK" >&2
        exit 1
    fi
    echo "[lab] creating qcow2 overlay over ws2019-eval.vhd"
    qemu-img create -f qcow2 -b ws2019-eval.vhd -F vpc overlay.qcow2
fi

exec qemu-system-x86_64 \
    -enable-kvm -cpu host -machine pc \
    -m 4096 -smp 2 \
    -drive file="$DISK",format=qcow2,if=ide,index=0,media=disk \
    -device qemu-xhci \
    -device usb-storage,drive=usb0 \
    -drive id=usb0,file=usb-unattend.img,format=raw,if=none \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:8080-:80 \
    -device e1000e,netdev=n0 \
    -display none -daemonize \
    -qmp unix:qmp.sock,server,nowait \
    -pidfile qemu.pid
