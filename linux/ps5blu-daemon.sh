#!/bin/sh
set -u

IFACE="${PS5BLU_IFACE:-wlp0s20f3}"
FW="${PS5BLU_FW:-13.60}"
TARGET="${PS5BLU_TARGET:-10.77.0.2}"
IP="${PS5BLU_IP:-10.77.0.1}"
PAYLOAD="${PS5BLU_PAYLOAD:-relapse}"
RA="${PS5BLU_RA:-5}"
COOLDOWN="${PS5BLU_COOLDOWN:-30}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STATE="${PS5BLU_STATE:-$HOME/ps5blu}"
LOG="$STATE/ps5blu.log"
LOCK="$STATE/daemon.lock"
PUSH_PY="$ROOT/openwrt/luci-app-ps5blu/payload/ps5blu-push.py"
PUSH_ELF="${PS5BLU_PUSH_ELF:-$ROOT/openwrt/luci-app-ps5blu/payload/payloads/pldmgr_v0.6.6.elf}"

mkdir -p "$STATE"

log() { echo "[$(date '+%F %T')] $*" >> "$LOG"; }

exec 9>"$LOCK"
if ! flock -n 9; then
    log "another instance is running, exiting"
    exit 0
fi

rotate() {
    if [ -f "$LOG" ] && [ "$(wc -c < "$LOG")" -gt 2097152 ]; then
        mv "$LOG" "$LOG.1"
    fi
}

wait_docker() {
    n=0
    until docker info >/dev/null 2>&1; do
        n=$((n + 1))
        if [ "$n" -gt 120 ]; then
            log "docker not available, exiting"
            exit 1
        fi
        sleep 5
    done
}

ensure_net() {
    docker run --rm --privileged --network host busybox sh -c "
        echo 0 > /proc/sys/net/ipv6/conf/$IFACE/disable_ipv6
        ip addr show dev $IFACE | grep -q ' $IP/' || ip addr add $IP/24 dev $IFACE
    " >> "$LOG" 2>&1
}

push_payload() {
    [ -f "$PUSH_PY" ] && [ -f "$PUSH_ELF" ] || return 0
    python3 "$PUSH_PY" "$TARGET" 9021 "$PUSH_ELF" 5 >> "$LOG" 2>&1
    if tail -n 3 "$LOG" | grep -q "PUSH_OK"; then
        log "payload pushed: pldmgr"
    else
        log "payload push failed"
    fi
}

wait_docker
log "daemon started: iface=$IFACE fw=$FW target=$TARGET ip=$IP root=$ROOT"

while :; do
    rotate
    ensure_net
    docker rm -f ps5blu-run >/dev/null 2>&1
    start=$(wc -l < "$LOG")
    log "listening for Solicit (fw $FW)"
    docker run --rm --name ps5blu-run --network host --cap-add NET_RAW --cap-add NET_ADMIN \
        -v "$ROOT:/work" -w /work python:3.13-slim \
        python3 -u exploit.py --iface "$IFACE" --firmware "$FW" --target-ip "$TARGET" \
        --payload "$PAYLOAD" --ra-interval "$RA" >> "$LOG" 2>&1
    rc=$?
    if tail -n +$((start + 1)) "$LOG" | grep -q "RELAPSE: DONE"; then
        log "jailbreak OK (rc=$rc)"
        push_payload
        sleep 5
    else
        log "attempt ended without jailbreak (rc=$rc), retry in ${COOLDOWN}s"
        sleep "$COOLDOWN"
    fi
done
