#!/bin/sh
set -u

IFACE="${PS5BLU_IFACE:-wlp0s20f3}"
FW="${PS5BLU_FW:-13.60}"
TARGET="${PS5BLU_TARGET:-10.77.0.2}"
IP="${PS5BLU_IP:-10.77.0.1}"
PAYLOAD="${PS5BLU_PAYLOAD:-relapse}"
RA="${PS5BLU_RA:-2}"
UPD_INTERVAL="${PS5BLU_UPD_INTERVAL:-1800}"
HEN_REPO="${PS5BLU_HEN_REPO:-Andrew-dll/AniketosHEN_2.0}"
ALWAYS=0
HEN=0

while [ $# -gt 0 ]; do
    case "$1" in
        --always-on) ALWAYS=1 ;;
        --hen) HEN=1 ;;
        --hen-repo) HEN=1; shift; HEN_REPO="${1:-$HEN_REPO}" ;;
        --iface) shift; IFACE="${1:-$IFACE}" ;;
        --firmware) shift; FW="${1:-$FW}" ;;
        --target) shift; TARGET="${1:-$TARGET}" ;;
        --ra) shift; RA="${1:-$RA}" ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STATE="${PS5BLU_STATE:-$HOME/ps5blu}"
LOG="$STATE/ps5blu.log"
LOCK="$STATE/daemon.lock"
CACHE="$STATE/payloads"
UPDATE_PY="$ROOT/linux/ps5blu-update.py"
PLDMGR="$ROOT/openwrt/luci-app-ps5blu/payload/payloads/pldmgr_v0.6.6.elf"

if [ "$HEN" = 1 ]; then
    PUSH_ELF="${PS5BLU_PUSH_ELF:-$CACHE/AniketosHEN.elf}"
else
    PUSH_ELF="${PS5BLU_PUSH_ELF:-$PLDMGR}"
fi

mkdir -p "$STATE" "$CACHE"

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

update_loop() {
    while :; do
        python3 "$UPDATE_PY" "$HEN_REPO" "$CACHE" >> "$LOG" 2>&1
        sleep "$UPD_INTERVAL"
    done
}

push_payload() {
    [ -f "$PUSH_ELF" ] || { log "payload not cached yet: $PUSH_ELF"; return 0; }
    python3 "$ROOT/openwrt/luci-app-ps5blu/payload/ps5blu-push.py" "$TARGET" 9021 "$PUSH_ELF" 100 >> "$LOG" 2>&1
    if tail -n 1 "$LOG" | grep -q "PUSH_OK"; then
        if [ "$HEN" = 1 ]; then
            log "payload pushed: $(basename "$PUSH_ELF") $(cat "$CACHE/tag" 2>/dev/null)"
        else
            log "payload pushed: $(basename "$PUSH_ELF")"
        fi
    else
        log "payload push failed"
    fi
}

watch_log() {
    tail -n 0 -F "$LOG" 2>/dev/null | while IFS= read -r line; do
        case "$line" in
            *"RELAPSE: DONE"*) push_payload ;;
        esac
    done
}

wait_docker
log "daemon started: iface=$IFACE fw=$FW target=$TARGET ip=$IP always_on=$ALWAYS hen=$HEN root=$ROOT"
if [ "$HEN" = 1 ]; then
    log "hen source: $HEN_REPO (cached in $CACHE)"
    update_loop &
fi
watch_log &

while :; do
    rotate
    ensure_net
    docker rm -f ps5blu-run >/dev/null 2>&1
    log "listening for Solicit (fw $FW)"
    if [ "$ALWAYS" = 1 ]; then
        docker run --rm --name ps5blu-run --network host --cap-add NET_RAW --cap-add NET_ADMIN \
            -v "$ROOT:/work" -w /work python:3.13-slim \
            python3 -u exploit.py --iface "$IFACE" --firmware "$FW" --target-ip "$TARGET" \
            --payload "$PAYLOAD" --ra-interval "$RA" --forever >> "$LOG" 2>&1
    else
        docker run --rm --name ps5blu-run --network host --cap-add NET_RAW --cap-add NET_ADMIN \
            -v "$ROOT:/work" -w /work python:3.13-slim \
            python3 -u exploit.py --iface "$IFACE" --firmware "$FW" --target-ip "$TARGET" \
            --payload "$PAYLOAD" --ra-interval "$RA" >> "$LOG" 2>&1
    fi
    log "exploit container exited (rc=$?), restarting"
    sleep 1
done
