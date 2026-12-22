#!/bin/sh
# PS5 Blu-Point OpenWrt 守护进程（安全优化版）
# 单实例锁 + 冷却退避 + 连续失败熔断；默认不自动回退其它固件版本
IFACE="${PS5BLU_IFACE:-br-lan}"
FW="${PS5BLU_FW:-13.60}"
TARGET="${PS5BLU_TARGET:-10.77.0.2}"
IP="${PS5BLU_IP:-10.77.0.1}"
PAYLOAD="${PS5BLU_PAYLOAD:-relapse}"
AUTOLOAD="${PS5BLU_AUTOLOAD:-/usr/libexec/ps5blu/payloads/pldmgr_v0.6.6.elf}"
COOLDOWN=300
MAXFAIL=2
DIR=/usr/libexec/ps5blu
LOG=/tmp/ps5blu.log
LOCK=/var/run/ps5blu.lock
FUSED=/var/run/ps5blu.fused
DONE=/var/run/ps5blu.done

log() { echo "[$(date '+%F %T')] $*" >> $LOG; logger -t ps5blu "$*"; }

# 单实例锁
if ! mkdir "$LOCK" 2>/dev/null; then log "已有实例在运行，退出"; exit 0; fi
cleanup() { ip addr del "$IP/24" dev "$IFACE" 2>/dev/null; rmdir "$LOCK" 2>/dev/null; }
trap cleanup EXIT INT TERM

# 等接口出现
n=0
while ! ip link show dev "$IFACE" >/dev/null 2>&1; do
	n=$((n+1)); [ $n -gt 60 ] && { log "接口 $IFACE 不存在，退出"; exit 1; }; sleep 1
done
# 熔断标记：连续失败后需手动删除 /var/run/ps5blu.fused 或重启服务才会恢复
if [ -f "$FUSED" ]; then log "检测到熔断标记 $FUSED，不自动重试"; exit 0; fi
if [ -f "$DONE" ]; then log "检测到已完成标记 $DONE（已越狱成功），不重复注入；删除该文件或重启服务可再次执行"; exit 0; fi

ip addr show dev "$IFACE" | grep -q " $IP/" || ip addr add "$IP/24" dev "$IFACE" 2>/dev/null
[ -f "$LOG" ] && [ "$(wc -c < $LOG)" -gt 1048576 ] && mv "$LOG" "$LOG.1"
log "PS5 Blu-Point 启动(安全模式)：iface=$IFACE fw=$FW target=$TARGET payload=$PAYLOAD cooldown=${COOLDOWN}s maxfail=$MAXFAIL"

fails=0
while :; do
	log "尝试固件 $FW（连续失败 $fails/$MAXFAIL）…"
	_start=$(wc -l < $LOG)
	python3 -u "$DIR/exploit.py" --iface "$IFACE" --target-ip "$TARGET" --firmware "$FW" --payload "$PAYLOAD" --ra-interval 5 -v >> $LOG 2>&1
	rc=$?
	log "固件 $FW 结束 rc=$rc"
	if tail -n +$((_start+1)) "$LOG" | grep -q "RELAPSE: DONE"; then
		log "越狱成功（日志出现 RELAPSE: DONE）"
		if [ -f "$AUTOLOAD" ]; then
			log "自动加载：推送 $AUTOLOAD → ${TARGET}:9021"
			python3 -u "$DIR/ps5blu-push.py" "$TARGET" 9021 "$AUTOLOAD" 5 >> $LOG 2>&1
			if tail -n 3 "$LOG" | grep -q "PUSH_OK"; then log "自动加载：payload 已送达 elfldr 9021（pldmgr 将按已保存的自动加载列表加载插件）"; else log "自动加载：推送失败（见上方 PUSH_RETRY），elfldr 仍可能在 9021 待命"; fi
		else
			log "自动加载：未找到 $AUTOLOAD，跳过推送"
		fi
		touch "$DONE"
		log "已写入完成标记 $DONE；守护进程退出，不再重复注入"
		exit 0
	fi
	fails=$((fails+1))
	if [ $fails -ge $MAXFAIL ]; then
		touch "$FUSED"
		log "连续失败 $fails 次，熔断：停止重试并退出（删除 $FUSED 或重启服务可恢复）"
		exit 0
	fi
	log "失败，冷却 ${COOLDOWN}s 后再试一次"
	sleep $COOLDOWN
done