#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1

start_service() {
	local enabled iface fw target ip payload fb
	enabled=$(uci -q get ps5blu.main.enabled)
	[ "$enabled" = "1" ] || return 0
	iface=$(uci -q get ps5blu.main.iface); [ -n "$iface" ] || iface=br-lan
	fw=$(uci -q get ps5blu.main.firmware); [ -n "$fw" ] || fw=13.60
	target=$(uci -q get ps5blu.main.target_ip); [ -n "$target" ] || target=10.77.0.2
	ip=$(uci -q get ps5blu.main.host_ip); [ -n "$ip" ] || ip=10.77.0.1
	payload=$(uci -q get ps5blu.main.payload); [ -n "$payload" ] || payload=relapse
	fb=$(uci -q get ps5blu.main.auto_fallback); [ -n "$fb" ] || fb=1
	autoload=$(uci -q get ps5blu.main.autoload_payload); [ -n "$autoload" ] || autoload=/usr/libexec/ps5blu/payloads/pldmgr_v0.5.2.elf
	procd_open_instance ps5blu
	procd_set_param env PS5BLU_AUTOLOAD="$autoload" PS5BLU_IFACE="$iface" PS5BLU_FW="$fw" PS5BLU_TARGET="$target" PS5BLU_IP="$ip" PS5BLU_PAYLOAD="$payload" PS5BLU_FALLBACK="$fb"
	procd_set_param command /bin/sh /usr/libexec/ps5blu/ps5blu-daemon.sh
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}

stop_service() {
	local iface ip
	iface=$(uci -q get ps5blu.main.iface); [ -n "$iface" ] || iface=br-lan
	ip=$(uci -q get ps5blu.main.host_ip); [ -n "$ip" ] || ip=10.77.0.1
	ip addr del "$ip/24" dev "$iface" 2>/dev/null
	return 0
}