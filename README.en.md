# PS5 Blu-Point — Andrew-dll fork

Fork of [lzq960605/ps5-blu-point](https://github.com/lzq960605/ps5-blu-point) (Chinese localization + tooling fork of [Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point)). Branch: `zh-cn`.

Pre-auth DHCPv6 RCE against the PS5 DHCPv6 client in `libSceNet.sprx` (firmware 8.00–13.60 full jailbreak, 14.42+ patched), followed by the Relapse kernel exploit and kexp + elfldr delivery on port 9021. Hardware-tested on PS5 13.60.

## What this fork adds: speed tuning

Measured from the PS5's first DHCPv6 Solicit to `RELAPSE: DONE` on PS5 13.60: **16.9 s -> 4.65 s** (repeat runs 4.6–5.8 s).

| what | before | after | change |
|------|--------|-------|--------|
| Relapse bootstrap wait | 4.5 s | 0.05 s | `kaslr_leak.py`: `r.sleep(5000000)` -> `50000`; route lookup `100000` -> `20000` |
| wait for 2nd Solicit after exchange 1 | 5.9 s | 2.7 s | `poc.craft_short_reply`: Reply carries Status NoAddrsAvail (2) in IA_NA and top level, so the PS5 restarts Solicit instead of Renew/Rebind |
| TCP :9020 connect | 0.4–1.0 s | < 0.05 s | `exploit.py`: retry every 20 ms from t=0, break on success |
| Relapse stage sleeps | 3.6 s | 0.5 s | `chains/relapse_stages.py`: `stage_setup_batch` 200 -> 50 ms; kread/kwrite stages 50 -> 5 ms |
| host sleeps before blobs | 0.24 s | 0.02 s | `chains/relapse.py`: 50 / 20 ms -> 5 / 2 ms |

Also changed:
- `chains/relapse.py`: `RELOAD_SIZE` 0xC000 -> 0x6000, `TCP_QUICKACK` re-armed on every `_recv_exact` chunk.
- `exploit.py`: Renew/Rebind seen while waiting for the 2nd Solicit are answered with a NoBinding (3) Reply (the PS5 ignores it; harmless fallback). `Exploit time` is now counted from the Solicit that actually yields the N leak, so DHCPv6 traffic from other LAN devices no longer inflates it.

Everything else (vulnerability logic, offsets, ROP and Relapse chains) is unchanged from the upstream fork.

## Also in this repo (from lzq960605/ps5-blu-point)

- `openwrt/luci-app-ps5blu`: OpenWrt/ImmortalWrt LuCI plugin — auto-jailbreak on boot (13.60 hardware-tested), auto-push pldmgr v0.6.6 and plugin autoload
- `windows/`: one-click Windows GUI/exe
- Chinese docs: `README.md`, `CHANGELOG.zh-CN.md`; upstream English docs: `README.upstream.md`

## Quick start (CLI)

Requirements: same Layer 2 as the PS5, root for raw sockets. Put 10.77.0.1/24 on the attacker interface (IPv6 enabled on that interface), set the PS5 network to manual IP 10.77.0.2 / 255.255.255.0 / gateway 10.77.0.1 / DNS 10.77.0.1, make sure no other router answers DHCPv6 on that segment, then reboot the PS5 or reconnect its network while the exploit is listening:

```
python3 exploit.py --iface <iface> --firmware 13.60 --target-ip 10.77.0.2 --payload relapse
```

Success ends with `RELAPSE: DONE`; elfldr then listens on the PS5 at port 9021.

## Credits / License

Upstream exploit and Relapse/kexp/elfldr: Gl0ttis, ufm42, ps5-payload-dev, Dr.Yenyen, mja00, Movinggun, GurPeet, cml and others (see upstream README/commits). Chinese localization, OpenWrt plugin and Windows tool: lzq960605. Speed tuning: this fork. Educational/research use only, for your own console.
