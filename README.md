# PS5 Blu-Point (fork)

DHCPv6 pre-authentication remote code execution and Relapse kernel jailbreak for the PlayStation 5.

This repository is a fork of [lzq960605/ps5-blu-point](https://github.com/lzq960605/ps5-blu-point), which is a localized and extended fork of [Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point). It adds timing optimizations for the full exploit chain, measured on a retail PS5 running firmware 13.60: from the console's first DHCPv6 Solicit to `RELAPSE: DONE` the chain went from 16.9 seconds to about 4.65 seconds. Work branch: `zh-cn`.

## Overview

The exploit abuses three bugs in the DHCPv6 client of `libSceNet.sprx`:

1. An out-of-bounds read while parsing the IA_NA option, which leaks heap metadata and defeats ASLR in one exchange.
2. A stack buffer overflow in the DNS server address parser, where nine DNS options overflow a 16-entry buffer.
3. An unsafe unlink in the NetPool allocator, giving a write-what-where primitive.

From there the chain leaks the library bases, pivots to a TCP listener on the console (port 9020), leaks the kernel base through a route socket trick, runs the Relapse kernel exploit (AIO multi-wait mode 0 use-after-free that turns sysctl OID corruption into kernel read and write), escalates privileges in SceShellCore, and loads kexp and elfldr. elfldr then listens on the console at port 9021 for payload ELF files.

Firmware support: full jailbreak for 8.00 through 13.60 (hardware-tested on 13.60); 14.42 and later are patched.

## Requirements

- Attacker machine on the same Layer 2 segment as the console, with a network interface that has IPv6 enabled and a link-local address.
- Root on the attacker machine (raw sockets). If root is not available on the host, a container with host networking and raw socket capabilities works instead.
- Python 3. No third-party packages are needed on Linux.
- Console on firmware 8.00 through 13.60.
- No competing DHCPv6 server on the same segment. Disable IPv6 (or the DHCPv6 server) on the home router for the duration; otherwise the console may accept the router's offer instead of ours.

## Step 1: prepare the attacker machine

Assign the static IPv4 address to the interface:

```
ip addr add 10.77.0.1/24 dev <iface>
```

Check that the interface has a link-local IPv6 address:

```
ip -6 addr show dev <iface>
```

If there is no `fe80::` address, IPv6 is disabled on the interface; enable it first, for example with `sysctl net.ipv6.conf.<iface>.disable_ipv6=0`.

If you prefer not to run as root, use a container that shares the host network namespace:

```
docker run --rm -it --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$PWD:/work" -w /work python:3.13-slim \
  python3 exploit.py --iface <iface> --firmware 13.60 --target-ip 10.77.0.2 --payload relapse
```

## Step 2: configure the console

On the PS5:

1. Go to Settings, Network, Settings, and open Set Up Internet Connection.
2. Select the connection that is on the same network as the attacker machine (LAN cable or Wi-Fi), open its options, and choose Advanced Settings.
3. Set IP Address Settings to Manual:
   - IP Address: `10.77.0.2`
   - Subnet Mask: `255.255.255.0`
   - Default Gateway: `10.77.0.1`
4. Set DNS Settings to Manual and Primary DNS to `10.77.0.1`.
5. Save and connect.

From the attacker machine, `ping 10.77.0.2` should now succeed.

## Step 3: run the exploit and trigger the console

Start the exploit on the attacker machine:

```
python3 exploit.py --iface <iface> --firmware 13.60 --target-ip 10.77.0.2 --payload relapse
```

The tool sends a rogue Router Advertisement and listens for DHCPv6 Solicit messages. The console only sends a fresh Solicit when its network connection is established, so with the exploit already running reboot the console (or turn its network connection off and on). A console that already holds a lease only sends Renew or Rebind.

A successful run logs the Solicit, the heap leak `N = 0x...`, the library bases LC and LK, the kernel base, the Relapse stages, and finally:

```
RELAPSE: DONE — thread halted, TCP closed
elfldr payload server should be on port 9021
Exploit time: 4.6s (from first Solicit)
```

After that, elfldr on the console accepts a payload ELF on TCP port 9021. For example the OpenWrt plugin in this repository pushes `pldmgr_v0.6.6.elf` to `10.77.0.2:9021` automatically.

After the exploit the console's network stack is left in a non-standard state until a full power cycle: PSN sign-in, Test Internet Connection, and other network-heavy features may crash or misbehave. A power cycle restores normal operation. The jailbreak lasts until the console is powered off.

## Measured timings (PS5 13.60)

From the console's first DHCPv6 Solicit to `RELAPSE: DONE`:

| Stage | Before | After | Change |
|-------|--------|-------|--------|
| Relapse bootstrap wait | 4.5 s | 0.05 s | `kaslr_leak.py`: sleep from 5000000 us to 50000 us; route lookup sleep from 100000 us to 20000 us |
| Wait for second Solicit after exchange 1 | 5.9 s | 2.7 s | `poc.py`: the exchange 1 Reply carries Status NoAddrsAvail (2) in IA_NA and at top level, so the console restarts Solicit instead of sending Renew/Rebind |
| TCP connect to port 9020 | 0.4 to 1.0 s | below 0.05 s | `exploit.py`: retry every 20 ms from the start, stop on success |
| Relapse stage sleeps | 3.6 s | 0.5 s | `chains/relapse_stages.py`: `stage_setup_batch` sleep from 200 ms to 50 ms; kread and kwrite stages from 50 ms to 5 ms |
| Host sleeps before blobs | 0.24 s | 0.02 s | `chains/relapse.py`: 50 and 20 ms to 5 and 2 ms |
| Total | 16.9 s | 4.65 s | |

Additional changes:

- `chains/relapse.py`: `RELOAD_SIZE` from 0xC000 to 0x6000; `TCP_QUICKACK` re-armed after each received chunk.
- `exploit.py`: Renew and Rebind messages received while waiting for the second Solicit are answered with a NoBinding (3) Reply (the console ignores it; harmless fallback). The reported exploit time is counted from the Solicit that actually yields the heap leak, so DHCPv6 traffic from other devices on the LAN no longer inflates it.

All other logic (vulnerability handling, offsets, ROP and Relapse chains) is unchanged from the upstream fork. Repeat runs on the same console finished in 4.6 to 5.8 seconds.

## Also included

- `openwrt/luci-app-ps5blu`: OpenWrt and ImmortalWrt LuCI plugin that performs the jailbreak automatically at console boot (tested on 13.60), pushes pldmgr v0.6.6 and loads plugins listed in its autoload file.
- `windows/`: one-click Windows GUI and packaged executable.
- `README.md` and `CHANGELOG.zh-CN.md`: Chinese documentation from the parent fork. `README.upstream.md`: English documentation from the original upstream project.

## Notes and troubleshooting

- If the log shows `REJECT: N=... outside expected range` and the Request carries a foreign prefix, another DHCPv6 server (usually the home router) won the exchange. Disable IPv6 or DHCPv6 on the router, or isolate the Layer 2 segment, for example by connecting the console directly to the attacker machine.
- Do not add a DHCPv6 Preference option to the Advertise: the console rejects Advertise messages that contain it.
- Test Internet Connection on an already configured console produces Renew and Rebind, not Solicit. Reboot the console with the exploit already running.
- Do not leave the exploit running on a shared LAN longer than needed: while waiting it multicasts a Router Advertisement to all hosts on the segment every 2 seconds.

## Credits and license

Original exploit, Relapse, kexp, elfldr: Gl0ttis, ufm42, ps5-payload-dev, Dr.Yenyen, mja00, Movinggun, GurPeet, cml and others (see the upstream repository and commit history). Chinese localization, OpenWrt plugin, Windows tool: lzq960605. Timing optimizations: this fork. Provided for educational and research use only, on your own console.
