<p align="center">
  <img src="assets/banner.svg" alt="PS5 Blu-Point banner" width="900">
</p>

<h1 align="center">PS5 Blu-Point</h1>

<p align="center">
  Pre-authentication DHCPv6 remote code execution and Relapse kernel jailbreak for the PlayStation 5, over the local network, with no interaction on the console.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/firmware-8.00%20to%2013.60-0070d1?style=flat-square" alt="Firmware 8.00 to 13.60">
  <img src="https://img.shields.io/badge/PS5%2013.60-hardware%20tested-2ea44f?style=flat-square" alt="Hardware tested on PS5 13.60">
  <img src="https://img.shields.io/badge/first%20Solicit%20to%20DONE-4.65%20s-8957e5?style=flat-square" alt="4.65 seconds">
  <img src="https://img.shields.io/badge/python-3-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python 3">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-555555?style=flat-square" alt="Platform: Linux and Windows">
</p>

---

Fork of [lzq960605/ps5-blu-point](https://github.com/lzq960605/ps5-blu-point), itself a localized and extended fork of [Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point). Branch: `zh-cn`.

## Contents

- [Overview](#overview)
- [Getting started](#getting-started)
- [Step 1: prepare the attacker machine](#step-1-prepare-the-attacker-machine)
- [Step 2: configure the console](#step-2-configure-the-console)
- [Step 3: run the exploit and trigger the console](#step-3-run-the-exploit-and-trigger-the-console)
- [Expected output](#expected-output)
- [Always-on daemon (Linux)](#always-on-daemon-linux)
- [Speed tuning](#speed-tuning)
- [Also included](#also-included)
- [Something went wrong?](#something-went-wrong)
- [Credits](#credits)

## Overview

The exploit abuses three bugs in the DHCPv6 client of `libSceNet.sprx`:

1. **Out-of-bounds read** while parsing the IA_NA option. Leaks heap metadata and defeats ASLR in one exchange.
2. **Stack buffer overflow** in the DNS server address parser. Nine DNS options overflow a 16-entry buffer.
3. **Unsafe unlink** in the NetPool allocator. Gives a write-what-where primitive.

The chain then leaks the library bases, pivots to a TCP listener on the console (port 9020), leaks the kernel base through a route socket trick, runs the Relapse kernel exploit (AIO multi-wait mode 0 use-after-free that turns sysctl OID corruption into kernel read and write), escalates privileges in SceShellCore, and loads kexp and elfldr. elfldr then listens on the console at port 9021 for payload ELF files.

## Getting started

| Console | Firmware | Chain |
| --- | --- | --- |
| PS5 | 8.00 to 13.60 | Full jailbreak: DHCPv6 RCE, KASLR leak, Relapse, kexp and elfldr |
| PS5 | 14.42 and later | Patched, not supported |

Everything below was measured on a retail PS5 running 13.60.

Requirements:

- Attacker machine on the same Layer 2 segment as the console, with an interface that has IPv6 enabled and a link-local address.
- Root on the attacker machine for raw sockets, or a container with host networking and raw socket capabilities instead.
- Python 3. No third-party packages are needed on Linux.
- No competing DHCPv6 server on the same segment. Disable IPv6, or the DHCPv6 server, on the home router for the duration.

## Step 1: prepare the attacker machine

Assign the static IPv4 address to the interface:

```
ip addr add 10.77.0.1/24 dev <iface>
```

Check that the interface has a link-local IPv6 address:

```
ip -6 addr show dev <iface>
```

If there is no `fe80::` address, IPv6 is disabled on the interface. Enable it first, for example with `sysctl net.ipv6.conf.<iface>.disable_ipv6=0`.

If you prefer not to run as root, use a container that shares the host network namespace:

```
docker run --rm -it --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$PWD:/work" -w /work python:3.13-slim \
  python3 exploit.py --iface <iface> --firmware 13.60 --target-ip 10.77.0.2 --payload relapse
```

## Step 2: configure the console

On the PS5:

1. Go to **Settings**, **Network**, **Settings**, and open **Set Up Internet Connection**.
2. Select the connection that is on the same network as the attacker machine (LAN cable or Wi-Fi), open its options, and choose **Advanced Settings**.
3. Set **IP Address Settings** to **Manual**:
   - IP Address: `10.77.0.2`
   - Subnet Mask: `255.255.255.0`
   - Default Gateway: `10.77.0.1`
4. Set **DNS Settings** to **Manual** and **Primary DNS** to `10.77.0.1`.
5. Save and connect.

From the attacker machine, `ping 10.77.0.2` should now succeed.

## Step 3: run the exploit and trigger the console

Start the exploit on the attacker machine:

```
python3 exploit.py --iface <iface> --firmware 13.60 --target-ip 10.77.0.2 --payload relapse
```

The tool sends a rogue Router Advertisement and listens for DHCPv6 Solicit messages. The console only sends a fresh Solicit when its network connection is established, so with the exploit already running reboot the console, or turn its network connection off and on.

> [!NOTE]
> A console that already holds a lease only sends Renew or Rebind, which the exploit ignores or answers without effect. Reboot the console with the exploit already listening.

> [!WARNING]
> After the exploit the console's network stack is left in a non-standard state until a full power cycle. PSN sign-in, Test Internet Connection, and other network-heavy features may crash or misbehave. A power cycle restores normal operation. The jailbreak lasts until the console is powered off.

## Expected output

A successful run logs the Solicit, the heap leak `N = 0x...`, the library bases LC and LK, the kernel base, the Relapse stages, and finally:

```
RELAPSE: DONE — thread halted, TCP closed
elfldr payload server should be on port 9021
Exploit time: 4.6s (from first Solicit)
```

After that, elfldr on the console accepts a payload ELF on TCP port 9021. For example the OpenWrt plugin in this repository pushes `pldmgr_v0.6.6.elf` to `10.77.0.2:9021` automatically.

## Always-on daemon (Linux)

`linux/ps5blu-daemon.sh` keeps an always-on Linux host listening, so the console is jailbroken every time it boots. Install it with a user cron entry:

```
git clone https://github.com/Andrew-dll/ps5-blu-point ~/ps5-blu-point
(crontab -l 2>/dev/null; echo "@reboot $HOME/ps5-blu-point/linux/ps5blu-daemon.sh --always-on --hen") | crontab -
```

Start it right away without rebooting:

```
nohup ~/ps5-blu-point/linux/ps5blu-daemon.sh --always-on --hen >/dev/null 2>&1 &
```

| Flag | Effect |
| --- | --- |
| `--always-on` | Keeps the DHCPv6 Solicit listener permanently active (`exploit.py --forever`), so every console boot is picked up at once. Without it, each run is the normal 15-attempt cycle before the listener restarts |
| `--hen` | After the jailbreak, pushes the latest release ELF of [Andrew-dll/AniketosHEN_2.0](https://github.com/Andrew-dll/AniketosHEN_2.0) to port 9021. `linux/ps5blu-update.py` fetches the latest release in the background on start and every 30 minutes, caches it in `~/ps5blu/payloads` and verifies its sha256. Without `--hen`, `pldmgr_v0.6.6.elf` from the repository is pushed instead |
| `--hen-repo OWNER/REPO` | Use another release repository together with `--hen` |
| `--iface`, `--firmware`, `--target`, `--ra` | Override interface, console firmware, console IP and Router Advertisement interval |

What it does:

- Enables IPv6 on the interface and adds the 10.77.0.1/24 address.
- Runs the exploit in a `python:3.13-slim` container with host networking and raw socket capabilities.
- Watches the log and pushes the payload ELF to port 9021 the moment `RELAPSE: DONE` appears, retrying every 0.1 seconds while elfldr comes up.
- Restarts the listener right after a successful jailbreak, ready for the next console boot.
- Log: `~/ps5blu/ps5blu.log`, single instance via flock.

Settings can be overridden with environment variables: `PS5BLU_IFACE`, `PS5BLU_FW`, `PS5BLU_TARGET`, `PS5BLU_IP`, `PS5BLU_PAYLOAD`, `PS5BLU_RA`, `PS5BLU_UPD_INTERVAL`, `PS5BLU_HEN_REPO`, `PS5BLU_STATE`.

Stop it with `pkill -f ps5blu-daemon.sh` and remove the `@reboot` line with `crontab -e`.

## Speed tuning

From the console's first DHCPv6 Solicit to `RELAPSE: DONE`, PS5 13.60: **16.9 s before, 4.65 s after**. Repeat runs finished in 4.6 to 5.8 seconds.

| Stage | Before | After | Change |
| --- | --- | --- | --- |
| Relapse bootstrap wait | 4.5 s | 0.05 s | `kaslr_leak.py`: sleep from 5000000 us to 50000 us; route lookup sleep from 100000 us to 20000 us |
| Wait for second Solicit after exchange 1 | 5.9 s | 2.7 s | `poc.py`: the exchange 1 Reply carries Status NoAddrsAvail (2) in IA_NA and at top level, so the console restarts Solicit instead of sending Renew and Rebind |
| TCP connect to port 9020 | 0.4 to 1.0 s | below 0.05 s | `exploit.py`: retry every 20 ms from the start, stop on success |
| Relapse stage sleeps | 3.6 s | 0.5 s | `chains/relapse_stages.py`: `stage_setup_batch` sleep from 200 ms to 50 ms; kread and kwrite stages from 50 ms to 5 ms |
| Host sleeps before blobs | 0.24 s | 0.02 s | `chains/relapse.py`: 50 and 20 ms to 5 and 2 ms |
| **Total** | **16.9 s** | **4.65 s** | |

Also changed:

- `chains/relapse.py`: `RELOAD_SIZE` from 0xC000 to 0x6000; `TCP_QUICKACK` re-armed after each received chunk.
- `exploit.py`: Renew and Rebind messages received while waiting for the second Solicit are answered with a NoBinding (3) Reply, which the console ignores; harmless fallback. The reported exploit time is counted from the Solicit that actually yields the heap leak, so DHCPv6 traffic from other devices on the LAN no longer inflates it.

All other logic, including vulnerability handling, offsets, ROP and Relapse chains, is unchanged from the upstream fork.

## Also included

| Path | What it is |
| --- | --- |
| `linux/` | Always-on daemon script, started by cron at boot, for an attacker machine that stays powered on |
| `openwrt/luci-app-ps5blu` | OpenWrt and ImmortalWrt LuCI plugin. Jailbreaks the console automatically at boot (tested on 13.60), pushes pldmgr v0.6.6 and loads the plugins listed in its autoload file |
| `windows/` | One-click Windows GUI and packaged executable |
| `vuln_test.py` | Firmware-independent vulnerability checker, confirms the OOB read and the DNS overflow |
| `tools/` | Offset verification and ROP chain replay tools |
| `README.upstream.md` | English documentation from the original upstream project |
| `README.zh-CN.md`, `CHANGELOG.zh-CN.md` | Chinese documentation from the parent fork |

## Something went wrong?

- **`REJECT: N=... outside expected range` and the Request carries a foreign prefix.** Another DHCPv6 server, usually the home router, won the exchange. Disable IPv6 or DHCPv6 on the router, or isolate the Layer 2 segment, for example by connecting the console directly to the attacker machine.
- **The console refuses our Advertise.** Do not add a DHCPv6 Preference option to the Advertise: the console rejects Advertise messages that contain it.
- **The console never sends a new Solicit.** Test Internet Connection on an already configured console produces Renew and Rebind, not Solicit. Reboot the console with the exploit already running.
- **Other devices on the LAN.** Do not leave the exploit running longer than needed: while waiting it multicasts a Router Advertisement to all hosts on the segment every 2 seconds.

## Credits

Built on the work of the PlayStation homebrew scene.

| Project | Used for |
| --- | --- |
| [Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point) | DHCPv6 pre-auth RCE chain, KASLR leak, Relapse kernel exploit (Gl0ttis, ufm42, ps5-payload-dev, Dr.Yenyen, mja00, Movinggun, GurPeet, cml and others) |
| [lzq960605/ps5-blu-point](https://github.com/lzq960605/ps5-blu-point) | Chinese localization, OpenWrt plugin, Windows one-click tool |
| [kexp](https://github.com/ufm42/kexp), [elfldr](https://github.com/ps5-payload-dev/elfldr) | Kernel payload delivery and ELF loading on port 9021 |
| PLK | Payload Manager v0.6.6 bundled with the OpenWrt plugin |

Timing optimizations: this fork. Provided for educational and research use only, on your own console.
