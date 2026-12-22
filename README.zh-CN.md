# PS5 Blu-Point 简体中文版（v1.2.2）

> 基于 [Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point)（DHCPv6 预认证远程代码执行，PS5 4.03–13.60，14.42 起已修补）的汉化与工程化分支。
> 本 fork：[lzq960605/ps5-blu-point](https://github.com/lzq960605/ps5-blu-point)，工作分支 **`zh-cn`**。English overview of this fork: [README.en.md](README.en.md)
> **一句话看懂**：以前 PS5 每次开机都要手动打开 Y2JB / 小地球 之类的越狱工具点一下；现在路由器装好这个中文插件、PS5 填一次手动 IP，之后每次开机**自动越狱（约 16.5 秒）**，并**自动打开插件管理器、按你保存的清单把 kstuff-ng 等插件逐个开好**，全程不用敲命令。

> 同步的上游提交：`3583807` → `b1366cc`（Relapse 工作区迁出 libSceNet pool）→ `da76f3b` → `11927c5`（去掉硬编码 13.20 偏移，固件无关）→ **`4b69503`（修正 16 个固件 memset/_close 的 GOT 项、Relapse 后恢复 ShellCore 段元数据、还原 11.40/11.60 OID）**。

本版 **已在 PS5 13.60 实机跑通**（ImmortalWrt 24.10.7 路由器 Netcore N60 Pro 作为攻击端）：从 DHCPv6 Solicit 到 `RELAPSE: DONE` 约 **16.5 秒**，Echo OK、kexp rv=0、elfldr 9021 起来；越狱成功后路由器自动推送 **pldmgr v0.6.6**，由它按 `autoload.txt` 自动加载插件（kstuff-ng 等）。

## 加速改动 Speed tuning（本 fork，PS5 13.60 实机验证）

Measured from the PS5's first DHCPv6 Solicit (EUI-64 `fe80::`) to `RELAPSE: DONE`, PS5 13.60, attacker = Linux container (`python:3.13-slim`, `--network host --cap-add NET_RAW --cap-add NET_ADMIN`) on Wi-Fi, router IPv6/DHCPv6 disabled:

| what | before | after | change |
|------|--------|-------|--------|
| Relapse bootstrap wait | 4.5 s | 0.05 s | `kaslr_leak.py`: `r.sleep(5000000)` to `50000`; route-lookup sleep `100000` to `20000` |
| wait for 2nd Solicit after exchange 1 | 5.9 s | 2.7 s | exchange-1 Reply now carries Status NoAddrsAvail (2), in IA_NA and top level (`poc.craft_short_reply`), so the PS5 restarts Solicit instead of going through Renew/Rebind |
| TCP :9020 connect | 0.4–1.0 s | <0.05 s | retry every 20 ms from t=0, break on success (`exploit.py`) |
| Relapse stage sleeps | 3.6 s | 0.5 s | `chains/relapse_stages.py`: `stage_setup_batch` 200 to 50 ms; kread/kwrite stages 50 to 5 ms |
| host sleeps before blobs | 0.24 s | 0.02 s | `chains/relapse.py`: 50 / 20 ms to 5 / 2 ms |
| **total (first Solicit to RELAPSE: DONE)** | **16.9 s** | **4.65 s** | |

Also in this fork:
- `chains/relapse.py`: `RELOAD_SIZE` 0xC000 to 0x6000; `TCP_QUICKACK` re-armed on every `_recv_exact` chunk.
- `exploit.py`: Renew/Rebind seen while waiting for the 2nd Solicit are answered with a NoBinding (3) Reply (the PS5 ignores it; harmless fallback); `t_start` is now taken from the Solicit that actually yields the N leak, so DHCPv6 traffic from other LAN devices no longer inflates `Exploit time`.
- Everything else (vuln logic, offsets, ROP/relapse logic) is unchanged. All timings are hardware-measured; multiple consecutive runs on the same PS5 13.60 completed in 4.6–5.8 s.

## 图解（一图看懂）

### 一张图看懂整个项目

![一图看懂 PS5 Blu-Point 简体中文版 v1.2.2](docs/zh/00_all_in_one.png)

> 也可以直接打开 [docs/zh/00_all_in_one.png](docs/zh/00_all_in_one.png)（1600×2790 长图）。

---

## 一、我们相对上游做了什么（Our Changes）

上游只提供命令行 Python 研究脚本；本分支在不改上游漏洞利用逻辑的前提下，做了以下工程化与本地化（上游源码差异仅两处小补丁，见下）：

### 1. 新增 OpenWrt / ImmortalWrt 插件 `luci-app-ps5blu`（中文 LuCI）
- `openwrt/luci-app-ps5blu/`：OpenWrt 包（`PKGARCH:=all`，依赖 `luci-base python3-light python3-logging`），GitHub Actions 用 **ImmortalWrt 24.10.7 mediatek/filogic SDK** 自动构建 ipk；
- 中文管理页（服务 → PS5 Blu-Point 越狱）：开关、监听接口、PS5 固件（默认 13.60）、失败自动回退（默认关）、目标 IP `10.77.0.2`、路由器别名 `10.77.0.1`、载荷、`autoload_payload`、重试间隔、启停按钮、说明；
- `ps5blu-daemon.sh`：**单实例锁**、启动加 `10.77.0.1/24`、**失败冷却 300 秒**、**连续 2 次失败熔断**（写 `/var/run/ps5blu.fused` 退出，不再循环追打主机）、日志 1MB 轮转、**只有日志出现 `RELAPSE: DONE` 才算成功**（上游异常时也返回 rc=0，不能只看返回码）；
- 越狱成功 → **自动推送 pldmgr ELF 到 `10.77.0.2:9021`**（`ps5blu-push.py`：TCP 发送 + 重试 5 次；第一次通常 Connection refused，1.5 秒后第二次成功）→ 写 `/var/run/ps5blu.done` 并退出，不重复注入；
- ipk **内置 `pldmgr_v0.6.6.elf`**（PLK Payload Manager v0.6.6，2.8MB）；daemon/init/UCI 默认 `autoload_payload=/usr/libexec/ps5blu/payloads/pldmgr_v0.6.6.elf`。

### 2. 自动加载（Autoload）修复与验证
- 上游只负责越狱；我们实现了「越狱成功立即推插件管理器」，并实测 pldmgr 的自动加载卡 `0/10` 问题来自 `/data/pldmgr/autoload.txt`：
  - 原序列第一项 `nanodns`、并含重复 `repo/elfldr@e8cce5d1` → 卡在 0；
  - 修复为新序列（**kstuff-ng 第一、去掉 nanodns 与重复 elfldr**）：
    ```
    !3000
    local/kstuff-ng
    !5000
    local/syslang-zh-hans
    !3000
    repo/shadowmountplus@e8cce5d1
    !3000
    repo/ps5debug-ng@e8cce5d1
    !3000
    repo/ps5-web-file-manager@e8cce5d1
    !3000
    local/ps5upload
    !5000
    local/onionhen
    !5000
    local/patch-bundle-loader-prospero
    !3000
    ```
  - 同时把路由器推送的 pldmgr 从 v0.5.2 升级为 **v0.6.6**（v0.5.2 界面/自动加载异常）。改完后 v0.6.6 成功按列表自动加载插件。
- 备注：`/data/pldmgr/autoload.txt` 属于 PS5 持久数据；仅重装路由器 ipk 不会修改它。若你的机器是旧序列，请照着上面改（或重装后趁越狱时启动 PS5 Web File Manager，用其 `/api/text/save` 写入）。

### 3. Windows 一键破解工具（GUI，简体中文）
- `windows/PS5_BluPoint_一键破解.py` / `一键破解.bat`：Tkinter 图形界面；
- PyInstaller 单文件 exe 发布：`windows/dist/PS5_BluPoint_v1.2.2_win_x64.exe`（内置 `exploit.py/poc.py/rop.py/offsets.py/kaslr_leak.py/chains/external` 全部最新代码，运行时不需装上游脚本）；
- 功能：管理员自提权、自动列网卡并预选有线、临时加 `10.77.0.1/24`（退出还原）、固件默认 13.60（失败可自动回退相邻版本）、payload `relapse`、实时中文日志；
- 前置：管理员、`pip install scapy`、安装 [Npcap](https://npcap.com/)（Windows 发 IPv6 RA）；PS5 手动 IP `10.77.0.2 / 255.255.255.0 / 网关 10.77.0.1 / DNS 10.77.0.1`；
- Windows 工具负责一键越狱本身；自动推送 pldmgr（autoload）目前是 OpenWrt 插件 daemon 的功能。

### 4. 本地化
- 本文件 + `CHANGELOG.zh-CN.md`；Windows GUI 界面/日志中文；OpenWrt LuCI 中文；上游 `README.md` 顶部加了中文说明入口。

### 5. 对上游源码的两处小补丁（其余与上游 `11927c5` 一致）
1. `poc.py` `derive_N`：自动 IP 模式（4-option Solicit）泄漏出的 `N` 可能未按 `0x4000` 对齐或有低位噪声 → **向下取整到 0x4000** 后继续，仍由 `fd_off` 是否在 NetPool 范围校验（手动 IP 6-option 模式原本就是对齐的，不受影响）；
2. `chains/relapse.py` `_recv_exact` 默认超时 **10s → 45s**（relapse 的 kread_batch 较慢，避免误超时；失败轮实测仍可能超时/重置，冷却熔断兜底）。

---

## 二、实机验证记录（PS5 13.60 日版；路由器 Netcore N60 Pro / ImmortalWrt 24.10.7）

```
PS5 手动网络：IP 10.77.0.2 / 子网掩码 255.255.255.0 / 网关 10.77.0.1 / DNS 10.77.0.1
路由器：opkg install luci-app-ps5blu_1.2.2-r1_all.ipk；uci set ps5blu.main.enabled=1；/etc/init.d/ps5blu restart
PS5 重启/点“测试互联网连接” → 约 16.5 秒：
  Solicit → OOB 泄漏 N → GOT leak → LC/LK → KASLR → ROP pivt → TCP → Echo OK → relapse(park_workers/setup_batch/kread_batch/kwrite32_oidc/jitshm/mmap_fd/call_shellcode) → kexp rv=0 status=0 → RELAPSE: DONE
  → 路由自动推送 pldmgr_v0.6.6.elf (2,845,144 B) 到 10.77.0.2:9021 → PUSH_OK attempt=2
  → pldmgr v0.6.6 按 autoload.txt 自动加载插件成功
```

- 耗时：成功轮约 16.5–33 秒（含一次 62 秒慢轮）；`Exploit time` 从首个 Solicit 起算；
- 稳定性：上游 `b1366cc`（工作区迁出 libSceNet pool）之后，成功轮越狱后主机不再必崩（可进 pldmgr/WFM 界面）；但 13.60 仍非 100% 命中，失败轮可能卡在 relapse 的 `park_workers/setup_batch/kread_batch` 或报 `ConnectionResetError`、`Echo failed (0B)`、`timed out`，主机可能卡死/自动重启 → 长按电源 10–15 秒强制关机、等 20 秒再开即可恢复；daemon 的冷却 300s + 连续 2 次失败熔断避免循环追打；
- 上游 `11927c5` 描述硬件确认 13.60（Dr.YenYen）；本分支同步后尚未再刷机复测 11927c5（路由器当前运行的是 11927c5 之前的 `b1366cc` 稳定实测组合），重新安装 v1.2.2 ipk 即可使用最新链路。

### 安全/使用提醒
- 越狱后 `libSceNet` 定时器线程/网络栈被改写，PSN 登录、“测试互联网连接”等网络操作可能异常或崩溃；**重启主机即恢复**（越狱为内存态）。建议只在需要时手动启用，不作为日常开机常驻；
- 手动 IP `10.77.0.2` 若网关指向路由器会被 NAT 出网 → 开机可能自动检查系统/游戏更新。可在路由器加 fw4 规则阻止其出网（只挡转发，不影响二层 DHCPv6/ROP）：
  ```
  /usr/share/nftables.d/chain-pre/forward/10-block-ps5-update.nft:
  iifname "br-lan" ip saddr 10.77.0.2 counter drop comment "ps5blu: block PS5 10.77.0.2 internet"
  ```
  并关闭 PS5 自动更新；
- 14.42+ 已修补，不支持；仅用于你自己的主机。

---

## 三、安装与使用

### A. OpenWrt 插件（推荐，自动越狱 + 推 pldmgr）
从本仓库 [Releases](https://github.com/lzq960605/ps5-blu-point/releases) 下载 `luci-app-ps5blu_1.2.2-r1_all.ipk` 或自行编译：

```sh
# 方式 1：直接安装（ImmortalWrt 24.10 系列，需 luci-base/python3-light/python3-logging）
opkg install luci-app-ps5blu_1.2.2-r1_all.ipk
rm -rf /tmp/luci-*
# LuCI → 服务 → PS5 Blu-Point 越狱：勾选“开机自动运行”可不必；测试时可直接 SSH：
uci set ps5blu.main.enabled=1
uci set ps5blu.main.firmware=13.60
uci set ps5blu.main.auto_fallback=0
uci commit ps5blu
/etc/init.d/ps5blu restart
# 日志：tail -f /tmp/ps5blu.log

# 方式 2：SDK 编译
# 把 openwrt/luci-app-ps5blu 放进 SDK 的 package/，make package/luci-app-ps5blu/compile V=s
# 或 GitHub Actions（.github/workflows/build-ipk.yml，push main/zh-cn 自动构建并上传 artifact）
```

每次越狱成功后 daemon 写 `/var/run/ps5blu.done` 并退出；要再跑一次：`rm -f /var/run/ps5blu.done /var/run/ps5blu.fused /tmp/ps5blu.log; uci set ps5blu.main.enabled=1; uci commit; /etc/init.d/ps5blu restart`。

### B. Windows 一键工具
下载 Release 里的 `PS5_BluPoint_v1.2.2_win_x64.exe`，右键**以管理员身份运行**；exe 内置 Python+scapy，只需装一次 Npcap 驱动。PS5 改手动 IP `10.77.0.2` 后点「开始一键破解」，再在 PS5 点“测试互联网连接”或重启。也可直接源码运行 `windows\一键破解.bat`（需 Python 3.8+、scapy、Npcap）。

### C. 上游原始命令行（Linux / Windows 源码）
仍可按上游 README 使用 `exploit.py --iface eth0 --target-ip 10.77.0.2 --firmware 13.60 --payload relapse`；本分支文件与上游 `11927c5` 同步。

---

## 四、目录结构

```
├── exploit.py / poc.py / rop.py / offsets.py / kaslr_leak.py   上游利用链 + zh 补丁
├── chains/                       relapse 内核链（上游 11927c5：固件无关偏移）
├── external/                     kexp / elfldr 等第三方 payload
├── tools/                        replay_chain.py / verify*.py + ps5blu-cfg（调试用的 PS5 文件代理）
├── openwrt/luci-app-ps5blu/      OpenWrt 插件源码 + payload（含 pldmgr_v0.6.6.elf）
├── windows/                      Windows 一键工具源码 + dist exe
├── .github/workflows/build-ipk.yml   GitHub Actions：ImmortalWrt SDK 构建 ipk
├── README.zh-CN.md / CHANGELOG.zh-CN.md
```

## 五、Credits / License
- 上游漏洞利用与 relapse/kexp/wobkot/elfldr：Gl0ttis、ufm42、ps5-payload-dev、Dr.Yenyen、mja00、Movinggun、GurPeet、cml 等（见上游 README/commits）；
- Payload Manager v0.6.6 by PLK（`itsPLK/ps5-payloads-mirror` 分发）；
- 本汉化/OpenWrt/Windows 适配：lzq960605。上游声明为教育/研究用途，仅供自己的主机测试。
