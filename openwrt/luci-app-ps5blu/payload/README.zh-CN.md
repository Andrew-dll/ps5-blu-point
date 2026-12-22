# PS5 Blu-Point 简体中文版 · OpenWrt 开机自动越狱插件 + Windows 一键破解工具

上游：[Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point)（DHCPv6 预认证远程代码执行，PS5 **4.03–13.60** 可越狱，**14.42 起已修补**）。

本仓库是上游的简体中文适配版，新增：

```
openwrt/luci-app-ps5blu/      OpenWrt / ImmortalWrt LuCI 中文管理插件（开机自动越狱）
windows/PS5_BluPoint_一键破解.py   Windows 图形化一键破解工具（中文日志、自动选网卡、临时加 IP、固件自动尝试）
windows/一键破解.bat           双击入口（会请求管理员权限）
```

> 免责：本工具会接管 PS5 的 DHCPv6 客户端（libSceNet 定时器/会话链被改写），越狱后 PSN 登录、“测试互联网连接”等网络操作可能异常或崩溃，**重启（断电重启）主机即恢复**。仅用于你自己的主机。上游没有对 13.60 做过实机验证（它只在 13.20 上实测），13.60 的偏移来自静态偏移表，首次测试请做好主机需要重启的准备。

## 一、原理（上游 README 摘要）

1. PS5 启动联网 / “测试互联网连接” 时发出 DHCPv6 Solicit；
2. 伪造的 Advertise/Reply 触发 `libSceNet.sprx` 三个漏洞：IA_NA 越界读（破 ASLR）、DNS 选项栈溢出（9 个 DNS 选项压过 16 项缓冲）、NetPool unlink（任意写）；
3. 劫持 libSceNet 定时器回调 → 栈迁移到 ROP → TCP pivot 加载下一阶段 → route socket 泄露 KASLR；
4. 运行 Relapse（AIO multi-wait UAF → sysctl OID 读写 → 提权）→ kexp → elfldr，最后在 `SceRedisServer` 里启动 bootstrap，完成越狱。约 16 秒。

## 二、OpenWrt / ImmortalWrt 插件（路由器：Netcore N60 Pro / ImmortalWrt 24.10 验证过路径）

### 目录结构

```
openwrt/luci-app-ps5blu/
├── Makefile
└── root/
    ├── etc/config/ps5blu                     UCI 配置（enabled/iface/firmware/target_ip/...）
    ├── etc/init.d/ps5blu                     procd 启动脚本（开机自启 + 崩溃自动拉起）
    ├── usr/libexec/ps5blu/ps5blu-daemon.sh   守护脚本：加 10.77.0.1/24，循环运行 exploit.py
    ├── usr/libexec/ps5blu/                   （安装时放入上游 Python 源码）
    ├── usr/share/luci/menu.d/luci-app-ps5blu.json
    ├── usr/share/rpcd/acl.d/luci-app-ps5blu.json
    └── www/luci-static/resources/view/ps5blu.js   中文管理页（服务 → PS5 Blu-Point 越狱）
```

### 方式 A：OpenWrt SDK 编译 ipk

```sh
# 把 ps5-blu-point-zh 整个目录放进 SDK 的 package/ 下（目录名任意）
cd openwrt-sdk
make defconfig
make package/luci-app-ps5blu/compile V=s
# 产物：bin/packages/*/base/luci-app-ps5blu_1.0.0-1_all.ipk
opkg install luci-app-ps5blu_1.0.0-1_all.ipk
```

Makefile 依赖 `luci-base python3-light python3-logging`；上游 `exploit.py` 在 Linux 上只用 Python 标准库 raw socket，**不需要 scapy**（scapy 仅 Windows 发 RA 用）。

### 方式 B：不编译，直接 scp 到路由器（推荐，3 分钟）

```powershell
# 1) 路由器装 Python3（ImmortalWrt：opkg；OpenWrt 24 用 apk）
ssh root@192.168.10.1 "opkg update && opkg install python3-light python3-logging"

# 2) 拷贝插件文件（Windows PowerShell，已配 SSH 公钥）
$src = "C:\Users\lzq18\Documents\deepseek-harness\default-workspace\ps5-blu-point-zh"
scp -r "$src\openwrt\luci-app-ps5blu\root\*" root@192.168.10.1:/
scp "$src\exploit.py" "$src\poc.py" "$src\rop.py" "$src\offsets.py" "$src\kaslr_leak.py" root@192.168.10.1:/usr/libexec/ps5blu/
scp -r "$src\chains" "$src\external" root@192.168.10.1:/usr/libexec/ps5blu/

# 3) 权限 + 清 LuCI 缓存
ssh root@192.168.10.1 "chmod +x /etc/init.d/ps5blu /usr/libexec/ps5blu/ps5blu-daemon.sh; /etc/init.d/rpcd restart; rm -rf /tmp/luci-*"

# 4) 用 UCI 配置并开机自启（之后也可在 LuCI「服务 → PS5 Blu-Point 越狱」里改）
ssh root@192.168.10.1 "uci set ps5blu.main.enabled=1; uci set ps5blu.main.firmware=13.60; uci commit ps5blu; /etc/init.d/ps5blu enable; /etc/init.d/ps5blu restart"
```

> 若 `scp` 不认目录合并：先 `ssh root@192.168.10.1 "mkdir -p /usr/libexec/ps5blu"`，`scp -r` 整个 `root/*` 会按 `etc/`、`usr/`、`www/` 覆盖到根目录。

### 中文管理界面

浏览器打开 `http://192.168.10.1/cgi-bin/luci/` → **服务 → PS5 Blu-Point 越狱**：

- 开机自动运行（开关）
- 监听接口（默认 br-lan）
- PS5 固件版本（默认 13.60）
- 失败自动回退相邻版本
- PS5 目标 IP（10.77.0.2）/ 路由器附加地址（10.77.0.1）/ 载荷 relapse / 重试间隔
- 按钮：重启服务 / 停止服务 / 启动服务 / 打开系统日志（搜 ps5blu）

### PS5 端设置（一次性）

1. PS5：设置 → 网络 → 设定 → 设定互联网连接 → 选 **有线 LAN** → 高级设置 → IP 手动：
   - IP 地址 `10.77.0.2`
   - 子网掩码 `255.255.255.0`
   - 默认网关 `10.77.0.1`
   - 主要 DNS `10.77.0.1`
2. 之后每次开机只要网线插着（或点一次“测试互联网连接”），PS5 自动发 DHCPv6 Solicit → 路由器守护进程自动发诱饵包 → ~16 秒完成越狱。
3. 状态查看：`ssh root@192.168.10.1 "tail -f /tmp/ps5blu.log"` 或系统日志。

### 注意

- 插件会临时给 br-lan 加 `10.77.0.1/24`（停止服务时 `ip addr del` 移除）；路由器原有 192.168.10.1 管理地址不受影响。
- 路由器自带的 odhcpd/dnsmasq DHCPv6 服务可能会抢答；若日志里一直等不到 Solicit，在 LuCI → 网络 → 接口 → LAN → DHCP 服务器 → IPv6 设置 里把“RA 服务/DHCPv6 服务”设为 **已禁用**（纯 IPv4 家庭网无影响），再重启服务。
- 13.60 是静态偏移；如失败可把固件改 13.42/13.40… 或开自动回退。14.42+ 无效。

## 三、Windows 一键破解工具

前置：Windows 10/11，Python 3.8+（安装时勾选 Add to PATH），`pip install scapy`，并安装 [Npcap](https://npcap.com/)（发 IPv6 Router Advertisement 用）。

```powershell
cd C:\Users\lzq18\Documents\deepseek-harness\default-workspace\ps5-blu-point-zh\windows
python -m pip install scapy
# 右键「一键破解.bat」→ 以管理员身份运行；或管理员 PowerShell：
python .\PS5_BluPoint_一键破解.py
```

工具功能（界面简体中文）：

- 自动列出 Up 状态网卡，自动预选有线网卡（可下拉改），显示 InterfaceIndex / MAC / 速率；
- 自动给所选网卡临时加 `10.77.0.1/24`（`SkipAsSource`），停止/关闭窗口时移除；
- 固件：默认 13.60；选「自动识别（推荐）」= 先 13.60、失败按相邻版本回退（上游没有指纹式固件探测，这是按偏移表试配）；
- 一键启动：`exploit.py --ifindex N --target-ip 10.77.0.2 --firmware FW --payload relapse`，实时中文日志（ASLR 绕过 / GOT 泄露 / 提权 / kexp / elfldr 等）；
- “复制 PS5 端设置步骤”按钮。

操作顺序：把 PS5 与电脑接到同一交换机（或网线直连）→ PS5 网络按上面「PS5 端设置」改手动 `10.77.0.2` → 工具点 **开始一键破解** → 在 PS5 上点 **测试互联网连接** 或重启 PS5，等约 16 秒。

## 四、上游汉化说明

- 文档：本文件即完整中文版说明（上游 README 的 Windows/Linux 用法、原理、固件表均已译出并补充本机路径）。
- 界面：Windows 工具界面与日志汉化（内置 zh 词典，逐行替换上游英文输出关键词，未命中的行保留原文以便对照上游 issue）。
- 上游 `exploit.py` 终端输出仍为英文原样（保证与上游代码/偏移表零偏差，便于更新），中文日志由 Windows 工具层提供。
- 固件支持（上游表）：8.00–13.60 完整越狱（Live-tested 仅 13.20）；7.00–7.61 完整越狱（待实测）；4.03–6.50 仅 RCE+KASLR；14.22–14.23 有漏洞未推导偏移；14.42+ 已修补。

## 五、实机测试（PS5 13.60）

本机 13.60 实测流程（需要你或我这边在主机上触发）：

1. 路由器插件：确认 `/tmp/ps5blu.log` 出现 `尝试固件 13.60 …`、`Solicit`、`N = 0x…`、`LC = …/LK = …` 直到进程 rc=0；或在 Windows 工具里点开始后到 PS5 点测试连接。
2. 成功标志：日志走完 ASLR → GOT leak → KASLR → relapse/escalation → kexp → elfldr，返回码 0；PS5 端越狱完成（与 13.60 现有 jailbreak 状态一致）。
3. 若日志在 “ASLR bypass failed” 结束：多为 PS5 没有发 Solicit（网段不对/未手动设 10.77.0.2/未点测试连接）或路由器 odhcpd 抢答，按上面注意排查。
4. 测试后重启 PS5 可恢复被改写的网络栈。

> 说明：本次交付已完成源码适配、中文界面、Windows 工具与安装教程；实机触发（PS5 点击“测试互联网连接”/重启）需在主机上操作，我这边无法代替你按主机，按上面日志判定即可。
