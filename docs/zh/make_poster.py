# -*- coding: utf-8 -*-
"""一图看懂 PS5 Blu-Point 简体中文版 v1.2.0（把 4 张图合成一张长图海报）"""
import os
import make_infographics as mi
from PIL import Image, ImageDraw

mi.W, mi.H = 1600, 2790
W, H = mi.W, mi.H
OUT = os.path.dirname(os.path.abspath(__file__))

def section(d, y, no, title, sub=""):
    d.rounded_rectangle((60, y + 4, 68, y + 46), radius=4, fill=mi.hexrgb(mi.CYAN))
    mi.T(d, (86, y), no, mi.font(24, True), mi.CYAN)
    mi.T(d, (86 + int(d.textlength(no, font=mi.font(24, True))) + 16, y - 8), title, mi.font(40, True), mi.WHITE)
    if sub:
        mi.T(d, (W - 60, y + 10), sub, mi.font(23), mi.MUTED, "ra")
    return y + 62

def poster():
    img = mi.bg()
    mi.soft_glow(img, 140, 90, 260, mi.CYAN, 26); mi.soft_glow(img, W - 140, 80, 280, mi.PURPLE, 26)
    d = ImageDraw.Draw(img)
    # ---------- header
    d.rounded_rectangle((60, 46, 68, 174), radius=4, fill=mi.hexrgb(mi.CYAN))
    mi.T(d, (88, 46), "PS5 Blu-Point 简体中文版 v1.2.0  ·  一图看懂", mi.font(25, True), mi.CYAN)
    mi.T(d, (88, 84), "PS5 13.60 自动越狱，还能自动加载插件", mi.font(60, True), mi.WHITE)
    mi.T(d, (90, 164), "把上游的研究脚本，做成路由器里点一下就能用的中文插件 + Windows 一键工具（已实机验证）", mi.font(26), mi.MUTED)
    mi.pill(d, (1130, 48), "PS5 13.60 实测通过", mi.font(21, True), mi.GREEN, "#0d2a24", 14, 6, mi.GREEN)
    mi.pill(d, (1360, 48), "14.42+ 已修补", mi.font(21, True), mi.PINK, "#2b1521", 14, 6, mi.PINK)

    # ---------- one-liner before/after
    y = 218
    mi.rr(d, (60, y, 1540, y + 140), 20, "#16263b", None, 0)
    mi.T(d, (86, y + 18), "一句话：", mi.font(28, True), mi.AMBER)
    mi.T(d, (240, y + 18), "以前越狱靠敲英文命令、成功完还得手动开插件管理器一个个加插件；", mi.font(27), mi.WHITE)
    mi.T(d, (240, y + 64), "现在：路由器装个中文插件 → PS5 填好手动 IP → 重启 → 16.5 秒自动越狱并自动加载 kstuff 等插件。", mi.font(27, True), mi.GREEN)

    # ---------- 1. 5-step flow
    y = 392
    y = section(d, y, "01", "它是怎么工作的？（5 步）", "路由器 = ImmortalWrt / OpenWrt；PS5 = 13.60")
    steps = [
        ("①", "PS5 设手动 IP", "设置→网络→有线 LAN→手动\nIP 10.77.0.2\n掩码 255.255.255.0\n网关/DNS 10.77.0.1", mi.CYAN),
        ("②", "触发联网", "重启 PS5，或点一次\n「测试互联网连接」\nPS5 发出 DHCPv6\nSolicit 包", mi.PURPLE),
        ("③", "路由器自动越狱", "ps5blu 插件在\nImmortalWrt 上\n自动发包越狱\nROP → 内核提权 ~16.5 秒", mi.AMBER),
        ("④", "自动推插件管理器", "越狱成功\nRELAPSE: DONE\n推 pldmgr v0.6.6 (2.8MB)\n到 PS5:9021\n重试 5 次，第 2 次成功", mi.GREEN),
        ("⑤", "插件自动加载", "pldmgr 读取\n/data/pldmgr/autoload.txt\n依次加载 kstuff-ng、\nsyslang、shadowmountplus 等", mi.PINK),
    ]
    bw, gap = 282, 22
    for i, (n, title, body, color) in enumerate(steps):
        x = 60 + i * (bw + gap); yy = y
        mi.rr(d, (x, yy, x + bw, yy + 392), 22, mi.CARD, color, 2)
        d.ellipse((x + 20, yy + 20, x + 74, yy + 74), fill=mi.hexrgb(color))
        mi.T(d, (x + 47, yy + 46), n, mi.font(27, True), "#07111f", "mm")
        mi.T(d, (x + 22, yy + 92), title, mi.font(28, True), mi.WHITE)
        mi.para(d, (x + 22, yy + 142), body, mi.font(23), mi.MUTED, bw - 44, 38)
        if i < 4:
            mi.arrow(d, x + bw + 2, yy + 190, x + bw + gap - 3, yy + 190, color, 4, 10)
    # output row
    y += 414
    mi.rr(d, (60, y, 1540, y + 92), 18, mi.CARD2, mi.BORDER, 2)
    mi.T(d, (86, y + 16), "最终效果：", mi.font(27, True), mi.GREEN)
    mi.T(d, (252, y + 16), "PS5 越狱成功（kexp rv=0 · elfldr 9021）  →  pldmgr v0.6.6 自动启动  →  按 autoload 列表自动加载你的插件", mi.font(25), mi.WHITE)
    mi.T(d, (86, y + 54), "你不用再 SSH 敲 exploit.py，也不用越狱后手动打开插件管理器逐个点启动。", mi.font(22), mi.MUTED)

    # ---------- 2. what we changed
    y += 132
    y = section(d, y, "02", "我们改了什么？（上游只给研究脚本，我们做成开箱即用）", "同步上游 11927c5 · 分支 zh-cn")
    cards = [
        ("OpenWrt 中文插件", mi.CYAN, ["luci-app-ps5blu 1.2.0：中文 LuCI 页面", "开关 / 固件 13.60 / 目标 IP / 载荷 / 日志", "ImmortalWrt SDK + GitHub Actions 自动构建 ipk", "安装一次，之后路由器开机即可待命"]),
        ("越狱后自动加载", mi.GREEN, ["ipk 内置 pldmgr_v0.6.6.elf，越狱成功自动推到 9021", "修好 autoload.txt：kstuff-ng 第一、去掉 nanodns 和重复 elfldr", "实测 pldmgr v0.6.6 自动加载 kstuff-ng 等插件成功", "不用再手动开插件管理器"]),
        ("Windows 一键 exe", mi.AMBER, ["单文件 PyInstaller GUI，内置最新 exploit 全代码", "选网卡 · 自动加 10.77.0.1/24 · 实时中文日志", "固件 13.60（可自动回退）· 需 scapy + Npcap", "不想用路由器时：双击 exe 也能越狱"]),
        ("安全保险丝 + 汉化", mi.PINK, ["单实例锁 · 失败冷却 300 秒 · 连续 2 次失败熔断", "只认日志 RELAPSE: DONE 才算成功（不信 rc=0）", "成功写 done 退出，不重复注入已越狱主机", "中文 README / CHANGELOG / Linux+Win 全中文日志"]),
    ]
    cw, cg = 354, 21
    for i, (title, color, lines) in enumerate(cards):
        x = 60 + i * (cw + cg)
        mi.rr(d, (x, y, x + cw, y + 440), 20, mi.CARD, color, 2)
        d.rounded_rectangle((x + 24, y + 24, x + 24 + 46, y + 24 + 8), radius=4, fill=mi.hexrgb(color))
        mi.T(d, (x + 24, y + 46), title, mi.font(29, True), mi.WHITE)
        yy = y + 104
        for ln in lines:
            d.ellipse((x + 26, yy + 10, x + 36, yy + 20), fill=mi.hexrgb(color))
            # 小字换行
            yy2 = mi.para(d, (x + 48, yy), ln, mi.font(20), mi.MUTED, cw - 74, 29)
            yy = yy2 + 14
    y += 480

    # ---------- 3. three steps
    y = section(d, y, "03", "小白三步：装好 → 设 IP → 重启，就自动越狱", "实测 ImmortalWrt 24.10.7 · Netcore N60 Pro")
    cards3 = [
        ("STEP 1", "路由器装插件", mi.CYAN, [
            "从 Releases 下载附件：", "luci-app-ps5blu_1.2.0-r1_all.ipk", "SSH / 系统→软件包 安装：", "opkg install luci-app-ps5blu_", "  1.2.0-r1_all.ipk", "刷新 LuCI →「服务 → PS5 Blu-Point 越狱」"]),
        ("STEP 2", "PS5 改手动 IP", mi.PURPLE, [
            "PS5：设置 → 网络 → 设定互联网连接", "选 有线 LAN → 手动设置：", "IP 地址      10.77.0.2", "子网掩码    255.255.255.0  ← 必须填!", "默认网关    10.77.0.1", "首选 DNS    10.77.0.1   备用 DNS 0.0.0.0"]),
        ("STEP 3", "启用 → 重启 → 完成", mi.GREEN, [
            "LuCI 勾选「开机自动运行」保存，或 SSH：", "uci set ps5blu.main.enabled=1", "uci commit ps5blu", "/etc/init.d/ps5blu restart", "在 PS5 点「测试互联网连接」或重启主机", "约 16.5 秒越狱 → 推 pldmgr → 自动加载插件"]),
    ]
    for i, (tag, title, color, lines) in enumerate(cards3):
        x = 60 + i * 500; bw = 470
        mi.rr(d, (x, y, x + bw, y + 372), 22, mi.CARD, color, 2)
        mi.pill(d, (x + 24, y + 20), tag, mi.font(22, True), "#07111f", color, 16, 5)
        mi.T(d, (x + 24, y + 74), title, mi.font(32, True), mi.WHITE)
        yy = y + 130
        for ln in lines:
            pure = all(ord(ch) < 128 for ch in ln)
            f = mi.font(20, mono=True) if pure else mi.font(21)
            mi.T(d, (x + 24, yy), ln, f, mi.WHITE); yy += 33
    y += 404

    # ---------- 4. under the hood + evidence
    y = section(d, y, "04", "越狱的 16.5 秒里发生了什么？+ 实机证据", "PS5 13.60 · 成功轮日志摘要 /tmp/ps5blu.log")
    stages = [("DHCPv6\nSolicit", mi.CYAN), ("OOB 泄漏\n得到 N", mi.CYAN), ("GOT 泄漏\nLC / LK", mi.CYAN), ("KASLR\nkernel_base", mi.CYAN),
              ("TCP Pivot\nEcho OK", mi.PURPLE), ("Relapse\n内核 R/W", mi.AMBER), ("kexp +\nelfldr 9021", mi.GREEN)]
    bw = 196; gap = 22
    for i, (s, c) in enumerate(stages):
        xx = 60 + i * (bw + gap)
        mi.rr(d, (xx, y, xx + bw, y + 98), 16, mi.CARD, c, 2)
        ls = s.split("\n")
        mi.T(d, (xx + bw // 2, y + 30), ls[0], mi.font(24, True), mi.WHITE, "mm")
        mi.T(d, (xx + bw // 2, y + 67), ls[1], mi.font(24, True), c, "mm")
        if i < len(stages) - 1:
            mi.arrow(d, xx + bw + 1, y + 49, xx + bw + gap - 4, y + 49, mi.DIM, 3, 8)
    y += 122
    # left log card
    mi.rr(d, (60, y, 930, y + 372), 20, "#07101b", mi.BORDER, 2)
    mi.T(d, (86, y + 16), "实机成功日志（节选）", mi.font(26, True), mi.CYAN)
    logs = [
        ("[+] N = 0x839cb8000   →   GOT leak   →   LC = 0x83f51c000 / LK = 0x80a198000", mi.WHITE),
        ("[+] kernel_base = 0xffffffff8b3f0000   →   TCP pivot   →   Echo OK (deadbeef/cafef00d)", mi.WHITE),
        ("RELAPSE: AIO multi-wait mode-0 UAF → kernel R/W", mi.WHITE),
        ("[relapse] Stage: relocate_workarea (size=0x20000)   ← 上游修复：工作区搬出 libSceNet pool", mi.GREEN),
        ("kexp rv=0, status=0   →   RELAPSE: DONE — thread halted, TCP closed", mi.GREEN),
        ("Exploit time: 16.6s (from first Solicit)", mi.AMBER),
        ("自动加载：推送 pldmgr_v0.6.6.elf → 10.77.0.2:9021", mi.CYAN),
        ("PUSH_OK attempt=2 bytes=2845144   →  pldmgr v0.6.6 自动加载插件成功", mi.GREEN),
    ]
    yy = y + 64
    for s, c in logs:
        f = mi.font(19.5, mono=True) if all(ord(ch) < 128 for ch in s) else mi.font(20)
        mi.T(d, (86, yy), s, f, c); yy += 36
    # right safety card
    rx = 965
    mi.rr(d, (rx, y, 1540, y + 372), 20, mi.CARD, mi.BORDER, 2)
    mi.T(d, (rx + 26, y + 16), "我们加的「保险丝」（防止把主机打崩循环）", mi.font(26, True), mi.AMBER)
    items = [
        ("单实例锁", "不会多个 exploit 同时发 Advertise 干扰", mi.CYAN),
        ("只认 RELAPSE: DONE", "rc=0 不代表成功；必须日志出现 DONE", mi.GREEN),
        ("失败冷却 300 秒", "一次失败后等 5 分钟再试，不连续轰炸主机", mi.AMBER),
        ("连续 2 次失败 → 熔断", "写 /var/run/ps5blu.fused 后退出，不再自动重试", mi.PINK),
        ("成功 → done", "写 /var/run/ps5blu.done 后退出，不重复注入", mi.PURPLE),
        ("上游同步", "已到 11927c5：去掉 relapse 硬编码 13.20 偏移，固件无关", mi.CYAN),
    ]
    yy = y + 62
    for h, b, c in items:
        d.ellipse((rx + 28, yy + 9, rx + 42, yy + 23), fill=mi.hexrgb(c))
        mi.T(d, (rx + 54, yy), h, mi.font(22, True), c)
        mi.T(d, (rx + 54, yy + 29), b, mi.font(19), mi.MUTED)
        yy += 51
    y += 372 + 20

    # ---------- caution + footer
    mi.rr(d, (60, y, 1540, y + 86), 16, "#2b1521", None, 0)
    mi.T(d, (86, y + 14), "注意：", mi.font(25, True), "#fecdd3")
    mi.T(d, (180, y + 14), "13.60 命中率不是 100%：失败轮可能卡在 relapse 或超时/断连；失败后冷却+熔断避免循环，主机重启即恢复。", mi.font(23), "#fecdd3")
    mi.T(d, (180, y + 50), "越狱后网络栈可能不稳/PSN 异常，重启主机恢复；14.42+ 已修补不支持；仅用于自己的主机。", mi.font(22), "#fda4af")
    y += 112
    # footer
    d.line((60, y, W - 60, y), fill=mi.hexrgb(mi.BORDER), width=2)
    mi.T(d, (60, y + 14), "PS5 Blu-Point 简体中文版 v1.2.0  ·  fork: lzq960605/ps5-blu-point (branch zh-cn)  ·  基于上游 Gl0ttis/ps5-blu-point 11927c5", mi.font(21), mi.DIM)

    img.save(os.path.join(OUT, "00_all_in_one.png"))
    print("saved poster", W, H, "content bottom", y + 40)

if __name__ == "__main__":
    poster()
