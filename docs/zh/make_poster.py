# -*- coding: utf-8 -*-
"""一图看懂 PS5 Blu-Point 简体中文版 v1.2.0 —— 小白友好版海报"""
import os
import make_infographics as mi
from PIL import Image, ImageDraw

mi.W, mi.H = 1600, 2840
W, H = mi.W, mi.H
OUT = os.path.dirname(os.path.abspath(__file__))

def section(d, y, no, title, sub=""):
    d.rounded_rectangle((60, y + 4, 68, y + 46), radius=4, fill=mi.hexrgb(mi.CYAN))
    mi.T(d, (86, y), no, mi.font(24, True), mi.CYAN)
    mi.T(d, (86 + int(d.textlength(no, font=mi.font(24, True))) + 16, y - 8), title, mi.font(40, True), mi.WHITE)
    if sub:
        mi.T(d, (W - 60, y + 12), sub, mi.font(22), mi.MUTED, "ra")
    return y + 62

def poster():
    img = mi.bg()
    mi.soft_glow(img, 140, 90, 260, mi.CYAN, 26); mi.soft_glow(img, W - 140, 80, 280, mi.PURPLE, 26)
    d = ImageDraw.Draw(img)
    # ---------- header
    d.rounded_rectangle((60, 46, 68, 174), radius=4, fill=mi.hexrgb(mi.CYAN))
    mi.T(d, (88, 46), "PS5 Blu-Point 简体中文版 v1.2.1  ·  小白一图看懂", mi.font(25, True), mi.CYAN)
    mi.T(d, (88, 82), "PS5 13.60：开机自动越狱，插件也自动开好", mi.font(60, True), mi.WHITE)
    mi.T(d, (90, 164), "以前开机还要手动点 Y2JB / 小地球越狱；现在装好这套，重启一下就自动完成（PS5 13.60 已实测）", mi.font(26), mi.MUTED)
    px = 880
    for txt, fg, bg, ol in [("支持 PS5 4.03–13.60", mi.CYAN, "#0b2738", mi.CYAN), ("13.60 已实测", mi.GREEN, "#0d2a24", mi.GREEN), ("14.42+ 已修补", mi.PINK, "#2b1521", mi.PINK)]:
        box = mi.pill(d, (px, 48), txt, mi.font(21, True), fg, bg, 14, 6, ol)
        px = box[0] + 10

    # ---------- before / after
    y = 218
    # left: before
    mi.rr(d, (60, y, 780, y + 396), 22, "#171b2b", "#3b2a3f", 2)
    mi.pill(d, (86, y + 22), "以前", mi.font(24, True), "#ffe4e6", mi.PINK, 20, 6)
    mi.T(d, (176, y + 22), "每次开机，都要手动来一遍", mi.font(31, True), mi.WHITE)
    before = ["开机后要自己打开 Y2JB / 小地球 / 网页越狱工具，手动点「越狱」",
              "等它越狱成功才能继续用插件；每次重启都要重来一遍",
              "步骤多、容易忘，失败还要重试"]
    yy = y + 92
    for s in before:
        d.ellipse((90, yy + 11, 104, yy + 25), fill=mi.hexrgb(mi.PINK))
        yy = mi.para(d, (120, yy), s, mi.font(25), "#cbd5e1", 630, 38) + 20
    # right: now
    mi.rr(d, (820, y, 1540, y + 396), 22, "#0e2622", mi.GREEN, 2)
    mi.pill(d, (846, y + 22), "现在", mi.font(24, True), "#052e16", mi.GREEN, 20, 6)
    mi.T(d, (936, y + 22), "装好这套，重启后自动搞定", mi.font(31, True), mi.WHITE)
    now = ["路由器装一次中文插件，PS5 填一次手动 IP —— 只需设置一次",
           "之后每次开机：路由器自动越狱（约 16.5 秒）",
           "越狱完自动打开插件管理器，再按你保存的清单把 kstuff-ng 等插件逐个开好",
           "全程不用敲命令、不用上传文件、不用手动点"]
    yy = y + 86
    for s in now:
        d.ellipse((850, yy + 11, 864, yy + 25), fill=mi.hexrgb(mi.GREEN))
        yy = mi.para(d, (880, yy), s, mi.font(24), "#dcfce7", 630, 36) + 12

    # ---------- 1. five steps
    y += 396 + 38
    y = section(d, y, "01", "它是怎么工作的？（5 步）", "你只需要做前两步，后面路由器全自动")
    steps = [
        ("①", "PS5 填一次手动 IP", "设置 → 网络 → 有线 LAN → 手动\nIP 10.77.0.2\n掩码 255.255.255.0\n网关/DNS 10.77.0.1", mi.CYAN),
        ("②", "重启 PS5 或点测试联网", "PS5 开机后会自己联网\n（或点一次「测试互联网连接」）\n它就发出了联网请求\n剩下交给路由器", mi.PURPLE),
        ("③", "路由器自动越狱", "路由器里的中文插件\n自动完成越狱\n约 16.5 秒\n你不用点任何东西", mi.AMBER),
        ("④", "自动打开插件管理器", "越狱成功后，路由器自动\n把插件管理器\nPayload Manager v0.6.6\n送进 PS5 并启动", mi.GREEN),
        ("⑤", "自动把插件开好", "插件管理器读取\n你保存好的自动加载清单\n把 kstuff-ng 等插件\n一个个自动打开", mi.PINK),
    ]
    bw, gap = 282, 22
    for i, (n, title, body, color) in enumerate(steps):
        x = 60 + i * (bw + gap); yy = y
        mi.rr(d, (x, yy, x + bw, yy + 372), 22, mi.CARD, color, 2)
        d.ellipse((x + 20, yy + 20, x + 74, yy + 74), fill=mi.hexrgb(color))
        mi.T(d, (x + 47, yy + 46), n, mi.font(27, True), "#07111f", "mm")
        mi.T(d, (x + 22, yy + 92), title, mi.font(25, True), mi.WHITE)
        mi.para(d, (x + 22, yy + 142), body, mi.font(23), mi.MUTED, bw - 44, 38)
        if i < 4:
            mi.arrow(d, x + bw + 2, yy + 186, x + bw + gap - 3, yy + 186, color, 4, 10)
    y += 372 + 22
    mi.rr(d, (60, y, 1540, y + 76), 16, "#16263b", None, 0)
    mi.T(d, (86, y + 12), "最终效果：", mi.font(26, True), mi.GREEN)
    mi.T(d, (240, y + 12), "PS5 重启 → 自动越狱（约 16.5 秒）→ 自动打开插件管理器 → kstuff-ng 等插件自动加载完成。你不用敲命令，也不用一个个点。", mi.font(23), mi.WHITE)
    y += 76 + 40

    # ---------- 2. what we added, benefit-oriented
    y = section(d, y, "02", "我们加了什么？上游是技术研究，我们做成小白能用的成品", "不用懂原理，会用鼠标就行")
    cards = [
        ("中文控制面板（路由器）", mi.CYAN, ["路由器网页点几下开关", "中文界面：版本/IP/开关", "装一次 ipk 就待命", "不用记英文命令"]),
        ("越狱后自动开插件", mi.GREEN, ["内置插件管理器 v0.6.6", "越狱成功自动启动它", "自动读你的加载清单", "修好「自动加载卡住」"]),
        ("Windows 一键工具", mi.AMBER, ["没路由器也能用：双击 exe", "已内置 Python + scapy", "只需再装一次 Npcap 驱动", "中文界面，点开始就行"]),
        ("失败也不折腾主机", mi.PINK, ["只跑一份，不互相打架", "真成功才继续，不乱推", "失败等 5 分钟，2 次就停", "全中文说明 + 同步上游"]),
    ]
    cw, cg = 354, 21
    for i, (title, color, lines) in enumerate(cards):
        x = 60 + i * (cw + cg)
        mi.rr(d, (x, y, x + cw, y + 292), 20, mi.CARD, color, 2)
        d.rounded_rectangle((x + 22, y + 22, x + 70, y + 30), radius=4, fill=mi.hexrgb(color))
        mi.T(d, (x + 22, y + 44), title, mi.font(26, True), mi.WHITE)
        yy = y + 100
        for ln in lines:
            d.ellipse((x + 24, yy + 9, x + 34, yy + 19), fill=mi.hexrgb(color))
            yy = mi.para(d, (x + 46, yy), ln, mi.font(22), mi.MUTED, cw - 70, 30) + 14
    y += 292 + 38

    # ---------- 3. three steps
    y = section(d, y, "03", "小白三步：装好 → 设 IP → 重启，就自动越狱", "实测 ImmortalWrt 24.10.7 路由器 · Netcore N60 Pro")
    cards3 = [
        ("STEP 1", "路由器装插件（只做一次）", mi.CYAN, [
            "从 Releases 下载 ipk 附件：", "luci-app-ps5blu_1.2.0-r1_all.ipk", "SSH 或 系统→软件包 安装：", "opkg install luci-app-ps5blu_", "  1.2.0-r1_all.ipk", "刷新 LuCI → 顶部出现「服务 →", "PS5 Blu-Point 越狱」中文页面"]),
        ("STEP 2", "PS5 改手动 IP（只设一次）", mi.PURPLE, [
            "PS5：设置 → 网络 → 设定互联网连接", "选 有线 LAN → 手动设置：", "IP 地址      10.77.0.2", "子网掩码    255.255.255.0 ← 必须填!", "默认网关    10.77.0.1", "首选 DNS    10.77.0.1", "备用 DNS    0.0.0.0（可留空）"]),
        ("STEP 3", "开启 → 重启 PS5 → 完成", mi.GREEN, [
            "路由器 LuCI 勾选「开机自动运行」并保存", "（或 SSH 执行：）", "uci set ps5blu.main.enabled=1", "uci commit ps5blu", "/etc/init.d/ps5blu restart", "PS5 点「测试互联网连接」或直接重启", "等约 16.5 秒 → 越狱 + 插件自动加载"]),
    ]
    for i, (tag, title, color, lines) in enumerate(cards3):
        x = 60 + i * 500; bw = 470
        mi.rr(d, (x, y, x + bw, y + 380), 22, mi.CARD, color, 2)
        mi.pill(d, (x + 24, y + 18), tag, mi.font(22, True), "#07111f", color, 16, 5)
        mi.T(d, (x + 24, y + 70), title, mi.font(28, True), mi.WHITE)
        yy = y + 122
        for ln in lines:
            pure = all(ord(ch) < 128 for ch in ln)
            f = mi.font(19, mono=True) if pure else mi.font(21)
            mi.T(d, (x + 24, yy), ln, f, mi.WHITE); yy += 34
    y += 380 + 36

    # ---------- 4. real test + protections, plain language
    y = section(d, y, "04", "真的能用吗？我们实测了 + 出问题怎么办", "PS5 13.60 · 多轮成功 · 也如实告诉你风险")
    # left result card
    mi.rr(d, (60, y, 850, y + 470), 22, mi.CARD, mi.GREEN, 2)
    mi.T(d, (86, y + 20), "PS5 13.60 实机测试：真的成了", mi.font(30, True), mi.GREEN)
    mi.T(d, (86, y + 80), "约", mi.font(32, True), mi.WHITE)
    mi.T(d, (136, y + 60), "16.5", mi.font(76, True), mi.GREEN)
    mi.T(d, (340, y + 88), "秒", mi.font(34, True), mi.GREEN)
    mi.T(d, (420, y + 74), "从 PS5 发出联网请求到越狱完成", mi.font(26, True), mi.WHITE)
    mi.T(d, (420, y + 112), "（成功多轮：16.5s / 16.6s / 16.9s）", mi.font(22), mi.MUTED)
    facts = ["越狱成功后，插件管理器自动收到并启动成功",
             "kstuff-ng 等插件按保存好的清单自动加载成功",
             "实测也能进插件管理器界面；但越狱后网络可能不稳、主机可能卡住或自动重启——长按电源 10–15 秒关机，等 20 秒再开就好，主机不会坏",
             "不是 100% 一次成功：偶尔失败属正常，保护机制会等 5 分钟再试，连续失败 2 次就自动停手"]
    yy = y + 176
    for i, s in enumerate(facts):
        col = mi.GREEN if i < 2 else mi.AMBER
        d.ellipse((88, yy + 10, 102, yy + 24), fill=mi.hexrgb(col))
        yy = mi.para(d, (118, yy), s, mi.font(22), mi.WHITE if i < 2 else "#fde68a", 700, 34) + 16
    # right protections
    rx = 885
    mi.rr(d, (rx, y, 1540, y + 470), 22, mi.CARD, mi.AMBER, 2)
    mi.T(d, (rx + 26, y + 20), "我们加的「防呆保护」", mi.font(30, True), mi.AMBER)
    items = [
        ("同一时间只跑一份", "不会多个进程互相打架", mi.CYAN),
        ("真的成功才继续", "越狱没完成，不会乱推插件", mi.GREEN),
        ("失败先休息 5 分钟", "不连续折腾你的主机", mi.AMBER),
        ("连续失败 2 次就停手", "自动熔断，不再自动重试", mi.PINK),
        ("成功就自动收工", "不会重复越狱已越狱的主机", mi.PURPLE),
        ("同步上游最新修复", "13.60 成功率高了很多（详见图解/更新日志）", mi.CYAN),
    ]
    yy = y + 76
    for h, b, c in items:
        d.ellipse((rx + 28, yy + 9, rx + 42, yy + 23), fill=mi.hexrgb(c))
        mi.T(d, (rx + 54, yy), h, mi.font(23, True), c)
        mi.T(d, (rx + 54, yy + 30), b, mi.font(20), mi.MUTED)
        yy += 58
    y += 470 + 18

    # ---------- caution + footer
    mi.rr(d, (60, y, 1540, y + 84), 16, "#2b1521", None, 0)
    mi.T(d, (86, y + 12), "注意：", mi.font(25, True), "#fecdd3")
    mi.T(d, (182, y + 10), "支持系统：PS5 4.03–13.60（8.00–13.60 完整越狱；7.00–7.61 待实测；13.60 已实测）；14.42 及以上已修补，不支持。仅用于你自己的主机。", mi.font(21), "#fecdd3")
    mi.T(d, (182, y + 42), "越狱后网络可能不稳 / PSN 异常，重启主机即可恢复。详细教程、日志和源码见仓库 README.zh-CN.md / CHANGELOG.zh-CN.md。", mi.font(20), "#fda4af")
    y += 84 + 26
    d.line((60, y, W - 60, y), fill=mi.hexrgb(mi.BORDER), width=2)
    mi.T(d, (60, y + 14), "PS5 Blu-Point 简体中文版 v1.2.1  ·  fork: lzq960605/ps5-blu-point (branch zh-cn)  ·  基于上游 Gl0ttis/ps5-blu-point 11927c5", mi.font(21), mi.DIM)

    img.save(os.path.join(OUT, "00_all_in_one.png"))
    print("saved poster", W, H, "content bottom", y + 44)

if __name__ == "__main__":
    poster()
