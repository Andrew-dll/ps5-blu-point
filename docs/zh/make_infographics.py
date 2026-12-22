# -*- coding: utf-8 -*-
"""生成 PS5 Blu-Point 简体中文版 v1.2.0 的小白向说明图（Pillow）"""
import os
import re
from PIL import Image, ImageDraw, ImageFont, ImageFilter

OUT = os.path.dirname(os.path.abspath(__file__))
W, H = 1600, 1000
F_REG = r"C:\Windows\Fonts\msyh.ttc"
F_BOLD = r"C:\Windows\Fonts\msyhbd.ttc"
F_MONO = r"C:\Windows\Fonts\consola.ttf"

CYAN = "#38bdf8"; GREEN = "#34d399"; AMBER = "#fbbf24"; PINK = "#fb7185"; PURPLE = "#a78bfa"
WHITE = "#f1f5f9"; MUTED = "#94a3b8"; DIM = "#64748b"; CARD = "#111c2e"; CARD2 = "#0f1929"; BORDER = "#243449"
_fc = {}
def font(size, bold=False, mono=False):
    key = (size, bold, mono)
    if key not in _fc:
        _fc[key] = ImageFont.truetype(F_MONO if mono else (F_BOLD if bold else F_REG), size)
    return _fc[key]

def hexrgb(h):
    h = h.lstrip("#"); return tuple(int(h[i:i+2], 16) for i in (0, 2, 4))

def bg():
    img = Image.new("RGB", (W, H), "#0a1220")
    px = img.load()
    top = hexrgb("#0a1220"); bot = hexrgb("#101b2e")
    for y in range(H):
        t = y / H
        c = tuple(int(top[i] * (1 - t) + bot[i] * t) for i in range(3))
        for x in range(W):
            px[x, y] = c
    return img

def soft_glow(img, cx, cy, r, color, alpha=60):
    layer = Image.new("RGBA", (W, H), (0, 0, 0, 0)); d = ImageDraw.Draw(layer)
    d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=hexrgb(color) + (alpha,))
    layer = layer.filter(ImageFilter.GaussianBlur(r // 2)); img.paste(Image.alpha_composite(img.convert("RGBA"), layer).convert("RGB"), (0, 0))

def rr(d, box, r=18, fill=CARD, outline=BORDER, width=2):
    d.rounded_rectangle(box, radius=r, fill=hexrgb(fill), outline=hexrgb(outline) if outline else None, width=width)

def T(d, xy, s, f, fill=WHITE, anchor="la"):
    d.text(xy, s, font=f, fill=hexrgb(fill), anchor=anchor)

def wrap(d, s, f, maxw):
    lines = []
    for para in s.split("\n"):
        cur = ""
        # 英文单词 / 路径 / IP 作为整体不拆开；中文按字
        for tok in re.findall(r"[A-Za-z0-9_./:+@\-]+|.", para):
            if d.textlength(cur + tok, font=f) <= maxw:
                cur += tok
            else:
                if cur.strip():
                    lines.append(cur.rstrip())
                # 单个 token 比整行还宽时才按字符硬拆
                cur = ""
                if d.textlength(tok, font=f) > maxw:
                    for ch in tok:
                        if d.textlength(cur + ch, font=f) <= maxw:
                            cur += ch
                        else:
                            lines.append(cur); cur = ch
                else:
                    cur = tok.lstrip()
        lines.append(cur.rstrip())
    return lines

def para(d, xy, s, f, fill=WHITE, maxw=500, lh=None, anchor="la"):
    lh = lh or int(f.size * 1.55)
    x, y = xy
    for i, line in enumerate(wrap(d, s, f, maxw)):
        T(d, (x, y + i * lh), line, f, fill, anchor)
    return y + len(wrap(d, s, f, maxw)) * lh

def pill(d, xy, s, f, fg, bg="#16263b", padx=16, pady=8, outline=None):
    x, y = xy; w = int(d.textlength(s, font=f)); h = f.size
    box = (x, y, x + w + padx * 2, y + h + pady * 2)
    d.rounded_rectangle(box, radius=(h + pady * 2) // 2, fill=hexrgb(bg), outline=hexrgb(outline) if outline else None, width=1)
    T(d, (x + padx, y + pady - 1), s, f, fg)
    return box[2], box[3]

def arrow(d, x1, y1, x2, y2, color=MUTED, width=4, head=12):
    d.line((x1, y1, x2, y2), fill=hexrgb(color), width=width)
    if x2 >= x1:
        pts = [(x2, y2), (x2 - head, y2 - head // 2 - 1), (x2 - head, y2 + head // 2 + 1)]
    else:
        pts = [(x2, y2), (x2 + head, y2 - head // 2 - 1), (x2 + head, y2 + head // 2 + 1)]
    d.polygon(pts, fill=hexrgb(color))

def header(img, kicker, title, subtitle):
    d = ImageDraw.Draw(img)
    soft_glow(img, 120, 70, 220, CYAN, 26); soft_glow(img, W - 100, 40, 240, PURPLE, 24)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((60, 44, 68, 158), radius=4, fill=hexrgb(CYAN))
    T(d, (88, 44), kicker, font(24, True), CYAN)
    T(d, (88, 78), title, font(58, True), WHITE)
    T(d, (90, 156), subtitle, font(26), MUTED)
    return d

def footer(img, text="PS5 Blu-Point 简体中文版 v1.2.0  ·  forks: lzq960605/ps5-blu-point (branch zh-cn)  ·  基于上游 Gl0ttis/ps5-blu-point 11927c5"):
    d = ImageDraw.Draw(img)
    d.line((60, H - 62, W - 60, H - 62), fill=hexrgb(BORDER), width=2)
    T(d, (60, H - 46), text, font(20), DIM)

def num_badge(d, x, y, n, color):
    d.ellipse((x, y, x + 54, y + 54), fill=hexrgb(color))
    T(d, (x + 27, y + 26), str(n), font(30, True), "#07111f", "mm")

# ---------------------------------------------------------------- 01 overview
def img1():
    img = bg(); d = header(img, "01 · 总览", "PS5 Blu-Point 简体中文版 是什么？",
                           "把上游的命令行越狱脚本，做成路由器里点一下就能用的中文插件 + Windows 一键工具")
    steps = [
        ("①", "PS5 设手动 IP", "PS5：设置→网络→\n有线 LAN→手动\nIP 10.77.0.2\n掩码 255.255.255.0\n网关/DNS 10.77.0.1", CYAN),
        ("②", "触发联网", "重启 PS5，或点一次\n「测试互联网连接」\nPS5 发出 DHCPv6\nSolicit 包", PURPLE),
        ("③", "路由器自动越狱", "ps5blu 插件在\nImmortalWrt 上\n自动发包越狱\nROP → 内核提权\n约 16.5 秒", AMBER),
        ("④", "自动推插件管理器", "越狱成功\nRELAPSE: DONE\n立刻推送 pldmgr\nv0.6.6（2.8MB）\n到 PS5:9021 端口", GREEN),
        ("⑤", "插件自动加载", "pldmgr 读取\n/data/pldmgr/\nautoload.txt 列表\n依次加载 kstuff-ng\n等插件", PINK),
    ]
    x0, gap, bw = 60, 22, 282
    for i, (n, title, body, color) in enumerate(steps):
        x = x0 + i * (bw + gap); y = 245
        d.rounded_rectangle((x + 4, y + 6, x + bw + 4, y + 470), radius=22, fill=hexrgb("#070d18"))
        rr(d, (x, y, x + bw, y + 464), 22, CARD, color, 2)
        d.ellipse((x + 22, y + 24, x + 82, y + 84), fill=hexrgb(color))
        T(d, (x + 52, y + 52), n, font(30, True), "#07111f", "mm")
        T(d, (x + 24, y + 110), title, font(30, True), WHITE)
        para(d, (x + 24, y + 168), body, font(25), MUTED, maxw=bw - 48, lh=40)
        if i < 4:
            ax = x + bw + 3; arrow(d, ax, y + 232, ax + gap - 6, y + 232, color, 4, 10)
    # bottom left: who does what
    rr(d, (60, 742, 760, 902), 20, CARD2, BORDER, 2)
    T(d, (86, 760), "谁在干活？", font(30, True), CYAN)
    T(d, (86, 808), "路由器（ImmortalWrt / OpenWrt）", font(26, True), WHITE)
    para(d, (86, 848), "运行 luci-app-ps5blu：发诱饵包、越狱、推 pldmgr。", font(23), MUTED, 640, 34)
    rr(d, (790, 742, 1540, 902), 20, CARD2, BORDER, 2)
    T(d, (816, 760), "结果怎么样？", font(30, True), GREEN)
    T(d, (816, 808), "PS5 13.60 实机：16.5 秒越狱成功", font(26, True), WHITE)
    para(d, (816, 848), "Echo OK → kexp rv=0 → RELAPSE: DONE → PUSH_OK → 自动加载插件。", font(23), MUTED, 700, 34)
    # top right pills
    pill(d, (1130, 60), "PS5 13.60 实测通过", font(23, True), GREEN, "#0d2a24", outline=GREEN)
    pill(d, (1372, 60), "14.42+ 已修补", font(23, True), PINK, "#2b1521", outline=PINK)
    footer(img); img.save(os.path.join(OUT, "01_overview.png")); print("saved 01")

# ---------------------------------------------------------------- 02 what changed
def img2():
    img = bg(); d = header(img, "02 · 我们改了什么", "上游原版  vs  简体中文版 v1.2.0",
                           "上游只给研究脚本；我们把它做成看得懂、点得动、有安全保护、还能自动加载插件的成品")
    # upstream card
    rr(d, (60, 232, 760, 880), 22, CARD, BORDER, 2)
    d.rounded_rectangle((60, 232, 760, 304), radius=22, fill=hexrgb("#1a2740")); d.rectangle((60, 270, 760, 304), fill=hexrgb("#1a2740"))
    T(d, (90, 252), "上游原版  Gl0ttis/ps5-blu-point", font(32, True), MUTED)
    ups = ["Python 命令行脚本：exploit.py / poc.py / rop.py / offsets.py",
           "需要自己敲命令、看英文输出、配 Linux 网卡或 Windows 的 Npcap",
           "没有路由器 / 开机自启 / 中文界面",
           "越狱完就结束：不会帮你启动 pldmgr，更不会自动加载插件",
           "只有英文 README；上游长期只实测 13.20（11927c5 才硬件确认 13.60）"]
    y = 334
    for s in ups:
        d.ellipse((92, y + 12, 106, y + 26), fill=hexrgb(DIM))
        y = para(d, (124, y), s, font(25), MUTED, 590, 40) + 20
    # zh card
    rr(d, (810, 232, 1540, 880), 22, CARD, GREEN, 2)
    d.rounded_rectangle((810, 232, 1540, 304), radius=22, fill=hexrgb("#113027")); d.rectangle((810, 270, 1540, 304), fill=hexrgb("#113027"))
    T(d, (840, 252), "简体中文版 v1.2.0（lzq960605 fork · zh-cn）", font(32, True), GREEN)
    zhs = [("OpenWrt 中文插件", "luci-app-ps5blu：LuCI 页面开关 / 固件 / 目标 IP / 载荷 / 日志，一条龙"),
           ("安全 daemon", "单实例锁 · 失败冷却 300s · 连续 2 次失败熔断 · 只认 RELAPSE: DONE · 成功写 done 退出"),
           ("自动推插件管理器", "ipk 内置 pldmgr_v0.6.6.elf，越狱成功自动推到 PS5:9021（重试 5 次）"),
           ("修好自动加载", "autoload.txt 改为 kstuff-ng 第一、去掉 nanodns 与重复 elfldr → v0.6.6 成功加载插件"),
           ("Windows 一键 exe", "单文件 GUI：选网卡、加 IP、中文日志；内置最新 exploit 代码"),
           ("中文文档 + 同步上游", "中文 README / CHANGELOG；已同步上游 11927c5（去掉硬编码 13.20 偏移）")]
    y = 330
    for h, b in zhs:
        T(d, (842, y), "• " + h, font(24, True), CYAN)
        y2 = para(d, (866, y + 31), b, font(21), WHITE, 640, 27)
        y = y2 + 8
    # footer band
    rr(d, (60, 900, 1540, 952), 14, "#16263b", None, 0)
    T(d, (800, 926), "一句话：上游负责「越狱链」；我们负责把它变成开箱即用的中文成品，并自动加载你的插件。", font(25, True), AMBER, "mm")
    footer(img); img.save(os.path.join(OUT, "02_what_changed.png")); print("saved 02")

# ---------------------------------------------------------------- 03 install steps
def img3():
    img = bg(); d = header(img, "03 · 使用教程", "小白三步：装好 → 设 IP → 重启，就自动越狱",
                           "适用于 ImmortalWrt / OpenWrt 路由器（实测 ImmortalWrt 24.10.7，Netcore N60 Pro）")
    cards = [
        ("STEP 1", "路由器装插件", CYAN, [
            "从 Releases 下载附件：",
            "luci-app-ps5blu_1.2.0-r1_all.ipk",
            "SSH 或 系统→软件包 安装：",
            "opkg install luci-app-ps5blu_",
            "  1.2.0-r1_all.ipk",
            "刷新 LuCI → 顶部出现",
            "「服务 → PS5 Blu-Point 越狱」中文页面"]),
        ("STEP 2", "PS5 改手动 IP", PURPLE, [
            "PS5：设置 → 网络 → 设定互联网连接",
            "选 有线 LAN → 手动设置：",
            "IP 地址      10.77.0.2",
            "子网掩码    255.255.255.0  ← 必须填!",
            "默认网关    10.77.0.1",
            "首选 DNS    10.77.0.1",
            "备用 DNS    0.0.0.0（可留空）"]),
        ("STEP 3", "启用 → 重启 → 完成", GREEN, [
            "LuCI 勾选「开机自动运行」保存；",
            "或 SSH：",
            "uci set ps5blu.main.enabled=1",
            "uci commit ps5blu",
            "/etc/init.d/ps5blu restart",
            "在 PS5 点「测试互联网连接」或重启",
            "约 16.5 秒越狱成功，自动推 pldmgr，",
            "插件自动加载（kstuff-ng 等）"]),
    ]
    for i, (tag, title, color, lines) in enumerate(cards):
        x = 60 + i * 500; y = 230; bw = 470
        rr(d, (x, y, x + bw, y + 512), 22, CARD, color, 2)
        pill(d, (x + 26, y + 24), tag, font(22, True), "#07111f", color, 16, 6)
        T(d, (x + 26, y + 88), title, font(36, True), WHITE)
        yy = y + 154
        for ln in lines:
            pure_ascii = all(ord(ch) < 128 for ch in ln)
            f = font(22, mono=True) if pure_ascii else font(23)
            T(d, (x + 26, yy), ln, f, MUTED if ln.startswith(("从", "SSH", "刷新", "PS5：", "选", "在 PS5", "插件", "或 SSH")) else WHITE)
            yy += 41
    # bottom two notes
    rr(d, (60, 770, 785, 916), 20, CARD2, BORDER, 2)
    T(d, (84, 786), "也可以不用路由器：Windows 一键 exe", font(28, True), AMBER)
    para(d, (84, 832), "右击 PS5_BluPoint_v1.2.0_win_x64.exe → 以管理员身份运行；需 pip install scapy + Npcap；选网卡点「开始一键破解」。", font(23), MUTED, 680, 34)
    rr(d, (815, 770, 1540, 916), 20, CARD2, BORDER, 2)
    T(d, (839, 786), "注意（很重要）", font(28, True), PINK)
    para(d, (839, 832), "越狱后可能卡/网络不稳：长按电源 10–15 秒关机再开即恢复。失败冷却 300 秒、连续 2 次熔断。14.42+ 不支持。", font(22), MUTED, 680, 33)
    footer(img); img.save(os.path.join(OUT, "03_install_steps.png")); print("saved 03")

# ---------------------------------------------------------------- 04 under the hood
def img4():
    img = bg(); d = header(img, "04 · 原理与实测", "越狱的 16.5 秒里，到底发生了什么？",
                           "PS5 13.60 实机成功一轮的日志摘要（路由器 /tmp/ps5blu.log）")
    # timeline chips row1
    stages = [("DHCPv6\nSolicit", CYAN), ("OOB 泄漏\n得到 N", CYAN), ("GOT 泄漏\nLC / LK", CYAN), ("KASLR\nkernel_base", CYAN),
              ("TCP Pivot\nEcho OK", PURPLE), ("Relapse\n内核 R/W", AMBER), ("kexp +\nelfldr 9021", GREEN)]
    x = 60; y = 244; bw = 196; gap = 22
    for i, (s, c) in enumerate(stages):
        xx = x + i * (bw + gap)
        rr(d, (xx, y, xx + bw, y + 122), 18, CARD, c, 2)
        lines = s.split("\n")
        T(d, (xx + bw // 2, y + 38), lines[0], font(26, True), WHITE, "mm")
        T(d, (xx + bw // 2, y + 82), lines[1], font(26, True), c, "mm")
        if i < len(stages) - 1:
            arrow(d, xx + bw + 1, y + 61, xx + bw + gap - 4, y + 61, DIM, 3, 8)
    # left log card
    rr(d, (60, 402, 930, 890), 22, "#07101b", BORDER, 2)
    T(d, (86, 422), "实机日志摘录（节选）", font(28, True), CYAN)
    logs = [
        ("[+] N = 0x839cb8000", WHITE),
        ("[GOT] _close offset = 0x490 → LK = 0x80a198000", WHITE),
        ("[+] LC = 0x83f51c000 (libSceLibcInternal)", WHITE),
        ("[+] kernel_base = 0xffffffff8b3f0000", WHITE),
        ("[+] Echo: 0xdeadbeef 0xcafef00d", GREEN),
        ("RELAPSE: AIO multi-wait mode-0 UAF → kernel R/W", WHITE),
        ("[relapse] Stage: relocate_workarea (size=0x20000)", GREEN),
        ("  kexp rv=0, status=0", GREEN),
        ("RELAPSE: DONE — thread halted, TCP closed", GREEN),
        ("Exploit time: 16.6s (from first Solicit)", AMBER),
        ("自动加载：推送 pldmgr_v0.6.6.elf → 10.77.0.2:9021", CYAN),
        ("PUSH_OK attempt=2 bytes=2845144  → 自动加载插件成功", GREEN),
    ]
    yy = 474
    for s, c in logs:
        f = font(20, mono=True) if all(ord(ch) < 128 for ch in s) else font(21)
        T(d, (88, yy), s, f, c); yy += 34
    # right safety card
    rr(d, (965, 402, 1540, 890), 22, CARD, BORDER, 2)
    T(d, (992, 422), "我们加的「保险丝」", font(30, True), AMBER)
    items = [
        ("单实例锁", "不会多个 exploit 同时发 Advertise", CYAN),
        ("只认 RELAPSE: DONE", "rc=0 不代表成功；必须日志出现 DONE", GREEN),
        ("失败冷却 300 秒", "一次失败后等 5 分钟再试，不连续轰炸主机", AMBER),
        ("连续 2 次失败 → 熔断", "写 /var/run/ps5blu.fused 后退出，不再自动重试", PINK),
        ("成功 → done", "写 /var/run/ps5blu.done 后退出，不重复注入", PURPLE),
        ("日志轮转 / 自动清理", "日志超 1MB 轮转；退出时移除 10.77.0.1 别名", MUTED),
    ]
    yy = 470
    for h, b, c in items:
        d.ellipse((994, yy + 9, 1008, yy + 23), fill=hexrgb(c))
        T(d, (1020, yy), h, font(23, True), c)
        T(d, (1020, yy + 30), b, font(19), MUTED)
        yy += 63
    # bottom caution band
    rr(d, (60, 912, 1540, 956), 12, "#2b1521", None, 0)
    T(d, (800, 934), "13.60 命中率不是 100%：失败轮可能卡在 relapse 或超时/断连；冷却 + 熔断避免循环，主机重启即恢复。", font(23, True), "#fecdd3", "mm")
    footer(img); img.save(os.path.join(OUT, "04_under_the_hood.png")); print("saved 04")

if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    img1(); img2(); img3(); img4()
