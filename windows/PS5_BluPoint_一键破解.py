# -*- coding: utf-8 -*-
"""
PS5 Blu-Point · Windows 一键破解工具（简体中文）
--------------------------------------------------
用法（管理员）：python PS5_BluPoint_一键破解.py
  · 自动列出可用网卡，选择与 PS5 同一根网线/同一交换机的那块有线网卡
  · 自动给该网卡临时加 10.77.0.1/24，退出时还原
  · 启动上游 exploit.py（默认 payload=relapse：kexp + elfldr 越狱链）
  · 实时把日志翻成中文显示
PS5 端：设置 → 网络 → 手动 IP 10.77.0.2 / 网关 10.77.0.1 / DNS 10.77.0.1，然后
         “测试互联网连接”或重启主机即可触发。
"""
import ctypes, json, os, queue, re, subprocess, sys, threading, time, webbrowser
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

ROOT = (getattr(sys, "_MEIPASS", None) or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) if getattr(sys, "frozen", False) else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # exe: bundled files; script: ps5-blu-point-zh
EXPLOIT = os.path.join(ROOT, "exploit.py")
TARGET_IP = "10.77.0.2"
HOST_IP = "10.77.0.1"
LOCAL_IP = "10.77.0.1"

# 自动模式：优先 13.60，再按相邻版本回退（上游没有指纹式固件探测，README 的“auto”指的就是按偏移试配）
AUTO_ORDER = ["13.60", "13.42", "13.40", "13.20", "13.00", "12.70", "12.60", "12.40", "12.20",
              "12.02", "12.00", "11.60", "11.40", "11.20", "11.00", "10.60", "10.40", "10.20",
              "10.01", "10.00", "9.60", "9.40", "9.20", "9.00", "8.60", "8.40", "8.20", "8.00"]

# 日志汉化表（模糊匹配 key 子串）
ZH = [
    ("PS5 DHCPv6 Pre-Auth RCE", "PS5 DHCPv6 预认证远程代码执行"),
    ("Firmware ", "固件 "), ("payload: ", "载荷: "),
    ("Sending initial RA", "正在发送初始路由器通告 (RA)"),
    ("Trigger \"Test Internet Connection\"", "请现在到 PS5 上点「测试互联网连接」"),
    ("ASLR bypass", "绕过 ASLR"), ("attempt ", "第 "), ("Solicit from", "收到 Solicit，来自"),
    ("GOT leak", "GOT 泄露"), ("Sent (", "已发送 ("), ("Waiting for Request", "等待 PS5 的 Request 报文"),
    ("Got Request", "收到 Request"), ("libSceLibcInternal", "libSceLibcInternal（libc 基址）"),
    ("libkernel", "libkernel 基址"), ("ASLR bypass failed", "[失败] ASLR 绕过失败"),
    ("GOT leak failed", "[失败] GOT 泄露失败"), ("KASLR", "KASLR"),
    ("kernel R/W", "内核读写"), ("escalation", "提权"), ("jailbreak", "越狱"),
    ("relapse", "relapse 内核链"), ("kexp", "kexp"), ("elfldr", "elfldr"),
    ("Pivot", "栈迁移"), ("payload", "载荷"), ("Done", "完成"), ("SUCCESS", "成功"),
    ("FAILED", "失败"), ("Error", "错误"), ("Traceback", "异常回溯"),
]

def zh_line(s):
    for a, b in ZH:
        s = s.replace(a, b)
    return s

def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def run_ps(cmd, timeout=20):
    r = subprocess.run(["powershell", "-NoProfile", "-Command", cmd],
                       capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="ignore")
    return r.stdout.strip()

def has_npcap():
    """检查 Npcap 驱动是否已安装（Windows 发包需要；Python/scapy 已内置到 exe）"""
    for p in (r"C:\Windows\System32\Npcap\wpcap.dll", r"C:\Windows\SysWOW64\Npcap\wpcap.dll", r"C:\Windows\System32\wpcap.dll", r"C:\Windows\SysWOW64\wpcap.dll"):
        if os.path.exists(p):
            return True
    try:
        import ctypes.util; return bool(ctypes.util.find_library("wpcap"))
    except Exception:
        return False

def list_adapters():
    ps = ("Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | "
          "Select-Object Name,InterfaceIndex,InterfaceDescription,MacAddress,LinkSpeed | ConvertTo-Json -Compress")
    out = run_ps(ps)
    try:
        data = json.loads(out)
        if isinstance(data, dict): data = [data]
        return data
    except Exception:
        return []

class App:
    def __init__(self, root):
        self.root = root
        root.title("PS5 Blu-Point · 一键破解（简体中文）")
        root.geometry("980x700")
        root.configure(bg="#10151f")
        self.proc = None
        self.q = queue.Queue()
        self.orig_conf = None
        self.adapters = []

        top = tk.Frame(root, bg="#10151f"); top.pack(fill="x", padx=14, pady=10)
        tk.Label(top, text="PS5 Blu-Point 一键破解", font=("Microsoft YaHei UI", 18, "bold"),
                 fg="#58a6ff", bg="#10151f").grid(row=0, column=0, sticky="w")
        tk.Label(top, text="PS5 13.60 开机联网自动越狱 · DHCPv6 预认证 RCE → Relapse → kexp + elfldr",
                 font=("Microsoft YaHei UI", 10), fg="#93a4bf", bg="#10151f").grid(row=1, column=0, sticky="w")

        box = tk.LabelFrame(root, text=" 参数（固件自动识别：优先 13.60，失败回退相邻版本） ", fg="#e6edf7",
                            bg="#10151f", font=("Microsoft YaHei UI", 10, "bold"))
        box.pack(fill="x", padx=14, pady=6)
        tk.Label(box, text="与 PS5 相连的网卡：", fg="#e6edf7", bg="#10151f").grid(row=0, column=0, sticky="e", padx=6, pady=6)
        self.cb_nic = ttk.Combobox(box, width=70, state="readonly"); self.cb_nic.grid(row=0, column=1, sticky="w")
        tk.Button(box, text="刷新网卡", command=self.refresh_nics).grid(row=0, column=2, padx=6)
        tk.Label(box, text="PS5 固件版本：", fg="#e6edf7", bg="#10151f").grid(row=1, column=0, sticky="e", padx=6, pady=6)
        self.cb_fw = ttk.Combobox(box, width=24, state="readonly",
                                  values=["自动识别（推荐）"] + ["13.60"] + [x for x in AUTO_ORDER if x != "13.60"])
        self.cb_fw.current(1); self.cb_fw.grid(row=1, column=1, sticky="w")
        tk.Label(box, text="  本机地址 10.77.0.1/24 · PS5 手动 IP 10.77.0.2 · 载荷 relapse",
                 fg="#93a4bf", bg="#10151f").grid(row=1, column=1, columnspan=2, sticky="w", padx=250)

        btns = tk.Frame(root, bg="#10151f"); btns.pack(fill="x", padx=14)
        self.btn_go = tk.Button(btns, text="▶ 开始一键破解", command=self.start, bg="#238636", fg="white",
                                font=("Microsoft YaHei UI", 12, "bold"), padx=18, pady=6)
        self.btn_go.pack(side="left")
        self.btn_stop = tk.Button(btns, text="■ 停止并还原网卡", command=self.stop, state="disabled",
                                  bg="#30363d", fg="white", font=("Microsoft YaHei UI", 11), padx=14, pady=6)
        self.btn_stop.pack(side="left", padx=10)
        tk.Button(btns, text="复制 PS5 端设置步骤", command=self.copy_steps, bg="#30363d", fg="white",
                  font=("Microsoft YaHei UI", 11), padx=14, pady=6).pack(side="right")

        self.status = tk.Label(root, text="就绪。请先在 PS5 上把网络设为手动：IP 10.77.0.2 / 网关 10.77.0.1 / DNS 10.77.0.1。",
                               fg="#fbbf24", bg="#10151f", font=("Microsoft YaHei UI", 10), anchor="w")
        self.status.pack(fill="x", padx=14, pady=(8, 4))
        self.txt = scrolledtext.ScrolledText(root, bg="#0b1020", fg="#d7e2f0", insertbackground="white",
                                             font=("Consolas", 10), wrap="word")
        self.txt.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        self.txt.tag_config("ok", foreground="#4ade80"); self.txt.tag_config("err", foreground="#fb7185")
        self.txt.tag_config("warn", foreground="#fbbf24")
        self.log("欢迎使用 PS5 Blu-Point 汉化一键工具。", "ok")
        self.log("步骤：① 选有线网卡 → ② PS5 网络改手动（10.77.0.2）→ ③ 点开始 → ④ 在 PS5 上「测试互联网连接」或重启 PS5。")
        if getattr(sys, "frozen", False):
            self.log("已内置 Python + scapy 运行环境：无需安装 Python、pip 或 scapy；只需系统装一次 Npcap 驱动。")
        if not has_npcap():
            self.log("[提示] 未检测到 Npcap 驱动：Windows 发 RA 需要它（只需装一次，装时勾选 WinPcap API 兼容）。", "warn")
        self.refresh_nics()
        self.root.after(200, self.pump)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def refresh_nics(self):
        self.adapters = list_adapters()
        vals = [f"[{a.get('InterfaceIndex')}] {a.get('Name')} — {a.get('InterfaceDescription','')[:46]} ({a.get('LinkSpeed')})" for a in self.adapters]
        self.cb_nic["values"] = vals
        if vals:
            # 默认选第一个有线的（描述含 Ethernet/GbE/PCIe/USB）
            idx = 0
            for i, a in enumerate(self.adapters):
                d = (a.get("InterfaceDescription") or "") + " " + (a.get("Name") or "")
                if re.search(r"Ethernet|GbE|Gigabit|Realtek PCIe|RTL816|Intel\(R\) Ethernet|PCIe GbE", d, re.I) and not re.search(r"Wi-?Fi|Wireless|802\.11|WLAN", d):
                    idx = i; break
            self.cb_nic.current(idx)
        else:
            self.log("未发现处于 Up 状态的网卡。请插好网线并重试。", "err")

    def selected_adapter(self):
        i = self.cb_nic.current()
        return self.adapters[i] if 0 <= i < len(self.adapters) else None

    def log(self, s, tag=None):
        self.txt.insert("end", s + "\n", tag); self.txt.see("end")

    def copy_steps(self):
        txt = ("PS5 端设置：设置 → 网络 → 设定 → 设定互联网连接 → 选有线 → 手动设置\n"
               "IP 地址 10.77.0.2\n子网掩码 255.255.255.0\n默认网关 10.77.0.1\n主要 DNS 10.77.0.1\n"
               "然后 测试互联网连接，或重启 PS5 让它开机自动发 DHCPv6 Solicit。")
        self.root.clipboard_clear(); self.root.clipboard_append(txt)
        self.status.config(text="已复制 PS5 端设置步骤到剪贴板。")

    def add_ip(self):
        ad = self.selected_adapter()
        if not ad: return False
        idx = int(ad["InterfaceIndex"])
        # 备份原 IPv4 配置（是否 DHCP）
        try:
            self.orig_conf = json.loads(run_ps(f"Get-NetIPInterface -InterfaceIndex {idx} -AddressFamily IPv4 | Select-Object Dhcp,InterfaceMetric | ConvertTo-Json -Compress") or "{}")
        except Exception:
            self.orig_conf = {}
        self.log(f"正在给网卡 [{idx}] {ad['Name']} 添加临时地址 {HOST_IP}/24 …")
        out = run_ps(f"New-NetIPAddress -InterfaceIndex {idx} -IPAddress {HOST_IP} -PrefixLength 24 -SkipAsSource $true -ErrorAction SilentlyContinue | Out-Null; (Get-NetIPAddress -InterfaceIndex {idx} -AddressFamily IPv4 | Where-Object IPAddress -eq '{HOST_IP}').IPAddress")
        ok = LOCAL_IP in (out or "")
        self.log("本机地址已就绪：" + HOST_IP if ok else "添加本机地址失败/地址已存在，继续尝试。", "ok" if ok else "warn")
        return True

    def remove_ip(self):
        try:
            ad = self.selected_adapter()
            if ad:
                run_ps(f"Remove-NetIPAddress -InterfaceIndex {int(ad['InterfaceIndex'])} -IPAddress {HOST_IP} -Confirm:$false -ErrorAction SilentlyContinue | Out-Null")
                self.log("已移除临时地址 " + HOST_IP)
        except Exception:
            pass

    def start(self):
        ad = self.selected_adapter()
        if not ad:
            messagebox.showwarning("没有网卡", "请选择一块与 PS5 相连且处于 Up 状态的网卡。"); return
        if not os.path.exists(EXPLOIT):
            messagebox.showerror("缺少文件", f"找不到上游脚本：{EXPLOIT}"); return
        if not is_admin():
            messagebox.showerror("需要管理员权限", "请右键「以管理员身份运行」。"); return
        if not has_npcap():
            if messagebox.askyesno("还需要一个系统驱动：Npcap", "程序已内置 Python 和 scapy，只差 Windows 发包驱动 Npcap（只需安装一次）。\n\n点「是」打开 Npcap 官网下载安装（安装时勾选 WinPcap API 兼容模式），装完再点开始。"):
                try: webbrowser.open("https://npcap.com/#download")
                except Exception: pass
            return
        fw = self.cb_fw.get()
        self.add_ip()
        self.btn_go.config(state="disabled"); self.btn_stop.config(state="normal")
        idx = int(ad["InterfaceIndex"])
        self._queue = []
        order = AUTO_ORDER if fw.startswith("自动") else [fw]
        self.status.config(text=f"运行中… 设备网卡 index={idx}，固件尝试顺序：{', '.join(order[:4])}{' …' if len(order) > 4 else ''}", fg="#4ade80")
        threading.Thread(target=self.worker, args=(idx, order), daemon=True).start()

    def _run_embedded(self, idx, fw):
        """在 exe 内部运行打包好的 exploit.py（内置 Python/scapy），日志用自定义 Writer 送回队列。"""
        import runpy, io, contextlib
        q = self.q
        class _W(io.TextIOBase):
            def __init__(self): self.buf = ""
            def write(self, s):
                if s is None: return 0
                self.buf += str(s)
                while "\n" in self.buf:
                    line, self.buf = self.buf.split("\n", 1)
                    q.put(("__line__", line.rstrip("\r")))
                return len(s)
            def flush(self):
                if self.buf:
                    q.put(("__line__", self.buf.rstrip("\r"))); self.buf = ""
            def isatty(self): return False
        q.put(("__line__", "  内置模式：在当前 exe 中直接运行 exploit（不用安装 Python / scapy）"))
        old_argv = sys.argv[:]; old_cwd = os.getcwd(); w = _W(); rc = -1
        sys.argv = ["exploit.py", "--ifindex", str(idx), "--target-ip", TARGET_IP, "--firmware", fw, "--payload", "relapse"]
        try:
            os.chdir(ROOT)
            with contextlib.redirect_stdout(w), contextlib.redirect_stderr(w):
                try:
                    runpy.run_path(EXPLOIT, run_name="__main__")
                    rc = 0
                except SystemExit as e:
                    rc = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        except BaseException as e:
            q.put(("__line__", "内置运行异常: %r" % (e,))); rc = -1
        finally:
            try: w.flush()
            except Exception: pass
            sys.argv = old_argv
            try: os.chdir(old_cwd)
            except Exception: pass
        return rc

    def worker(self, idx, order):
        frozen = bool(getattr(sys, "frozen", False))
        for i, fw in enumerate(order):
            self.q.put(("__line__", f"──── 尝试固件 {fw}（第 {i+1}/{len(order)} 个）────"))
            if frozen:
                rc = self._run_embedded(idx, fw)
            else:
                cmd = [sys.executable, "-u", EXPLOIT, "--ifindex", str(idx), "--target-ip", TARGET_IP,
                       "--firmware", fw, "--payload", "relapse"]
                self.q.put(("__line__", "  执行: " + " ".join(cmd)))
                try:
                    p = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                         encoding="utf-8", errors="replace", bufsize=1,
                                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                    self.proc = p
                    for line in p.stdout:
                        self.q.put(("__line__", line.rstrip()))
                    rc = p.wait()
                except Exception as e:
                    self.q.put(("__line__", "启动失败: %r" % (e,))); rc = -1
            self.q.put(("__line__", f"  退出码: {rc}"))
            if rc == 0:
                self.q.put(("__done__", f"固件 {fw} 流程结束（返回 0）。"))
                return
            if not self._auto:
                break
        self.q.put(("__done__", "所有尝试结束。若未成功：确认 PS5 已改手动 IP 并在点开始后触发了「测试互联网连接」，或改用指定固件版本。"))

    def pump(self):
        try:
            while True:
                kind, msg = self.q.get_nowait()
                if kind == "__line__":
                    tag = "ok" if ("[+]" in msg or "成功" in msg or "完成" in msg) else ("err" if ("[-]" in msg or "失败" in msg or "Traceback" in msg) else None)
                    self.log(zh_line(msg), tag)
                elif kind == "__done__":
                    self.status.config(text=msg, fg="#fbbf24"); self.log(msg, "warn")
                    self.btn_go.config(state="normal"); self.btn_stop.config(state="disabled")
        except queue.Empty:
            pass
        self.root.after(120, self.pump)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try: self.proc.terminate()
            except Exception: pass
        self.remove_ip()
        self.btn_go.config(state="normal"); self.btn_stop.config(state="disabled")
        self.status.config(text="已停止并还原网卡。", fg="#fbbf24")

    def on_close(self):
        try:
            if self.proc and self.proc.poll() is None: self.proc.terminate()
        except Exception: pass
        self.remove_ip(); self.root.destroy()

if __name__ == "__main__":
    if not is_admin():
        try:
            ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, '"%s"' % os.path.abspath(__file__), None, 1)
        except Exception:
            pass
        sys.exit(0)
    r = tk.Tk(); App(r); r.mainloop()
