# 更新日志（简体中文分支）

## v1.2.2 — 同步上游 `4b69503`（GOT 项修正 + ShellCore 段恢复）

### 上游同步
- **`4b69503` Merge PR #5 / `a41a3f7` Restore ShellCore segment metadata after Relapse**：Relapse 后调用新增 `external/post_return_repair.bin`（由 `post_return_repair.c/.ld` 编译）恢复 SceShellCore 的段元数据，应改善越狱后 UI/系统稳定性。
- **`cb003f1` Fix wrong GOT entries for memset/_close on 16 firmwares + add GOT NID check**：修正 16 个固件的 memset/_close GOT 项，并给 `tools/verify.py` 增加 GOT NID 校验。
- **`1cda124` Revert 11.40/11.60 OID offsets to PLK values**：还原之前错误的 -8 OID 修正。
- 仍包含 `11927c5` 的固件无关 relapse 链（去掉全部硬编码 13.20 偏移，硬件确认 7.61 / 13.20 / 13.60）。

### 本分支
- OpenWrt 插件重新构建为 **1.2.2-r1**（内置 pldmgr v0.6.6、安全 daemon、自动推送/自动加载）。
- Windows 一键 exe 重建为 **PS5_BluPoint_v1.2.2_win_x64.exe**（仍内置 Python+scapy、只需一次 Npcap 驱动、在 exe 内运行 exploit）。
- 海报重新生成（v1.2.2，一图看懂）；README 移除过时的 4 张分图，仅保留合并海报；「一句话」改为准确表述（以前手动点 Y2JB/小地球，现在全自动）。
- 发行版命名不再使用“小白版/小白海报”字样（统一为“一图看懂/支持系统版本”）。

## v1.2.1 — Windows 工具依赖集成 + 小白海报修订

- **Windows exe 依赖集成**：用 PyInstaller `--collect-all scapy` 把 **Python 运行时 + scapy** 全部打进单文件 `PS5_BluPoint_v1.2.1_win_x64.exe`（25,150,537 B）；不再需要安装 Python / pip / scapy，只剩系统驱动 **Npcap** 需要装一次（exe 启动时自动检测，缺失会弹窗引导去 npcap.com 下载，安装时勾选 WinPcap API 兼容）。
- **修复 exe 不能真正运行的问题**：旧 exe 在冻结后仍用 `sys.executable` 启动 `exploit.py`，会重新启动 GUI 而不是跑漏洞脚本；v1.2.1 改为在 exe 进程内用 `runpy` 直接运行打包好的 exploit（日志重定向回中文界面）。
- 海报重做（小白版）：开头用「以前要手动点 Y2JB / 小地球」对比「现在开机自动越狱 + 自动开插件」；去掉十六进制日志堆砌与术语；**标注支持的系统版本**（PS5 4.03–13.60，8.00–13.60 完整越狱，13.60 已实测，14.42+ 已修补不支持）；Windows 卡片改为「已内置 Python + scapy，只需再装一次 Npcap 驱动」。
- README 更新为 v1.2.1，加入「一句话（小白版）」。

## v1.2.0 — 同步上游 `11927c5`（固件无关 relapse 链）· 迁回上游 fork `zh-cn` 分支

### 上游同步
- **`11927c5` Remove all hardcoded 13.20 offsets from relapse chain — firmware-agnostic**
  - BUF/CHAIN_A/CHAIN_B 改由 `rop.N_BUF_RECV` 推导；硬编码 gadget 全部换成动态查找（`LC_LOAD_RDI`、`r.set_r8()`、`clean_syscall`、`kernel_dlsym`、7.xx `LC pop_rbx_r14` 等）；
  - `post_esc.bin` 运行时按固件 patch `plt_memcpy/session_head`；`proc_aio_info` 按固件（7–9 `0xC38` / 10–11 `0xC40` / 12+ `0xC48`）；NST 栈对齐；失败路径统一 `halt=True`；运行时动态 `rop.N_*`；
  - 上游注明硬件确认：7.61（GurPeet）、13.20（cml）、**13.60（Dr.YenYen）**；replay_chain 42/42。
- `da76f3b`：11.40/11.60 relapse OID 偏移 +8 修正；replay_chain 支持 relocate_workarea。
- `b1366cc` + PR #4：Relapse 工作区 `mmap` 到 libSceNet pool 之外，所有固件启用。
- 之前已合入：`d0b5b65` Ghidra+NID 全固件函数偏移重校、`3583807` PLT 偏移重校、`d6312e8` socketex R8 修复、`9f23fc6` 11.40 OID、`7df...` 14.00 offsets 等。

### 本分支（lzq960605 fork，`zh-cn` 分支）
- 仓库改为 **直接 fork 自 Gl0ttis/ps5-blu-point**，在 `zh-cn` 分支上维护中文版；保留上游 `main` 原样便于对比/PR。
- OpenWrt 插件版本升至 **1.2.0**，GitHub Actions 在 push `main`/`zh-cn` 时自动用 ImmortalWrt 24.10.7 SDK 构建 ipk。
- 保留既有改动：OpenWrt 中文 LuCI 插件、安全 daemon（单实例锁/冷却 300s/连续 2 次失败熔断/`RELAPSE: DONE` 判定/成功后退出）、自动推送 `pldmgr_v0.6.6.elf`、Windows 一键 GUI/exe、中文文档。
- 保留对上游的两处小补丁：`poc.py derive_N` 自动 IP 模式 N 向下取整；`chains/relapse.py _recv_exact` 超时 10s→45s。
- 文档：重写 `README.zh-CN.md`（上游同步说明、我们的改动、13.60 实机记录、安装、autoload 修复、已知限制），新增本 CHANGELOG；上游 `README.md` 顶部加中文入口。

## v1.1.0 — 13.60 实机稳定版（已发布在 lzq960605/ps5-blu-point-zh）
- 合并上游 `b1366cc`/`da76f3b`：Relapse 工作区迁出 pool、Ghidra/NID 偏移重校、socketex R8 修复。
- PS5 13.60 实测：16.5 秒 `RELAPSE: DONE`、Echo OK、kexp rv=0、elfldr 9021；主机不再必崩。
- ipk **内置 pldmgr_v0.6.6.elf**，越狱成功自动推送 9021；修复 `/data/pldmgr/autoload.txt`（kstuff-ng 第一、去掉 nanodns/重复 elfldr）→ pldmgr v0.6.6 自动加载插件成功。
- 发布 Windows x64 单文件 exe `PS5_BluPoint_v1.1.0_win_x64.exe`（PyInstaller，内置最新 exploit 代码）。
- ipk sha256 `71df2d01…44558`；exe sha256 `6a907b8f…a35e`。

## v1.0.0 — 初版（lzq960605/ps5-blu-point-zh）
- 初版汉化 + OpenWrt LuCI 插件（luci-app-ps5blu 1.0.0）+ Windows tkinter 工具；
- 之后陆续加入：单实例锁/冷却/熔断、`RELAPSE DONE` 判定、自动推 pldmgr v0.5.2→v0.6.6、regenerate ipk Actions。
