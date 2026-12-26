# LoopFinder · 校园网教研室与弱电间环路快速定位仪

![Version](https://img.shields.io/badge/version-2.3.2-blue)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows-lightgrey)
![Python](https://img.shields.io/badge/python-3.9%2B-green)
![Offline](https://img.shields.io/badge/mode-100%25%20Offline-orange)
![License](https://img.shields.io/badge/license-MIT-brightgreen)

专为学校网络运维打造的 **macOS / Windows 便携桌面定位工具**，解决“大教研室私接家用路由器/傻瓜交换机导致二层广播风暴”以及“弱电间华为/H3C/锐捷/思科/TP-LINK 混杂品牌汇聚与接入交换机逐跳追查”的全链路排障痛点，同时覆盖**三层路由环路**与 **Syslog 实时告警监听**。

---

## 👋 新手从这里开始（开袋即食，免装 Python）

**一句话说明：** 教研室网络卡死了，带着笔记本插上网线，它告诉你是不是"网线插成了圈"、是不是有人私接路由器插反了，并带你一步步找到是哪根线、哪台路由器。能进机房的话，插上 Console 线还能直接找出风暴是从交换机哪个口进来的。

### 📥 直接下载安装包（推荐，不用装 Python）

前往 👉 **[GitHub Releases 最新版本下载页](https://github.com/AtomBoyC/campus-loopfinder/releases/latest)**，按你的电脑选一个下载：

| 你的电脑 | 下载这个文件 | 怎么打开 |
|---|---|---|
| **Windows 10 / 11** | `LoopFinder-Windows-x64.zip` | 解压后直接双击 **`LoopFinder.exe`**（普通账号无需管理员密码即可打开用机房 SNMP / Console / 演练；去教研室实时抓包再装一次免费驱动 [Npcap](https://npcap.com/#download)，勾选 WinPcap 兼容模式）。 |
| **Mac（M1 / M2 / M3 / M4 芯片）** | `LoopFinder-macOS-AppleSilicon.dmg` | 打开后把 **`LoopFinder.app`** 拖进 Applications。首次如被系统拦截，在终端粘贴执行一次 `xattr -cr /Applications/LoopFinder.app` 即可双击打开；进软件后点顶部 **「🔐 一键开启本机抓包权限」** 即可测教研室。 |
| **Mac（老款 Intel 芯片）** | `LoopFinder-macOS-Intel.dmg` | 同上（点屏幕左上角 🍎 → 关于本机，看是 Apple 芯片还是 Intel）。 |

### 📖 配套文档

| 我想…… | 看这里 |
|---|---|
| 从零开始：下载、安装、第一次打开 | [《新手使用手册》第 4 章](docs/使用手册.md#第-4-章--安装和打开软件) |
| 先不碰真实网络，用模拟数据练一遍 | [《新手使用手册》第 5 章（10 分钟演练）](docs/使用手册.md#第-5-章--第一次使用花-10-分钟用演练模式熟悉一遍) |
| 现在就出故障了，按现象找做法 | [《新手使用手册》第 1 章（场景导航）](docs/使用手册.md#第-1-章--遇到问题先查这张表场景导航) |
| 打印一张随身带的步骤卡 | [《现场速查卡》](docs/现场速查卡.md) |
| 打不开、连不上、没反应 | [《新手使用手册》第 10 章（常见问题）](docs/使用手册.md#第-10-章--常见问题打不开连不上没反应) |

**最快试用（1 分钟体验）：** 打开软件 → 在第 1 页网卡下拉框选「✨ 仿真演练模式」→ 点「▶ 开始监测」，不会碰学校真实网络。

---

## 技术特性（给懂网络的同事）

### 1. 教研室现场定位（无需交换机权限，笔记本直连网口）
* **主动二层环路探针（`EtherType 0x88B5`）**：macOS 内置**零依赖原生 `/dev/bpf*`**（`BIOCSSEESENT=0` 内核级过滤本机回显，图形化一键单用户授权），Windows 支持 Npcap + Scapy；默认使用本机网卡真实 MAC 发包（不触发接入交换机 `max-mac=1` 端口安全关口），超过 400 pps 自动停发防加剧风暴。
* **被动风暴与重复帧指纹听诊（支持严格零发包模式）**：0.5 秒粒度实时波形图，250ms 滑动窗口帧哈希揪出正在打转的重复广播帧；切为「纯被动只读听诊」时严格禁止一切二层探针、DHCP 广播与路由器网页连接。
* **私接小路由器 + ARP 冲突双捕手**：主动 `DHCPDISCOVER` + 被动 ARP 私网暴露，自动探测 80/443/8080 管理页与设备信息接口识别型号（如 `TP-LINK TL-WR886N`、`HUAWEI WiFi AX3`、`MiWiFi`），支持一键 **「✓ 设为合法」** 持久化白名单，同步捕获 ARP IP/网关冲突。
* **内置完整 58,800+ 条 IEEE 离线 OUI 厂商库**：打包官方 MA-L / MA-M / MA-S 三级硬件前缀库，断网现场 100% 离线精准识别华为终端/路由、荣耀、TP-LINK、小米/红米、锐捷、新华三、腾达、水星、海康等全部常见设备。
* **上联交换机自动识别（LLDP / CDP / STP）**：插上未贴标签的墙面面板即可自动识别上联交换机、端口、管理 IP 与 VLAN，一键跳转弱电间排查。
* **二分法拔线向导（带撤销）+ 声音雷达**：红/蓝/绿三色标清每步「拔掉 / 保持插着 / 已排除插回」，拔掉故障支线后 ~0.5 秒内界面变绿并响起清脆恢复提示音，最快 $\lceil\log_2 N\rceil$ 步锁定单根问题网线。
* **一键导出 Wireshark `.pcap`**：环形缓存最近 3,000 帧原始以太网包，随时导出标准 `.pcap` 取证复盘。

### 2. 弱电间多品牌汇聚/接入交换机排查（纯 Python SNMPv1/v2c）
* **跨品牌零依赖**：通吃华为、新华三 H3C、锐捷、思科、TP-LINK、中兴、Aruba 等混杂环境，支持 SNMPv1 与 `GETNEXT` 自动回退，并读取主流厂商交换机 CPU 利用率。
* **资产簿 + 一键并发扫全楼**：按教学楼管理不同团体名设备，并发双采样 ~3 秒排出整栋楼广播风暴与实时 MAC 漂移风险榜。
* **一键自动逐跳顺藤摸瓜**：从核心/汇聚交换机出发，沿 LLDP 自动跨品牌下钻到最末端教研室墙面信息点。
* **可视化端口矩阵 + 入/出向广播方向对比 + MAC 反查物理口**：同时比对入向与出向广播 PPS，一眼区分「广播源头灌入口」与「受害转发口」。

### 3. Console 串口直连 · Syslog 实时雷达 · 三层路由环路 · 日志解析
* **Console 串口直连自动定位（机房带外神器）**：插上 USB 转 Console 线（macOS 零依赖原生 `termios`，Windows 支持 `pyserial`），自动识别华为/H3C/锐捷/思科/TP-LINK 提示符，隔 3 秒双采样入向广播计数器并算差值，**即便全网瘫痪、SNMP/SSH 断联也能一键标红广播源头口 + LLDP 下联交换机**。
* **Syslog 告警雷达（UDP 1514 / 514）**：被动接收华为 `%LBDT`、H3C `MAC_MOVE`、锐捷 `RLDP`、思科 `MACFLAP_NOTIF` 推送，秒级报警并匹配教研室房间号。
* **三层路由环路检测**：跨平台 `traceroute` / `tracert` 自动高亮重复跳闭环。
* **交换机日志一键粘贴解析**：粘贴 SecureCRT/终端里的 MAC 漂移、环路检测、RLDP 输出，自动提取涉事端口、教研室位置与漂移 MAC 厂商。

### 4. 台账 · 排查报告
* **交换机端口 ↔ 教研室面板 CSV 台账**（自动归一化 `GE0/0/14` / `GigabitEthernet0/0/14` / `Gi0/0/14`）。
* **一键排查报告**：汇总现场、Console、SNMP、Syslog 全部结果，可直接打印或另存 PDF。
* **数据存放在用户目录**（`~/.loopfinder/` 或 `%APPDATA%\LoopFinder\`），打包后不丢失、不随代码上传。
* **100% 离线可用 + 暗色/亮色主题一键切换**（适配昏暗弱电间与强光教研室）。

---

## 从源码运行与自行打包（开发者）

### macOS（零依赖直接运行）
```bash
# 1. 初次体验：启动内置仿真演练模式（模拟 302 大教研室环路 + 3 级弱电间跨品牌追踪）
python3 app.py --demo

# 2. 现场真实排障：打开后在界面点「一键开启本机抓包权限」，或命令行提权
sudo python3 app.py
```
也可直接双击 `启动_macOS.command`。

### Windows 10/11（从源码运行）
1. 安装 Python 3.9+（勾选 `Add Python to PATH`）与 [Npcap](https://npcap.com/)（勾选 *WinPcap API-compatible Mode*）。
2. 右键 **以管理员身份运行** `启动_Windows.bat`（首次会自动创建虚拟环境并安装依赖）。

### 本地打包为独立桌面软件（.dmg / .exe）
* **macOS**：`bash scripts/build_macos.sh` → `dist/LoopFinder.app` 与 `dist/LoopFinder-macOS-*.dmg`
* **Windows**：`scripts\build_windows.bat` → `dist\LoopFinder.exe`
* **GitHub Actions 自动云端构建**：推送 `v*` 标签会自动并行构建 Windows x64、macOS Apple Silicon 与 macOS Intel 三端安装包并发布到 Releases。

---

## 项目结构

```text
├── app.py                           # 跨平台桌面启动入口（支持 pywebview / Chrome/Edge --app）
├── LoopFinder.spec                  # PyInstaller 跨平台统一打包配置（Windows .exe / macOS .app）
├── 启动_macOS.command               # macOS 源码双击启动器
├── 启动_Windows.bat                 # Windows 源码一键启动器（首次自动建虚拟环境装依赖）
├── .github/workflows/release.yml    # GitHub Actions 自动构建三端安装包并发布 Release
├── assets/                          # 应用图标（icon.png / icon.ico / icon.icns）
├── docs/
│   ├── 使用手册.md                  # 新手使用手册（按场景一步步操作）
│   └── 现场速查卡.md                # 一页纸现场速查卡（可打印）
├── loopfinder/
│   ├── core/
│   │   ├── capture.py               # 二层抓包、重复帧指纹、主动探针、ARP冲突与PCAP环形缓存
│   │   ├── mac_bpf.py               # macOS 零依赖原生 /dev/bpf* 收发引擎
│   │   ├── packet_parser.py         # 纯 Python 以太网/VLAN/ARP/DHCP/STP/LLDP/CDP/0x88B5 解析
│   │   ├── pcap_writer.py           # 标准 Wireshark .pcap 导出器
│   │   ├── rogue_router.py          # 私接小路由器 Web 型号指纹探测
│   │   ├── snmp.py                  # 纯 Python SNMPv1/v2c、双采样、并发扫楼与自动逐跳追踪
│   │   ├── inventory.py             # 弱电间多品牌交换机资产簿
│   │   ├── syslog_listener.py       # 实时被动 UDP Syslog 环路告警雷达
│   │   ├── console_inspector.py     # 跨平台 Console 串口直连双采样定位广播源头口
│   │   ├── l3_tracer.py             # 跨平台三层路由环路检测器
│   │   ├── cli_parser.py            # 多品牌交换机日志解析（MAC 漂移 / 环路检测 / RLDP / 风暴抑制）
│   │   ├── paths.py                 # 用户数据目录（台账/资产簿）与 sudo 属主修正
│   │   ├── ledger.py                # 交换机端口 ↔ 教研室面板台账
│   │   ├── interfaces.py            # 跨平台网卡发现与权限检测
│   │   └── simulator.py             # 校园网教研室与 3 级弱电间仿真演练引擎
│   ├── data/
│   │   ├── oui_vendors.py           # 离线 OUI 厂商识别与设备分类引擎
│   │   ├── oui_ieee.tsv.gz          # 内置 58,800+ 条 IEEE 官方 MA-L/MA-M/MA-S 离线厂商库
│   │   └── sample_ledger.csv        # 示例教研室面板台账模板
│   └── web/
│       ├── server.py                # 本地多线程 HTTP + SSE 实时推送服务
│       └── static/                  # 100% 离线桌面控制台前端 (HTML/CSS/JS)
├── scripts/
│   ├── build_macos.sh               # macOS PyInstaller .app 打包脚本
│   └── build_windows.bat            # Windows PyInstaller .exe 打包脚本
└── tests/
    └── test_core.py                 # 单元测试与集成测试套件
```

## 版本更新记录

* **v2.3.2（稳定性与安全审查加固版）**
  * 修复本地静态资源路径安全边界、快速连点重复启动误报、Windows 免强制管理员密码直接启动与单实例检测；
  * 主动二层探针默认使用本机网卡真实 MAC（避免触发校园网接入交换机 `max-mac=1` 端口安全保护关口），「纯被动只读听诊」模式严格拦截一切探测发包；
  * Console 双采样增加首轮采样完整性校验（防止串口截断造成假风暴）与全厂商端口名精准归一化（含思科 CDP 空格/换行格式）；
  * SNMP 双采样锁定 64/32 位计数器表并增加物理线速上限校验，支持 SNMPv1 `noSuchName` 自动降级重试与聚合口（`Eth-Trunk` / `Port-channel`）MAC 追踪提示；
  * macOS 一键抓包授权收敛为仅当前登录用户（`0660`），前端 SSE 表格按签名增量更新不再打断按钮点击。
* **v2.3.1**：内置完整 58,820 条 IEEE 离线 OUI 厂商库，支持 HTTPS/跳转及华为、小米路由器接口型号指纹识别，新增一键「✓ 设为合法」DHCP 白名单持久化。
* **v2.3.0**：提供 Windows / macOS（Apple Silicon & Intel）开袋即食独立桌面安装包、macOS 图形化一键开启抓包权限、三色二分法拔线向导与空白初始台账。

## 运行测试

```bash
python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)
