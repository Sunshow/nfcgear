<div align="center">

<img src="resources/icon.png" alt="NFCGear Logo" width="108" height="108" />

# NFCGear

**现代、原生、跨平台的 PN532 / PCR532 桌面 NFC 读写与 0 扇区管理工作台**

基于 [**MyGo**](https://mygo.run) 纯 Go（`CGO_ENABLED=0`）与原生 GPU 图形界面引擎打造，支持 **macOS · Windows · Linux**。<br/>无需安装 `libnfc`、Python、Electron 或仅限浏览器的 Web Serial 环境，所有卡片数据纯本地处理，开箱即用。

<p>
  <a href="https://github.com/Sunshow/nfcgear/releases"><img src="https://img.shields.io/github/v/release/Sunshow/nfcgear?style=flat-square&color=2563eb&label=%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC" alt="Latest Release" /></a>
  <a href="https://github.com/Sunshow/nfcgear/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Sunshow/nfcgear/ci.yml?style=flat-square&label=CI%20%E7%8A%B6%E6%80%81" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/%E5%B9%B3%E5%8F%B0-macOS%20%7C%20Windows%20%7C%20Linux-0f172a?style=flat-square" alt="Platforms" />
  <img src="https://img.shields.io/badge/%E5%BC%80%E6%BA%90%E5%8D%8F%E8%AE%AE-MIT-10b981?style=flat-square" alt="License MIT" />
</p>

<p>
  <a href="#features">功能亮点</a> ·
  <a href="#install">下载与安装</a> ·
  <a href="#quickstart">真机快速上手</a> ·
  <a href="#development">开发与构建</a>
</p>

<br/>

<img src="docs/images/sector0.png" alt="NFCGear 0 扇区 / UID 专写工作台" width="100%" />

</div>

---

<a id="features"></a>

## ✨ 功能亮点

### 1. 全模式 0 扇区 / UID 专写与硬件级防变砖预检

针对自有或获授权的开发卡 / 魔术测试卡，提供独立的 **0 扇区 / UID 专写工作台**：

- **16 字节 0 块可视化结构拆解**：实时拆解并双向联动编辑 `UID (4B)`、`BCC 异或校验 (1B)`、`SAK (1B)`、`ATQA (2B)` 与 `厂商数据 (8B)`。
- **防变砖安全拦截**：写前自动校验 `BCC = UID0 ^ UID1 ^ UID2 ^ UID3` 并拦截 `0x88` 级联标志首字节，防止 CUID / FUID 测试卡因校验错误锁死无法防冲突选卡；内置 **一键自动修正 BCC**。
- **主流可改写卡型全覆盖**：
  - **智能自动（推荐）**：自动探测 `0x40(7) + 0x43(8+P)` 直通指令，未响应时自动切换二代 `CUID` 常规认证直写或三代 `Gen3 APDU`。
  - **一代 UID (`Gen1a`) & 免选卡救砖**：标准 `HALT` + `0x40(7)` + `0x43(奇偶校验)` 读写；另提供 **免选卡救砖模式**，可唤醒并修复被其它工具写错 `BCC` 导致无法识卡的一代 UID 坏卡。
  - **二代 `CUID` & `FUID`**：使用 0 扇区密钥常规认证写入 0 块，写入后**自动重置 13.56MHz 射频场并以新 UID 重新选卡回读核验**。
  - **`UFUID` 可封口卡**：支持直通写卡，并提供校验无误后的 **永久锁定封卡**（执行封卡指令后自动复验确认直通通道已关闭）。
  - **三代 `Gen3 APDU` (`90 F0`)** 与 **Magic NTAG（7 字节 UID 自动计算 `BCC0 / BCC1`）**。
- **防自锁整卡克隆顺序**：执行整卡写入时严格按 `扇区 1..N → 扇区 0 数据块 1,2 → 改写块 0 并重选新 UID → 最后写扇区 0 尾块 3` 排序，避免中间态密钥或 UID 切换导致自锁。

---

### 2. MIFARE Classic 整卡读写、权限解码与多格式编辑

<p align="center">
  <img src="docs/images/classic.png" alt="MIFARE Classic 整卡十六进制编辑与尾块控制位解析" width="100%" />
</p>

- **Mini / 1K / 2K / 4K 全容量支持**：彩色区分 `块 0 (UID/BCC/SAK/ATQA)`、`普通数据块`、`电子钱包值块` 与 `扇区尾块 (Key A / 访问控制位 / Key B)`。
- **访问控制位与值块工具**：内置尾块控制位取反冗余校验与中文权限解码器（提供一键出厂默认与只读保护预设），以及 32 位电子钱包值块（Value Block）双向编解码。
- **全格式兼容与拖拽加载**：支持 `.json`（保留未知块状态，兼容 PCR532 Studio JSON）、`.mfd`、`.bin`、`.dump`、`.mct` / `.txt`、`.eml` 及 `.dic` 密钥文件直接拖入窗口。
- **双转储差异对比与本地自动归档**：内置左右分栏 / 统一视图十六进制 `DiffView`、无冲突部分转储合并，每次实卡读取自动在本机配置目录保存快照备份，永不联网上传。

---

### 3. NTAG21x / NDEF 工坊、手机碰一碰模拟与 125 kHz 扩展

<p align="center">
  <img src="docs/images/overview.png" alt="设备连接、智能识卡与跨平台指南" width="100%" />
</p>

- **驻留连续检测与写卡智能让位（`⇧⌘R`）**：支持一键开启驻留连续寻卡（放卡即识、同卡在场防抖、移开复位）；可自由切换 **快速识卡（UID + 0 扇区类型）** 与 **放卡自动读整卡 / NDEF 并归档**，连续检测期间点击任意写卡/格式化按钮将**自动让位释放串口并在完成后无缝恢复**。
- **NTAG213 / 215 / 216 读写**：自动通过 `GET_VERSION` 识别标签容量与用户页边界，支持可选 4 字节 `PWD_AUTH` 密码认证与用户区 NDEF 自动解析。
- **可视化 NDEF 生成与 Type 4 模拟卡**：内置 **网址 URL、纯文本、Wi-Fi 配网、电话、电子名片 vCard、Android 应用 (AAR)** 生成器；既可写入 NTAG 标签，也可一键将读卡器切换为 **Type 4 模拟标签** 供手机 NFC 触碰读取。
- **PCR532 125 kHz 低频识别**：支持双频 PCR532 读卡器只读识别 `125 kHz EM4100 ID` 卡与 `HID Prox` 卡。

---

<a id="install"></a>

## 📥 下载与安装

前往 [**GitHub Releases 发布页**](https://github.com/Sunshow/nfcgear/releases) 下载对应系统的安装包：

| 操作系统 | 下载文件选择 | 安装说明 |
| --- | --- | --- |
| **macOS**（Apple Silicon / Intel） | `NFCGear_*_darwin_arm64.dmg`<br/>`NFCGear_*_darwin_x64.dmg` | 打开 `.dmg` 将 `NFCGear.app` 拖入 `Applications`。<br/>若遇未公证拦截，可执行：`xattr -cr /Applications/NFCGear.app` |
| **Windows**（x64 / ARM64） | `NFCGear_*_windows_x64_setup.exe`<br/>`NFCGear_*_windows_x64.zip` | 运行 `setup.exe` 安装向导，或解压 `.zip` 便携包直接运行 `NFCGear.exe`（Windows 10 需系统自带或安装 CH340/CP210x 串口驱动）。 |
| **Linux**（x64 / ARM64） | `NFCGear_*_linux_x64.deb`<br/>`NFCGear_*_linux_x64.rpm`<br/>`NFCGear_*_linux_x64.tar.gz` | Ubuntu/Debian：`sudo apt install ./NFCGear_*_linux_x64.deb`<br/>便携包：解压后运行 `./install.sh` 或直接启动 `./nfcgear`（需 GTK 4，并将当前用户加入 `dialout` 串口组）。 |

---

<a id="quickstart"></a>

## 🚀 真机快速上手

1. 将 **PCR532** 或 **PN532 USB 串口读卡器**（CH340 / CH341 / CP210x / FTDI）连接至电脑。
2. 打开 **NFCGear**，点击顶部栏 **「刷新」**：
   - macOS 自动过滤阻塞型 `tty.*` 与蓝牙端口并优先选中 `/dev/cu.usbserial-*` 或 `/dev/cu.wchusbserial*`；
   - Windows 自动按端口号排序 `COM*`；Linux 自动优先选中 `/dev/ttyUSB*` / `/dev/ttyACM*`。
3. 波特率保持默认 `115200`，点击 **「连续检测 (`⇧⌘R`)」** 开启驻留自动寻卡（放卡即识，勾选 **「放卡自动读整卡/NDEF」** 更支持换卡即读并自动归档），或将卡片平放在 `13.56MHz` 感应区点击 **「连接并识卡 (`⌘R` / `Ctrl+R`)」** 单次识卡（内置 PN532 `LowVbat` 休眠自动唤醒）。
4. 识别成功后即可在 **「0 扇区 / UID 专写」** 或 **「整卡读写与编辑」** 中直接执行写操作（连续检测模式下无需手动先点停止，写卡会自动让位并在完成后恢复轮询），所有写操作均经过预检弹窗与写后回读校验。

> **合规声明**：本软件仅面向硬件研发调试、NFC 标签制作及自有或获明确授权卡片的测试与备份管理，请勿用于任何未经授权的卡片复制或违规用途。

---

<a id="development"></a>

## 🛠️ 开发与构建

环境要求：**Go `>= 1.27.3`**（无 CGO、无 Node.js / Bun 前端构建依赖）。

```bash
# 克隆仓库
git clone https://github.com/Sunshow/nfcgear.git
cd nfcgear

# 开发热重载启动
make dev

# 运行全套单元、协议帧与虚拟 PN532 硬件仿真测试
make test

# 打包当前平台原生应用（macOS 输出至 build/darwin-arm64/NFCGear.app）
make build
```

## 📄 开源协议

本项目基于 [MIT License](LICENSE) 开源。
