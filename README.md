# WiFi Tools — ACK WiFi Kali Auditor

> WiFi 渗透学习工具 / WiFi Penetration Testing Learning Tool · v1.2.0

---

## ⚠️ 法律免责声明 / Disclaimer

**本软件仅供网络安全学习、教学研究和授权渗透测试使用。**
**This software is for security education, research, and authorized penetration testing only.**

- 使用本工具对任何网络进行扫描、攻击、破解前，**必须获得网络所有者的书面授权**
- 未经授权扫描、入侵他人网络属于违法行为，违反《网络安全法》《刑法》第285/286条
- 作者不对任何滥用行为承担法律责任
- 使用者需自行承担因使用本工具产生的一切法律后果

- You **must obtain written authorization** from the network owner before scanning or attacking any network
- Unauthorized scanning or intrusion is illegal under cybersecurity and criminal laws
- The author is not responsible for any misuse of this tool
- Users are solely responsible for any legal consequences

**下载使用即表示你已阅读并同意上述条款。**
**By downloading or using this software, you agree to the above terms.**

---

## 功能介绍 / Features

| 模块 | 说明 | Description |
|---|---|---|
| **SSH 连接 Kali** | 自动探测虚拟机网段，支持手动输入 IP | Auto-detect Kali VM network, manual IP supported |
| **被动扫描** | airodump-ng 监听模式，低频/高频分开扫 | Passive scan: low / high band split |
| **主动扫描** | `iw scan` 主动探测高 5G 热点 | Active scan: detect high 5G hotspots |
| **自定义时长** | 10-300 秒自由选择，按 BSSID 累计合并 | Custom duration 10-300s, merge by BSSID |
| **Deauth 踢设备** | aireplay-ng 无限发包，检测真实帧数 | Deauth with real frame counting |
| **抓握手包** | airodump-ng + deauth 触发 EAPOL，导出 .cap | Capture WPA handshake, export .cap |
| **字典破解** | aircrack-ng + rockyou.txt 爆破 | Dictionary crack with rockyou |
| **EvilTwin** | airbase-ng + dnsmasq 伪造门户 | Captive portal phishing (experimental) |
| **Wifite2** | 一站式自动化攻击 | One-click automated attack suite |
| **补抓客户端** | 锁定信道定向抓指定客户端 | Targeted client handshake grab |

---

## 环境要求 / Requirements

### Windows 端 / Windows side
- Windows 10/11 64位
- 双击 `WiFi Tools.exe` 即可，无需安装 Python
- Just double-click `WiFi Tools.exe`, no Python install needed

### Kali 端 / Kali side
- Kali Linux Rolling（2024+）
- SSH 服务开启：`sudo systemctl start ssh`
- aircrack-ng：`sudo apt install aircrack-ng`
- **USB 无线网卡**（支持监听+注入）：Atheros AR9271 / RTL8812AU 推荐
- VMware/VirtualBox 桥接或 NAT 模式

### 默认凭据 / Default credentials
```
账号 / User: kali
密码 / Pass:  kali
端口 / Port: 22
```
> ⚠️ 生产环境请修改默认密码 / Change default password in production

---

## 快速开始 / Quick Start

### 1. 启动 Kali SSH
```bash
sudo systemctl start ssh
```

### 2. 插入 USB 网卡 / Plug in USB adapter
- VMware: 虚拟机 → 可移动设备 → 选中网卡 → 连接
- 确认：`iw dev`

### 3. 运行 WiFi Tools
- 双击 `WiFi Tools.exe`
- 点「连接 Kali」→ 自动探测或手动输入 IP
- 连接成功后自动环境诊断

### 4. 扫描 / Scan
- 选模式：被动低频 / 被动高频 / 主动低频 / 主动高频
- 输入时长（默认 60 秒）→ 开始
- 结果实时更新，按 BSSID 累计合并

### 5. 攻击 / Attack
- 点列表中任意 AP
- 选择 Deauth / 抓握手包 / EvilTwin / Wifite2
- 攻击日志实时显示

---

## 构建 / Build (Developers)

```bash
# 安装依赖 / Install deps
pip install paramiko pywebview pyinstaller

# 打包 / Build
pyinstaller --onefile --windowed --name "WiFi Tools" \
  --icon=app_icon.ico --manifest app.manifest \
  --version-file=version_file.txt \
  --add-data "gui;gui" --add-data "icons;icons" \
  --hidden-import=paramiko --hidden-import=webview \
  --collect-all=webview gui_main.py
```

---

## 项目结构 / Structure

```
ack/
├── ACK_Kali_WiFi_Auditor.py      # CLI 原版 / CLI original
└── ACK_WiFi_Auditor/
    ├── ACK_Kali_WiFi_Auditor.py  # core 库 / core library
    ├── gui_main.py               # pywebview GUI 入口
    ├── gui/                      # 前端 / frontend
    ├── icons/                    # 图标 / icons
    ├── app_icon.ico
    ├── app.manifest              # DPI 感知 / DPI aware
    ├── version_file.txt          # 版本信息 / version info
    └── dist/
        └── WiFi Tools.exe        # 打包产物 / build output
```

---

## 更新日志 / Changelog

### v1.2.0（2026-12-27）
- **Deauth 假成功修复**：检测真实发送帧数 / Fix false-success detection
- **锁信道回读校验**：下发信道后回读确认 / Channel lock verification
- **工作目录幂等创建**：/tmp 清空不再报错 / Idempotent work dir
- 程序启动免责声明弹窗 / Startup disclaimer dialog

### v1.1.0（2026-12-26）
- 4 种扫描模式 / 4 scan modes (passive/active × low/high)
- 自定义扫描时长 / Custom scan duration
- 抓包导出 .cap + 字典破解 / Export .cap + dictionary crack
- deauth 常驻停止按钮 / Persistent stop button
- 扫描结果累计合并 / Cumulative merge by BSSID

### v1.0.0（2026-12-26）
- 首次发布 / Initial release
- SSH 自动探测 / SSH auto-detect
- 流式扫描 / Streaming scan
- Deauth / 抓握手包 / EvilTwin / Wifite2

---

## 常见问题 / FAQ

**Q: 扫不到 Wi-Fi？ / Can't scan?**
A: 检查网卡是否在监听模式 `iw dev`。被动用低频，主动用 `iw scan`。
A: Check monitor mode `iw dev`. Passive=low band, active=`iw scan`.

**Q: Deauth 显示发包但设备没掉？ / Deauth sent but device not dropped?**
A: 目标可能开启 WPA3/PMF 防护。deauth 对 PMF 网络无效。
A: Target may use WPA3/PMF. Deauth doesn't work on PMF-protected networks.

**Q: 朋友连不上 Kali？ / Friend can't connect?**
A: 确认能 ping 通 Kali IP，SSH 已启动。程序自动扫描所有虚拟网卡网段。
A: Make sure Kali IP is pingable and SSH is running. Auto-scans all VM interfaces.

**Q: 主动扫描后网卡接口没了？ / Interface gone after active scan?**
A: 主动扫描临时退出监听模式。完成后自动恢复，失败可手动 `sudo airmon-ng start wlan0`。
A: Active scan temporarily exits monitor mode. Auto-restores; if fails, run `sudo airmon-ng start wlan0`.

---

## 技术栈 / Tech Stack

- **GUI**: pywebview（HTML/CSS/JS + Python）
- **打包**: PyInstaller onefile
- **SSH**: paramiko
- **攻击工具**: aircrack-ng（airodump-ng / aireplay-ng / airbase-ng）

---

## 许可证 / License

[MIT License](LICENSE) - 自由使用、修改、分发，保留版权声明即可。
Free to use, modify, distribute, with attribution.
