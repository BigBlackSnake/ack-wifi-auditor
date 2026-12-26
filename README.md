# WiFi Tools — ACK WiFi Kali Auditor

> 阳小阳科技 出品 · WiFi 渗透学习工具 · v1.2.0

## ⚠️ 法律免责声明

**本软件仅供网络安全学习、教学研究和授权渗透测试使用。**

- 使用本工具对任何网络进行扫描、攻击、破解前，**必须获得网络所有者的书面授权**
- 未经授权扫描、入侵他人网络属于违法行为，违反《网络安全法》《刑法》第285/286条
- 作者不对任何滥用行为承担法律责任
- 使用者需自行承担因使用本工具产生的一切法律后果

**下载使用即表示你已阅读并同意上述条款。**

---

## 功能介绍

| 模块 | 说明 |
|---|---|
| **SSH 连接 Kali** | 自动探测 VMware/VirtualBox 网段的 Kali 虚拟机，也支持手动输入 IP |
| **被动扫描** | airodump-ng 监听模式被动收包，低频(2.4G+低5G) / 高频(高5G) 分开扫 |
| **主动扫描** | 退出监听模式用 `iw scan` 主动探测，能扫到被动扫不到的高 5G 热点 |
| **自定义时长** | 10-300 秒自由选择，扫描结果按 BSSID 累计合并 |
| **Deauth 踢设备** | aireplay-ng 无限发包，检测真实发送帧数，防止"假成功" |
| **抓握手包** | airodump-ng 抓 + 同步发 deauth 触发 EAPOL，完成后可导出 .cap |
| **字典破解** | aircrack-ng + rockyou.txt 字典爆破握手包 |
| **EvilTwin 钓鱼** | airbase-ng + dnsmasq + 伪造门户（实验性功能） |
| **Wifite2 全自动** | 一站式自动化攻击流程 |
| **补抓客户端** | 锁定信道定向抓指定客户端的握手包 |

---

## 环境要求

### Windows 端（运行 GUI）
- Windows 10/11 64位
- 双击 `WiFi Tools.exe` 即可，无需安装 Python

### Kali 端（被连接的虚拟机）
- Kali Linux Rolling（2024+）
- SSH 服务已开启：`sudo systemctl start ssh`
- aircrack-ng 套件：`sudo apt install aircrack-ng`
- **USB 无线网卡**（支持监听+注入）：Atheros AR9271 / RTL8812AU 推荐
- VMware/VirtualBox 网络桥接或 NAT 模式

### 默认凭据
```
账号: kali
密码: kali
端口: 22
```
> ⚠️ 生产环境请修改默认密码

---

## 快速开始

### 1. 启动 Kali 虚拟机
```bash
sudo systemctl start ssh
```

### 2. 插入 USB 无线网卡
- VMware: 虚拟机 → 可移动设备 → 选中你的网卡 → 连接
- 确认网卡被 Kali 识别：`iw dev`

### 3. 运行 WiFi Tools
- 双击 `WiFi Tools.exe`
- 点「连接 Kali」→ 自动探测或手动输入 Kali IP
- 连接成功后自动完成环境诊断（sudo、网卡、aircrack-ng）

### 4. 扫描 Wi-Fi
- 点「扫描 Wi-Fi」
- 选模式：被动低频 / 被动高频 / 主动低频 / 主动高频
- 输入时长（默认 60 秒）→ 点开始
- 结果实时更新，按 BSSID 累计合并

### 5. 攻击
- 点列表中任意 AP 的行
- 选择：Deauth 踢设备 / 抓握手包 / EvilTwin / Wifite2
- 攻击日志实时显示在右侧面板

---

## 构建（开发者）

```bash
# 安装依赖
pip install paramiko pywebview pyinstaller

# 打包
pyinstaller --onefile --windowed --name "WiFi Tools" \
  --icon=app_icon.ico --manifest app.manifest \
  --version-file=version_file.txt \
  --add-data "gui;gui" --add-data "icons;icons" \
  --hidden-import=paramiko --hidden-import=webview \
  --collect-all=webview gui_main.py

# UPX 加壳（可选）
upx/upx-4.2.4-win64/upx.exe --best --force --overlay=copy "dist/WiFi Tools.exe"
```

---

## 项目结构

```
ack/
├── ACK_Kali_WiFi_Auditor.py      # CLI 原版（不动）
└── ACK_WiFi_Auditor/
    ├── ACK_Kali_WiFi_Auditor.py  # core 库（被 gui_main import）
    ├── gui_main.py               # pywebview GUI 入口
    ├── gui/
    │   ├── index.html            # 主页面
    │   └── log.html              # 独立日志窗口
    ├── icons/                    # 应用图标
    ├── app_icon.ico
    ├── app.manifest              # DPI 感知
    ├── version_file.txt          # 版本信息（嵌入 exe 属性）
    ├── upx/                      # UPX 加壳工具
    └── dist/
        └── WiFi Tools.exe        # 打包产物
```

---

## 更新日志

### v1.2.0（2026-12-27）
- **Deauth 假成功修复**：检测 aireplay-ng 真实发送帧数，`Waiting for beacon` 不再显示"持续发包中"
- **锁信道回读校验**：下发信道后读 `iw dev info` 确认，不一致自动重试 3 次
- **工作目录幂等创建**：Kali 重启后 /tmp 清空不再 fopen failed
- 合并 lihui-dev 分支的 deauth 可靠性改进

### v1.1.0（2026-12-26）
- 4 种扫描模式：被动低频 / 被动高频 / 主动低频 / 主动高频
- 自定义扫描时长（10-300 秒）
- 抓包完成后导出 .cap（原生另存为对话框）+ 字典破解
- deauth 常驻停止按钮
- 扫描结果累计合并（按 BSSID 去重）
- 修复主动扫描 NetworkManager 占用问题
- UPX 加壳

### v1.0.0（2026-12-26）
- 首次发布
- SSH 自动探测 + 手动输入
- 流式扫描（airodump-ng nohup 后台）
- Deauth / 抓握手包 / EvilTwin / Wifite2
- 独立日志窗口 + 导出 Blob 下载

---

## 常见问题

**Q: 扫不到任何 Wi-Fi？**
A: 检查网卡是否在监听模式（`iw dev` 看 type monitor）。被动扫描用低频段，主动扫描用 `iw scan`。

**Q: Deauth 显示"已发送 N 帧"但设备没掉线？**
A: 目标可能开启了 WPA3/PMF 防护，deauth 对 PMF 保护的网络无效。换个目标测试。

**Q: 朋友连不上 Kali？**
A: 确认 Kali IP 能 ping 通（Windows `ping 192.168.x.x`），SSH 服务已启动。程序会自动扫描所有虚拟网卡网段。

**Q: 主动扫描后网卡接口没了？**
A: 主动扫描会临时退出监听模式。扫描完成后自动恢复，如失败可在 Kali 终端手动 `sudo airmon-ng start wlan0`。

---

## 技术栈

- **GUI 框架**: pywebview（HTML/CSS/JS 前端 + Python 后端）
- **打包**: PyInstaller onefile + UPX 加壳
- **远端执行**: paramiko SSH
- **攻击工具**: aircrack-ng 套件（airodump-ng / aireplay-ng / airbase-ng）

---

## 许可证

MIT License - 详见 [LICENSE](LICENSE)

Copyright (c) 2026 阳小阳科技
