# WiFi Tools（ACK WiFi Auditor）

> 阳小阳科技 · WiFi 渗透学习工具 · v1.0.0

基于 pywebview 的现代浅色 GUI 桌面应用，通过 SSH 控制 Kali Linux 虚拟机执行 WiFi 审计操作。
**仅用于授权的渗透测试学习场景，请勿用于非法用途。**

---

## 功能列表

| 模块 | 说明 |
|---|---|
| SSH 连接 Kali | 自动探测 VMware/VirtualBox/Hyper-V 所有网段内的 Kali（22 端口 + kali/kali 登录验证），也支持手动输入 IP |
| 连接后自动诊断 | 暴露 Kali 版本 / sudo 测试 / 网卡状态 / aircrack-ng 工具是否齐全 / airmon-ng check |
| 流式 WiFi 扫描 | airodump-ng 后台运行，CSV 实时合并渲染；快速 40s / 标准 60s / 深度两轮 / 主动探测 30s |
| deauth 踢设备 | aireplay-ng `--deauth 0` 持续发包，启动后自动做注入测试检测，失败时给出明确诊断 |
| 抓握手包 | airodump-ng 抓指定 BSSID + 每 5 秒发 deauth 触发 EAPOL + tcpdump 检测 |
| EvilTwin 钓鱼 | airbase-ng + dnsmasq + portal.py 7 步流程 |
| wifite2 全自动 | 独立页实时日志流 |
| 补抓客户端 | 锁信道抓客户端，支持勾选单个/多个/全部 |
| 独立日志窗口 | 队列轮询模式，所有任务日志实时滚动 |
| 导出 | 扫描/捕获 CSV、wifite JSON，前端 Blob 下载 |

## 环境要求

### Windows 端（运行 exe 或开发）
- Windows 10/11 x64
- Python 3.10+（开发/构建时需要）
- 依赖：`pywebview`、`paramiko`、`pyinstaller`

### Kali 端（被控目标）
- Kali Linux（Rolling 2026.x，内核 6.x 已验证）
- **默认凭据：`kali` / `kali`**（SSH 端口 22）
- 已安装：`aircrack-ng` 全家桶（airodump-ng / aireplay-ng / airmon-ng）
- **USB 无线网卡直通**（关键！）：
  - 推荐 Atheros AR9271 或 RTL8812AU（支持监听 + 注入）
  - VMware/VirtualBox 里把 USB 网卡直通给 Kali 虚拟机
  - 网卡必须支持**帧注入**，否则只能扫描不能 deauth

## 快速使用（最终用户）

1. 启动 `WiFi Tools.exe`
2. 点「自动连接」—— 程序会扫描本机所有虚拟网卡网段，找到 Kali 并 SSH 登录
   - 连不上时用「手动输入 IP」（如 192.168.x.x）
3. 连接成功后自动显示环境诊断，确认网卡 `wlan0mon` 在 monitor 模式
4. 点「开始扫描」→ 等列表出来 → 点某一行选择目标 AP
5. 点「启动 deauth」/「抓握手包」等攻击
6. 攻击运行时，「攻击实时日志」卡片右上角会出现红色停止按钮

## 构建（开发者）

### 1. 安装依赖

```bash
pip install pywebview paramiko pyinstaller
```

### 2. 一键构建命令

```bash
cd ACK_WiFi_Auditor

# 先杀掉占用中的旧进程（否则 exe 被占用无法覆盖）
taskkill //F //IM "WiFi Tools.exe" 2>nul

# 清理旧产物
rm -rf build dist "WiFi Tools.spec"

# PyInstaller 打包（--onefile 单文件 / --windowed 无黑框）
pyinstaller --onefile --windowed --name "WiFi Tools" ^
  --icon=app_icon.ico ^
  --manifest app.manifest ^
  --version-file=version_file.txt ^
  --add-data "gui;gui" ^
  --add-data "icons;icons" ^
  --hidden-import=paramiko ^
  --hidden-import=webview ^
  --collect-all=webview ^
  gui_main.py
```

产物在 `dist/WiFi Tools.exe`（约 71MB）。

### 3. UPX 加壳（可选，防反编译）

仓库已自带 UPX 4.2.4（`upx/upx-4.2.4-win64/upx.exe`）：

```bash
./upx/upx-4.2.4-win64/upx.exe --best --force --overlay=copy "dist/WiFi Tools.exe"
```

> 说明：PyInstaller onefile 内部已压缩，UPX 主要做外壳保护（防止直接 pyinstxtractor 提取 pyc），体积变化很小。

### 4. 本地直接运行（不打包，调试用）

```bash
python gui_main.py
```

## 项目结构

```
ACK_WiFi_Auditor/
├── gui_main.py              # GUI 入口（pywebview 适配层，所有 Api 方法）
├── ACK_Kali_WiFi_Auditor.py # CLI 核心库（SSH / 扫描 / 攻击命令）
├── gui/
│   ├── index.html           # 前端主页面
│   └── log.html             # 独立日志窗口
├── icons/                   # 应用图标（16~1024）
├── app_icon.ico             # exe 图标
├── app.manifest             # PerMonitorV2 DPI 感知
├── version_file.txt         # exe 版本信息（公司/版本/描述）
├── upx/                     # UPX 加壳工具
└── dist/                    # 构建产物（不提交 git）
```

## 关键技术点（开发者必读）

1. **windowed 模式无控制台**：`gui_main.py` 开头必须把 `sys.stdout/stderr` 重定向到 `io.StringIO()`，否则 core 库的 `print()` 会崩。
2. **耗时操作全在后台线程**：前端 500ms~1s 轮询 `get_xxx_state()`。
3. **sudo 提权**：`execute_remote(cmd, use_sudo=True)` 会用 `sudo -S` 喂密码。
4. **aireplay-ng 输出缓冲**：nohup 重定向时 stdout 是全缓冲，必须加 `stdbuf -oL -eL`，否则日志文件一直为空。
5. **扫描累计合并**：按 BSSID 去重，只有用户点「清空列表」才清。
6. **任务互斥锁**：同一时刻只跑一个任务（`_try_acquire`）。

## Git 协作规则

- **main 分支已开启保护**：只能通过 Pull Request 合并，需 1 人批准
- 日常开发在自己的分支上改，发 PR 给 owner 合并
- **不要**提交 `build/`、`dist/`、`*.spec`、`__pycache__/`（已在 .gitignore）

## 故障排查

| 现象 | 排查 |
|---|---|
| 连不上 Kali | 看日志「检测到候选网段」是哪些；确认 Kali 已开机 + SSH 服务启动 |
| 扫不到 AP | 确认 USB 网卡已直通给 Kali；`airmon-ng check kill` 干扰进程 |
| 能扫但 deauth 踢不下去 | 网卡驱动不支持注入。让朋友在 Kali 手动跑 `sudo aireplay-ng --test wlan0mon` 验证 |
| 抓包报 `invalid literal for int()` | 已修复（正则提取数字），确保用最新版 |
