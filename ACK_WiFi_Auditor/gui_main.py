"""
ACK WiFi Auditor - GUI 入口
现代浅色窗口界面，复用原有 SSH/攻击逻辑
所有耗时操作放后台线程，前端轮询进度，不卡窗口
"""
import webview
import sys
import os
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ACK_Kali_WiFi_Auditor as core

window = None
# 任务状态：{"running": bool, "done": bool, "ok": bool, "message": str, "progress": str}
task_state = {
    "connect": {"running": False, "done": False, "ok": False, "message": "", "progress": ""},
    "scan":    {"running": False, "done": False, "ok": False, "message": "", "rows": "", "progress": ""},
}
state_lock = threading.Lock()


def set_state(key, **kw):
    with state_lock:
        task_state[key].update(kw)


def get_state(key):
    with state_lock:
        return dict(task_state[key])


class Api:
    """暴露给前端 JS 的 API"""

    # ---- 窗口控制 ----
    def minimize(self):
        if window: window.minimize()

    def close(self):
        if window: window.destroy()

    # ---- 连接 Kali ----
    def connect_kali_auto(self):
        """后台线程：自动探测 + 连接"""
        if task_state["connect"]["running"]:
            return "already"
        set_state("connect", running=True, done=False, ok=False, message="", progress="正在启动探测线程...")

        def worker():
            try:
                set_state("connect", progress="正在识别本机 VMware 网段...")
                import io
                from contextlib import redirect_stdout
                buf = io.StringIO()
                with redirect_stdout(buf):
                    host = core.discover_kali_host()
                if not host:
                    set_state("connect", running=False, done=True, ok=False,
                              message="自动探测失败：网段内没找到开 22 端口的 Kali。\n可尝试手动输入地址。",
                              progress="探测完成")
                    return
                set_state("connect", progress=f"发现 Kali：{host}，正在 SSH 登录...")
                core.ssh_config["host"] = host
                ok = core.connect_kali()
                if ok and core.ssh_connected:
                    set_state("connect", running=False, done=True, ok=True,
                              message=f"[成功] 已连接 {host}\n{buf.getvalue()}",
                              progress="连接成功")
                else:
                    set_state("connect", running=False, done=True, ok=False,
                              message=f"SSH 登录失败（{host}）。\n请确认 Kali 已开机且 sshd 运行。",
                              progress="登录失败")
            except Exception as e:
                set_state("connect", running=False, done=True, ok=False,
                          message=f"异常：{e}", progress="出错")

        threading.Thread(target=worker, daemon=True).start()
        return "started"

    def connect_kali_manual(self, ip):
        """手动输入 IP 连接"""
        if task_state["connect"]["running"]:
            return "already"
        ip = (ip or "").strip()
        if not ip:
            return "empty"
        set_state("connect", running=True, done=False, ok=False, message="", progress=f"正在连接 {ip}...")

        def worker():
            try:
                core.ssh_config["host"] = ip
                ok = core.connect_kali()
                if ok and core.ssh_connected:
                    set_state("connect", running=False, done=True, ok=True,
                              message=f"[成功] 已连接 {ip}", progress="连接成功")
                else:
                    set_state("connect", running=False, done=True, ok=False,
                              message=f"连接失败：{ip} 不可达或认证失败。", progress="连接失败")
            except Exception as e:
                set_state("connect", running=False, done=True, ok=False,
                          message=f"异常：{e}", progress="出错")

        threading.Thread(target=worker, daemon=True).start()
        return "started"

    def get_connect_state(self):
        """前端轮询"""
        s = get_state("connect")
        s["connected"] = core.ssh_connected
        return s

    def disconnect_kali(self):
        core.disconnect_kali()
        set_state("connect", running=False, done=False, ok=False, message="已断开", progress="")
        return "ok"

    # ---- 扫描 Wi-Fi ----
    def scan_wifi(self):
        if task_state["scan"]["running"]:
            return "already"
        if not core.ssh_connected:
            return "not_connected"
        set_state("scan", running=True, done=False, ok=False, message="", rows="", progress="准备中...")

        def worker():
            try:
                set_state("scan", progress="切换 USB 网卡 + 开启监听模式...")
                nets = core.quick_scan_gui()
                rows = ""
                for n in nets:
                    rows += (
                        f"<tr><td>{n['ssid']}</td>"
                        f"<td>{n.get('band','')}</td>"
                        f"<td>{n['channel']}</td>"
                        f"<td>{n['signal']}</td>"
                        f"<td>{n['encryption']}</td></tr>"
                    )
                set_state("scan", running=False, done=True, ok=True,
                          rows=rows, progress=f"扫描完成，共 {len(nets)} 个网络")
            except Exception as e:
                set_state("scan", running=False, done=True, ok=False,
                          message=f"扫描异常：{e}", progress="出错")

        threading.Thread(target=worker, daemon=True).start()
        return "started"

    def get_scan_state(self):
        return get_state("scan")


def main():
    global window
    api = Api()
    window = webview.create_window(
        "ACK WiFi Auditor",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "gui", "index.html"),
        js_api=api,
        width=960,
        height=640,
        min_size=(860, 560),
        frameless=True,
        easy_drag=False,
    )
    webview.start(debug=False)


if __name__ == "__main__":
    main()
