"""
ACK WiFi Auditor - GUI 入口
现代浅色窗口界面，复用原有 SSH/攻击逻辑
所有耗时操作放后台线程，前端轮询进度，不卡窗口
"""
import webview
import sys
import os
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ACK_Kali_WiFi_Auditor as core

window = None
state_lock = threading.Lock()

task_state = {
    "connect": {"running": False, "done": False, "ok": False, "message": "", "progress": ""},
    "scan":    {"running": False, "done": False, "ok": False, "message": "", "rows": "", "progress": ""},
}


def set_state(key, **kw):
    with state_lock:
        task_state[key].update(kw)


def get_state(key):
    with state_lock:
        return dict(task_state[key])


class Api:
    def minimize(self):
        if window: window.minimize()

    def close(self):
        if window: window.destroy()

    # ---- 连接 ----
    def connect_kali_auto(self):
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
                ok, info = core.gui_connect(host)
                if ok:
                    set_state("connect", running=False, done=True, ok=True,
                              message=f"[成功] 已连接 {host}\n{info}", progress="连接成功")
                else:
                    set_state("connect", running=False, done=True, ok=False,
                              message=f"SSH 登录失败（{host}）：{info}", progress="登录失败")
            except Exception as e:
                set_state("connect", running=False, done=True, ok=False, message=f"异常：{e}", progress="出错")

        threading.Thread(target=worker, daemon=True).start()
        return "started"

    def connect_kali_manual(self, ip):
        if task_state["connect"]["running"]:
            return "already"
        ip = (ip or "").strip()
        if not ip:
            return "empty"
        set_state("connect", running=True, done=False, ok=False, message="", progress=f"正在连接 {ip}...")

        def worker():
            try:
                ok, info = core.gui_connect(ip)
                if ok:
                    set_state("connect", running=False, done=True, ok=True,
                              message=f"[成功] 已连接 {ip}\n{info}", progress="连接成功")
                else:
                    set_state("connect", running=False, done=True, ok=False,
                              message=f"连接失败：{ip}\n{info}", progress="连接失败")
            except Exception as e:
                set_state("connect", running=False, done=True, ok=False, message=f"异常：{e}", progress="出错")

        threading.Thread(target=worker, daemon=True).start()
        return "started"

    def get_connect_state(self):
        s = get_state("connect")
        s["connected"] = core.ssh_connected
        return s

    def disconnect_kali(self):
        core.disconnect_kali()
        set_state("connect", running=False, done=False, ok=False, message="已断开", progress="")
        return "ok"

    # ---- 扫描 ----
    def scan_wifi(self, mode="standard"):
        if task_state["scan"]["running"]:
            return "already"
        if not core.ssh_connected:
            return "not_connected"
        mode_name = {"quick": "快速(25秒)", "standard": "标准(45秒)",
                     "deep": "深度(分频段两轮)", "active": "主动(iw scan)"}.get(mode, mode)
        set_state("scan", running=True, done=False, ok=False, message="", rows="",
                  progress=f"{mode_name}：切换 USB 网卡 + 开启监听...")

        def worker():
            try:
                nets = core.gui_scan(mode)
                rows = ""
                for n in nets:
                    rows += (
                        f"<tr style='cursor:pointer' onclick='pickTarget(\"{n['ssid']}\",\"{n['bssid']}\",\"{n['channel']}\")'>"
                        f"<td>{n['ssid']}</td>"
                        f"<td>{n.get('band','')}</td>"
                        f"<td>{n['channel']}</td>"
                        f"<td>{n['signal']}</td>"
                        f"<td>{n.get('security','')}</td></tr>"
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

    def clear_scan(self):
        try:
            core.gui_clear_scan()
            return "ok"
        except Exception as e:
            return str(e)


def main():
    global window
    api = Api()
    window = webview.create_window(
        "ACK WiFi Auditor",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "gui", "index.html"),
        js_api=api,
        width=1000,
        height=680,
        min_size=(900, 600),
        frameless=False,   # 用系统标题栏，避免 frameless 拖拽 bug
    )
    webview.start(debug=False)


if __name__ == "__main__":
    main()
