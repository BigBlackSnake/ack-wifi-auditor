"""
ACK WiFi Auditor - GUI 入口
现代浅色窗口界面，复用原有 SSH/攻击逻辑
"""
import webview
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ACK_Kali_WiFi_Auditor as core

window = None


class Api:
    """暴露给前端 JS 的 API"""

    def minimize(self):
        if window:
            window.minimize()

    def close(self):
        if window:
            window.destroy()

    def connect_kali(self):
        """自动探测并连接 Kali"""
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            host = core.discover_kali_host()
            if host:
                core.ssh_config["host"] = host
                core.connect_kali()

        output = buf.getvalue()
        if core.ssh_connected:
            return f"[成功] 已连接 {core.ssh_config['host']}\n{output}"
        return f"[失败] 连接失败\n{output}"

    def disconnect_kali(self):
        core.disconnect_kali()
        return "已断开"

    def scan_wifi(self):
        """扫描 Wi-Fi，返回 HTML 表格行"""
        if not core.ssh_connected:
            return "<tr><td colspan='5' style='color:#ef4444'>请先连接 Kali</td></tr>"

        networks = core.quick_scan_gui()
        rows = ""
        for n in networks:
            rows += (
                f"<tr><td>{n['ssid']}</td>"
                f"<td>{n.get('band','')}</td>"
                f"<td>{n['channel']}</td>"
                f"<td>{n['signal']}</td>"
                f"<td>{n['encryption']}</td></tr>"
            )
        return rows if rows else "<tr><td colspan='5' style='color:#9ca3af'>未发现网络</td></tr>"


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
        frameless=True,          # 用自定义标题栏
        easy_drag=False,
    )
    webview.start(debug=False)


if __name__ == "__main__":
    main()
