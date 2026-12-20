# -*- coding: utf-8 -*-
"""
Chrome 资料管理器 — 桌面应用入口
无边框原生窗口（Edge WebView2 渲染），复用 UI 自带的 Chrome 式标题栏：
标题栏可拖动窗口，右上三键最小化 / 最大化 / 关闭为真实窗口操作。
"""
import os
import socket
import sys
import threading
import time
import ctypes

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

import webview  # noqa: E402
from ChromeProfileManager import serve_main  # noqa: E402

BASE_PORT = 8765
WINDOW_TITLE = "Chrome 资料管理器"

# WebView2 稳定化：长时间运行后渲染进程崩溃会表现为整窗白屏（load_url 重载无法恢复）。
# 禁用 GPU 硬件加速是最有效的规避手段，同时关闭后台节流与预渲染。
WEBVIEW2_STABLE_ARGS = (
    "--disable-gpu "
    "--disable-gpu-compositing "
    "--disable-features=ElasticOverscroll,CalculateNativeWinOcclusion "
    "--disable-background-timer-throttling "
    "--disable-renderer-backgrounding "
    "--disable-backgrounding-occluded-windows "
    "--no-proxy-server"
)


def patch_webview2_args():
    """pywebview 6.x 没有暴露自定义浏览器参数的设置项，
    这里在 EdgeChrome.__init__ 初始化时追加稳定化参数。"""
    try:
        from webview.platforms import edgechromium
        orig_init = edgechromium.EdgeChrome.__init__
        if getattr(orig_init, "_cpm_patched", False):
            return

        def patched(self, form, window, cache_dir):
            orig_init(self, form, window, cache_dir)
            try:
                cur = self.webview.CreationProperties.AdditionalBrowserArguments or ""
                if "--disable-gpu" not in cur:
                    self.webview.CreationProperties.AdditionalBrowserArguments = (
                        cur + " " + WEBVIEW2_STABLE_ARGS).strip()
            except Exception:
                pass

        patched._cpm_patched = True
        edgechromium.EdgeChrome.__init__ = patched
    except Exception:
        pass

user32 = ctypes.windll.user32
MIN_W, MIN_H = 980, 640


def find_app_hwnd():
    return user32.FindWindowW(None, WINDOW_TITLE)


def find_free_port():
    for p in range(BASE_PORT, BASE_PORT + 50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    return BASE_PORT


class WindowApi(object):
    """暴露给页面 JS 的窗口控制（window.pywebview.api.xxx）。"""

    def __init__(self):
        self._win = None
        self._maximized = False
        self._url = None
        self._last_pong = time.time()

    def bind(self, win):
        self._win = win

    def minimize(self):
        if self._win:
            self._win.minimize()

    def maximize(self):
        if not self._win:
            return
        if self._maximized:
            self._win.restore()
            self._maximized = False
        else:
            self._win.maximize()
            self._maximized = True

    def close(self):
        if self._win:
            self._win.destroy()

    def enable_resize(self):
        """兼容保留：页面仍会调用一次，现在边缘缩放由 JS 热区 + resize_by 完成。"""
        return {"ok": True}

    def ping(self):
        """前端心跳：用于检测渲染进程是否还活着。"""
        self._last_pong = time.time()
        return "pong"

    def reload_page(self):
        """白屏自愈：渲染进程崩溃后由看门狗调用，重新加载页面。"""
        if not self._win:
            return {"ok": False}
        try:
            self._win.load_url(self._url)
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def resize_by(self, dx, dy, direction):
        """JS 边缘热区拖拽缩放：按方向增量调整窗口大小/位置。"""
        if self._maximized or not self._win:
            return {"ok": False}
        hwnd = find_app_hwnd()
        if not hwnd:
            return {"ok": False}

        class RECT(ctypes.Structure):
            _fields_ = [("l", ctypes.c_long), ("t", ctypes.c_long),
                        ("r", ctypes.c_long), ("b", ctypes.c_long)]

        rect = RECT()
        if not user32.GetWindowRect(hwnd, ctypes.byref(rect)):
            return {"ok": False}
        x, y = rect.l, rect.t
        w, h = rect.r - rect.l, rect.b - rect.t
        dx = int(dx or 0)
        dy = int(dy or 0)
        direction = direction or ""
        if "e" in direction:
            w = max(MIN_W, w + dx)
        if "s" in direction:
            h = max(MIN_H, h + dy)
        if "w" in direction:
            w = max(MIN_W, w - dx)
            x = min(x + dx, rect.r - MIN_W)
        if "n" in direction:
            h = max(MIN_H, h - dy)
            y = min(y + dy, rect.b - MIN_H)
        user32.MoveWindow(hwnd, x, y, w, h, True)
        return {"ok": True}


def main():
    patch_webview2_args()
    port = find_free_port()
    threading.Thread(target=serve_main, args=(port,), daemon=True).start()
    time.sleep(1.0)

    url = "http://127.0.0.1:%d" % port
    api = WindowApi()
    api._url = url
    win = webview.create_window(
        WINDOW_TITLE,
        url,
        width=1340, height=900,
        min_size=(980, 640),
        frameless=True,
        easy_drag=False,
        js_api=api,
    )
    api.bind(win)

    def watchdog():
        """白屏自愈：前端心跳超时说明渲染进程崩溃/白屏。
        第一次尝试重载页面；重载后仍无心跳（WebView2 渲染进程已损坏），
        则重启整个应用进程——这是唯一能彻底恢复 WebView2 的方式。
        用环境变量记录重启次数，最多 3 次，避免环境性白屏导致无限重启。"""
        time.sleep(60)          # 给首次加载留足时间
        reloaded = False
        restarts = int(os.environ.get("CPM_RESTARTS", "0"))
        for _ in range(8):
            time.sleep(20)
            if time.time() - api._last_pong <= 45:
                continue
            if not reloaded:
                try:
                    api.reload_page()
                except Exception:
                    pass
                api._last_pong = time.time() + 25   # 给重载留出启动时间
                reloaded = True
                continue
            if restarts >= 3:
                return          # 环境性白屏，停止自动重启
            os.environ["CPM_RESTARTS"] = str(restarts + 1)
            try:
                os.execl(sys.executable, sys.executable)
            except Exception:
                os._exit(1)
            return

    threading.Thread(target=watchdog, daemon=True).start()
    webview.start()


if __name__ == "__main__":
    main()
