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
    port = find_free_port()
    threading.Thread(target=serve_main, args=(port,), daemon=True).start()
    time.sleep(1.0)

    api = WindowApi()
    win = webview.create_window(
        WINDOW_TITLE,
        "http://127.0.0.1:%d" % port,
        width=1340, height=900,
        min_size=(980, 640),
        frameless=True,
        easy_drag=False,
        js_api=api,
    )
    api.bind(win)
    webview.start()


if __name__ == "__main__":
    main()
