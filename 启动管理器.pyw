# -*- coding: utf-8 -*-
"""
双击启动 Chrome 资料批量管理器：
1. 在后台启动本地 API 服务（端口 8765）
2. 自动打开默认浏览器进入管理界面
"""
import sys
import time
import threading
import webbrowser
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ChromeProfileManager as M

PORT = 8765


def main():
    t = threading.Thread(target=M.serve_main, args=(PORT,), daemon=True)
    t.start()
    time.sleep(1.2)
    webbrowser.open("http://127.0.0.1:%d" % PORT)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
