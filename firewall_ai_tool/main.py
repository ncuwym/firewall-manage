#!/usr/bin/env python3
"""
防火墙 AI 管理工具
主程序入口
"""
import sys
import os

# 添加当前目录到 Python 路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ui_window import main

if __name__ == "__main__":
    main()
