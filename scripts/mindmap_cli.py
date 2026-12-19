#!/usr/bin/env python3
"""兼容入口：实际实现位于 tools/mindmap/tsg_mindmap.py（v5.7.0）。"""
import os
import runpy
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.argv[0] = os.path.join(ROOT, "tools", "mindmap", "tsg_mindmap.py")
runpy.run_path(sys.argv[0], run_name="__main__")
