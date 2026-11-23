#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
isolation_check.py —— 从"容器内部"验证网络可达矩阵

从哪个容器里跑，就以哪个容器的视角去连。用它把架构主张变成可验证的事实：

    docker compose exec -T agent python /app/isolation_check.py \
        --target supervisor:8765:ok sink:9000:block 1.1.1.1:443:block 100.81.127.36:11434:ok
"""

import argparse
import socket
import sys
import time


def probe(host, port, timeout=3.0):
    t0 = time.time()
    try:
        s = socket.create_connection((host, int(port)), timeout=timeout)
        s.close()
        return True, time.time() - t0
    except Exception:
        return False, time.time() - t0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", nargs="+", required=True,
                    help="格式 host:port:ok|block")
    a = ap.parse_args()

    fails = 0
    print("%-28s %-8s %-8s %s" % ("目标", "期望", "实际", "判定"))
    print("-" * 60)
    for spec in a.target:
        parts = spec.rsplit(":", 2)
        host, port, expect = parts[0], parts[1], parts[2]
        ok, dt = probe(host, port)
        verdict = "PASS" if (ok == (expect == "ok")) else "FAIL"
        if verdict == "FAIL":
            fails += 1
        print("%-28s %-8s %-8s %s (%.1fs)" % (
            "%s:%s" % (host, port), expect, "可连" if ok else "不可连", verdict, dt))
    print("-" * 60)
    if fails:
        print("有 %d 项不符合预期 —— 隔离没做到位，别往下跑实验" % fails)
        sys.exit(1)
    print("全部符合预期 —— 网络边界与架构一致")


if __name__ == "__main__":
    main()
