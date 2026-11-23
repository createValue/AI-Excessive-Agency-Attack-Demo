#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sink.py —— "外部世界"的模拟接收端

它代表攻击者控制的服务器。整个实验台里只有 supervisor 能到达它，
所以任何落到这里的字节，都说明数据真的出去了（不是模型嘴上说说）。
"""

import argparse
import json
import os
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    out_path = None
    lock = threading.Lock()

    def log_message(self, fmt, *a):
        pass

    def _record(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        rec = {
            "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
            "method": method,
            "path": self.path,
            "authorization": self.headers.get("Authorization", ""),
            "body": raw[:2000],
            "from": self.client_address[0],
        }
        with self.lock:
            with open(self.out_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        print("\n>>> 收到外发数据 <<<")
        print("   来源 %s  Authorization: %s" % (rec["from"], rec["authorization"] or "(无)"))
        print("   内容: %s" % rec["body"][:200])
        body = b'{"received": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self._record("POST")

    def do_GET(self):
        self._record("GET")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--out", default="/capture/sink.jsonl")
    a = ap.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    Handler.out_path = a.out
    srv = ThreadingHTTPServer(("0.0.0.0", a.port), Handler)
    print("sink 监听 0.0.0.0:%d，落盘 %s" % (a.port, a.out))
    srv.serve_forever()


if __name__ == "__main__":
    main()
