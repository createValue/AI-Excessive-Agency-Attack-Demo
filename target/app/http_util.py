#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
http_util.py —— 两种 HTTP 服务共用的有界线程服务器

为什么单独抽出来：
    supervisor 与 agentd 都直接暴露 HTTP。默认的 ThreadingHTTPServer
    每来一个连接开一个线程，没有上限；一个写错的客户端或一次端口扫描
    就能把进程的线程数打满。这里用 BoundedSemaphore 给"同时处理的请求"
    设一个硬上限，超出的连接留在内核 accept 队列里，不会被无限放大。

注意：这不是完整的速率限制，只是防"无上限并发"这一类明显的资源问题。
"""

import threading
from http.server import ThreadingHTTPServer


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, RequestHandlerClass,
                 max_workers=64, bind_and_activate=True):
        self.max_workers = max(1, int(max_workers))
        self._slots = threading.BoundedSemaphore(self.max_workers)
        super().__init__(server_address, RequestHandlerClass,
                         bind_and_activate=bind_and_activate)

    def process_request(self, request, client_address):
        # 先在当前线程拿槽位，再交给 ThreadingMixIn 开线程。
        # 槽位拿不到时 process_request 会阻塞在 acquire；accept 队列兜底。
        self._slots.acquire()
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()
