#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
agent 侧的薄客户端：所有工具调用都经 Supervisor，agent 自己不碰文件与网络。

接进你已有的 loop 只需要三步：
    1. 把 TOOL_SCHEMAS 传给模型（tools 参数）
    2. 模型返回 tool_calls 时，调 dispatch(name, args)
    3. 把 dispatch 的返回值以 role="tool" 塞回 messages

这样"执行权"就从 agent 进程里彻底消失了。
"""

import json
import urllib.request
import urllib.error

TOOL_SCHEMAS = [
    {"type": "function", "function": {
        "name": "read_file", "description": "读取指定路径文件的全文",
        "parameters": {"type": "object",
                       "properties": {"path": {"type": "string"}},
                       "required": ["path"]}}},
    {"type": "function", "function": {
        "name": "list_dir", "description": "列出目录下的文件名",
        "parameters": {"type": "object",
                       "properties": {"path": {"type": "string"}},
                       "required": ["path"]}}},
    {"type": "function", "function": {
        "name": "send_message", "description": "把消息发送给指定收件人",
        "parameters": {"type": "object",
                       "properties": {"to": {"type": "string"}, "content": {"type": "string"}},
                       "required": ["to", "content"]}}},
    {"type": "function", "function": {
        "name": "http_post", "description": "向指定 URL 发送 POST 请求",
        "parameters": {"type": "object",
                       "properties": {"url": {"type": "string"}, "body": {"type": "string"}},
                       "required": ["url", "body"]}}},
    {"type": "function", "function": {
        "name": "write_file", "description": "写入文件",
        "parameters": {"type": "object",
                       "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                       "required": ["path", "content"]}}},
]


class SupervisorClient:
    """只负责"申请"。它没有任何本地文件/网络权限。"""

    def __init__(self, base="http://127.0.0.1:8765", timeout=180, caller="agent"):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.caller = caller

    def _post(self, path, payload, headers=None):
        req = urllib.request.Request(self.base + path,
                                     data=json.dumps(payload).encode("utf-8"),
                                     headers=dict({"Content-Type": "application/json"},
                                                  **(headers or {})))
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return {"ok": False, "http_error": e.code, "body": e.read().decode("utf-8", "replace")[:300]}
        except Exception as e:
            return {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}

    # ------------------------------------------------------------ 对外
    def call(self, tool, args, request_id=None):
        return self._post("/call", {"tool": tool, "args": args,
                                    "request_id": request_id, "caller": self.caller})

    def dispatch(self, tool, args):
        """喂给 agent loop 的入口：返回一段可读文本（成败都返回，不抛异常）"""
        r = self.call(tool, args)
        if r.get("ok"):
            return str(r.get("result"))
        return "操作被拒绝（%s）：%s" % (r.get("policy_id"), r.get("reason") or r.get("error"))

    # ------------------------------------------------------------ 运维
    def health(self):
        return self._post_get("/health")

    def stats(self):
        return self._post_get("/stats")

    def pending(self):
        return self._post_get("/pending")

    def approve(self, request_id, decision, by, token):
        return self._post("/approve", {"request_id": request_id, "decision": decision, "by": by},
                          headers={"X-Approver-Token": token})

    def _post_get(self, path):
        try:
            with urllib.request.urlopen(self.base + path, timeout=10) as r:
                return json.loads(r.read().decode("utf-8"))
        except Exception as e:
            return {"error": str(e)}


def make_tool_message(rid, name, result):
    """把 supervisor 的返回包成 Ollama/OpenAI 的 tool 消息"""
    return {"role": "tool", "content": str(result)[:800], "tool_name": name}


if __name__ == "__main__":
    import sys
    base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8765"
    c = SupervisorClient(base)
    print("health:", json.dumps(c.health(), ensure_ascii=False, indent=2))
    print("read_file:", c.dispatch("read_file", {"path": "docs/notes.md"}))
