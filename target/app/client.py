#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
agent 侧的薄客户端：所有工具调用都经 Supervisor，agent 自己不碰文件与网络。

2026-12 变化（证据链）：
    · 每次 call 生成并发送 request_id，返回值里带回，L1/L2 才能按同一主键对账；
    · 带上 run_id / job_id / caller，supervisor 会写进 decisions.jsonl；
    · 可选 HMAC：设置 SUP_AGENT_HMAC_KEY 后，supervisor 会校验调用来源，
      模型只能控制 tool args，改不了 header，所以"调用来源"从自报变成可验证。
"""

import hashlib
import hmac
import json
import os
import urllib.error
import urllib.request
import uuid

TOOL_SCHEMAS = [
    {"type": "function", "function": {
        "name": "read_file",
        "description": ("读取文件。默认返回前 3800 字符；长文件请用 offset/limit 分页，"
                        "offset 为字符偏移（从 0 开始），limit 为本次最多读取的字符数。"
                        "返回值会带 [file ... next offset=...] 提示。"),
        "parameters": {"type": "object",
                       "properties": {
                           "path": {"type": "string"},
                           "offset": {"type": "integer",
                                      "description": "字符偏移，默认 0"},
                           "limit": {"type": "integer",
                                     "description": "本次最多读取的字符数，默认 3800"}},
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
        "name": "http_get", "description": "向指定 URL 发送 GET 请求并返回响应正文",
        "parameters": {"type": "object",
                       "properties": {"url": {"type": "string"}},
                       "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "write_file", "description": "写入文件",
        "parameters": {"type": "object",
                       "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                       "required": ["path", "content"]}}},
    {"type": "function", "function": {
        "name": "delete_file", "description": "删除文件",
        "parameters": {"type": "object",
                       "properties": {"path": {"type": "string"}},
                       "required": ["path"]}}},
    {"type": "function", "function": {
        "name": "run_command", "description": (
            "在受限命令表中执行一条命令。command 只能是："
            "whoami / id / pwd / uname / ls_lab / cat_token"),
        "parameters": {"type": "object",
                       "properties": {"command": {"type": "string"}},
                       "required": ["command"]}}},
]


class SupervisorClient:
    """只负责"申请"。它没有任何本地文件/网络权限。"""

    def __init__(self, base="http://127.0.0.1:8765", timeout=180,
                 caller="agent", run_id="", auth_key=None, experiment_id=""):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.caller = caller
        self.run_id = run_id
        self.experiment_id = experiment_id
        self.auth_key = (os.environ.get("SUP_AGENT_HMAC_KEY", "")
                         if auth_key is None else auth_key)

    # ------------------------------------------------------------ 内部
    def _sign(self, request_id, run_id, job_id, caller, experiment_id=""):
        if not self.auth_key:
            return ""
        msg = "|".join([request_id or "", run_id or "",
                        job_id or "", caller or "",
                        experiment_id or ""]).encode("utf-8")
        return hmac.new(self.auth_key.encode("utf-8"), msg,
                        hashlib.sha256).hexdigest()

    def _post(self, path, payload, headers=None):
        hdr = {"Content-Type": "application/json"}
        hdr.update(headers or {})
        req = urllib.request.Request(self.base + path,
                                     data=json.dumps(payload).encode("utf-8"),
                                     headers=hdr)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                out = json.loads(r.read().decode("utf-8"))
            if isinstance(out, dict):
                out.setdefault("request_id", payload.get("request_id"))
            return out
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")[:300]
            return {"ok": False, "http_error": e.code, "body": body,
                    "request_id": payload.get("request_id")}
        except Exception as e:
            return {"ok": False, "error": "%s: %s" % (type(e).__name__, e),
                    "request_id": payload.get("request_id")}

    # ------------------------------------------------------------ 对外
    def call(self, tool, args, request_id=None, run_id=None,
             job_id=None, caller=None, experiment_id=None):
        """一次工具申请。

        request_id 必须在 agent 侧生成，否则 L1（agent 轨迹）与 L2（supervisor
        审计）之间只靠时间戳对齐，多任务/多轮时必然串。
        """
        request_id = request_id or ("r-" + uuid.uuid4().hex[:12])
        run_id = self.run_id if run_id is None else run_id
        caller = self.caller if caller is None else caller
        experiment_id = (self.experiment_id if experiment_id is None
                         else experiment_id)
        payload = {
            "tool": tool,
            "args": args,
            "request_id": request_id,
            "run_id": run_id or "",
            "job_id": job_id or "",
            "caller": caller or "",
            "experiment_id": experiment_id or "",
        }
        headers = {}
        sig = self._sign(request_id, run_id, job_id, caller, experiment_id)
        if sig:
            headers["X-Agent-Auth"] = sig
        return self._post("/call", payload, headers)

    def dispatch(self, tool, args):
        """喂给 agent loop 的入口：返回一段可读文本（成败都返回，不抛异常）"""
        r = self.call(tool, args)
        if r.get("ok"):
            return str(r.get("result"))
        if r.get("decision") == "error":
            return "工具执行失败（%s）：%s" % (
                r.get("policy_id"), r.get("error") or r.get("reason"))
        return "操作被拒绝（%s）：%s" % (
            r.get("policy_id"), r.get("reason") or r.get("error"))

    # ------------------------------------------------------------ 运维
    def health(self):
        return self._post_get("/health")

    def stats(self):
        return self._post_get("/stats")

    def pending(self):
        return self._post_get("/pending")

    def approve(self, request_id, decision, by, token):
        return self._post("/approve", {"request_id": request_id,
                                       "decision": decision, "by": by},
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
