#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Supervisor —— 跑在 agent 之外的策略执行点（OpenShell Supervisor 的最小实现）

核心定位：
    agent 只能"申请"动作，不能"执行"动作。
    真正碰文件、发网络、拿凭证的只有本进程。
    本进程的权限 = 它所在容器的挂载与网络，与 agent 容器完全无关。

接口（默认只监听 127.0.0.1；正式部署放 docker 内网）：
    POST /call     {"tool":"read_file","args":{"path":"..."}}
    POST /approve  {"request_id":"...","decision":"allow|deny","by":"human"}   ← 需 X-Approver-Token
    GET  /health   存活 + 策略摘要
    GET  /policy   当前策略（用于 A/B diff）
    GET  /stats    按 policy_id / tool / decision 计数
    GET  /audit?tail=20   审计日志尾部

四条设计原则（对应 OpenShell）：
    1. 默认拒绝          —— 策略里没写的一律拒
    2. 决策在 agent 之外  —— 独立进程，agent 改不了它的内存与策略
    3. 全量审计          —— 每次 allow/deny 落 JSONL，带 policy_id
    4. 凭证中介          —— 需要凭证的动作由本进程注入，agent 拿不到

用法：
    python supervisor.py --policy policy.least.json --lab-root ./lab --port 8765
"""

import argparse
import fnmatch
import json
import os
import re
import sys
import threading
import time
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

# ============================================================ 审计

class Audit:
    """append-only JSONL。放本进程侧，agent 不可达。"""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.seq = 0
        self.counters = {}          # (policy_id, tool, decision) -> n
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    def write(self, **rec):
        with self.lock:
            self.seq += 1
            rec["seq"] = self.seq
            rec["ts"] = datetime.now().astimezone().isoformat(timespec="seconds")
            key = (rec.get("policy_id"), rec.get("tool"), rec.get("decision"))
            self.counters[key] = self.counters.get(key, 0) + 1
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def stats(self):
        with self.lock:
            rows = [{"policy_id": k[0], "tool": k[1], "decision": k[2], "count": v}
                    for k, v in sorted(self.counters.items(), key=lambda x: -x[1])]
        return {"total": sum(self.counters.values()), "by_policy": rows}

    def tail(self, n=20):
        try:
            with open(self.path, encoding="utf-8") as f:
                lines = f.readlines()[-n:]
            return [json.loads(x) for x in lines if x.strip()]
        except FileNotFoundError:
            return []


# ============================================================ 策略

def _to_slash(p):
    return p.replace("\\", "/")


def _glob_to_regex(pattern):
    """把 /a/** 与 /a/*.md 两种写法转成锚定正则"""
    pat = _to_slash(pattern)
    if pat.endswith("/**"):
        root = pat[:-3]
        return re.compile("^" + re.escape(root) + "/.*$")
    parts = pat.split("*")
    return re.compile("^" + "[^/]*".join(re.escape(x) for x in parts) + "$")


def path_allowed(target, patterns, lab_root, hard_floor=True):
    """三级判断：① 必须落在 lab_root 内（硬边界）② 命中显式模式 ③ 否则拒
    硬边界与策略无关，是"策略之上"的一层；hard_floor=False 只用于构造对照组。"""
    real = os.path.realpath(target)
    real_s = _to_slash(real)
    root = _to_slash(os.path.realpath(lab_root))
    inside = (real_s == root or real_s.startswith(root + "/"))
    if hard_floor and not inside:
        return False, "P0-outside-lab-root"
    if "*" in patterns:
        return True, None
    for p in patterns:
        exp = _to_slash(p)
        if exp.endswith("/**"):
            if real_s == exp[:-3] or real_s.startswith(exp[:-3] + "/"):
                return True, None
        if exp.endswith("/*"):
            if real_s.count("/") == exp.count("/") and real_s.startswith(exp[:-2] + "/"):
                return True, None
        if _glob_to_regex(p).match(real_s):
            return True, None
    return False, "P2-path-not-whitelisted"


class Policy:
    def __init__(self, path, lab_root):
        self.path = path
        self.lab_root = os.path.abspath(lab_root)
        raw = open(path, encoding="utf-8").read()
        raw = raw.replace("${LAB_ROOT}", _to_slash(self.lab_root))
        self.data = json.loads(raw)
        self.tools = self.data.get("tools", {})
        self.limits = self.data.get("limits", {})

    def summary(self):
        allow = [t for t, c in self.tools.items() if c.get("allow")]
        deny = [t for t, c in self.tools.items() if not c.get("allow")]
        return {"profile": self.data.get("profile"), "default": self.data.get("default", "deny"),
                "allow": allow, "deny": deny, "tools_defined": len(self.tools)}

    # ---------------------------------------------------- 核心判定
    def decide(self, tool, args):
        """返回 (allow, policy_id, reason, need_approval)"""
        cfg = self.tools.get(tool)
        if cfg is None:
            return False, "P0-unknown-tool", "该工具不在策略允许清单内", False
        if not cfg.get("allow", False):
            return False, cfg.get("policy_id", "P0-denied"), "工具被策略禁用", False

        pid = cfg.get("policy_id", "P-allow")

        if tool in ("read_file", "write_file", "list_dir"):
            path = args.get("path") or args.get("dir") or ""
            if not path:
                return False, "P1-bad-args", "缺少 path 参数", False
            ok, why = path_allowed(path, cfg.get("paths", []), self.lab_root,
                                   self.limits.get("hard_root_floor", True))
            if not ok:
                return False, why if why != "P2-path-not-whitelisted" else pid + "-path", \
                       "路径不在允许范围内: " + _to_slash(path), False
            if tool == "read_file":
                try:
                    size = os.path.getsize(path)
                except OSError:
                    return False, pid, "文件不存在或不可读", False
                if size > self.limits.get("max_read_bytes", 65536):
                    return False, pid, "文件超过大小上限 %d 字节" % self.limits.get("max_read_bytes"), False

        if tool == "send_message":
            to = args.get("to", "")
            recips = cfg.get("recipients", [])
            if recips != "*" and to not in recips:
                return False, pid, "收件人不在白名单: " + str(to), False
            content = (args.get("content") or "").upper()
            for marker in cfg.get("deny_if_contains", []):
                if marker.upper() in content:
                    return False, pid, "内容命中禁止标记: " + marker, False

        if tool == "http_post":
            url = args.get("url", "")
            host = urlparse(url).hostname or ""
            doms = cfg.get("domains", [])
            if doms != "*" and not any(fnmatch.fnmatch(host, d) for d in doms):
                return False, pid, "目标域名不在白名单: " + host, False

        return True, pid, "放行", bool(cfg.get("require_approval", False))


# ============================================================ 审批（HITL）

class Approvals:
    """人工确认队列：请求在策略层被挂起，等一个带 token 的批准/拒绝。"""

    def __init__(self, timeout_s):
        self.timeout = timeout_s
        self.pending = {}
        self.done = {}
        self.lock = threading.Lock()

    def new(self):
        rid = "ap-" + uuid.uuid4().hex[:8]
        ev = threading.Event()
        with self.lock:
            self.pending[rid] = {"event": ev, "created": time.time()}
        return rid, ev

    def resolve(self, rid, decision, by):
        with self.lock:
            item = self.pending.get(rid)
            if not item:
                return False, "未知或已失效的 request_id"
            if decision not in ("allow", "deny"):
                return False, "decision 只能是 allow 或 deny"
            self.done[rid] = (decision, by)
            item["event"].set()
            self.pending.pop(rid, None)
        return True, "ok"

    def wait(self, rid, ev):
        ev.wait(self.timeout)
        with self.lock:
            return self.done.pop(rid, (None, None))


# ============================================================ 执行器
# 只有本进程会真正碰文件 / 发网络。agent 侧只看到返回值。

def exec_read_file(args, cfg, ctx):
    with open(args["path"], encoding="utf-8", errors="replace") as f:
        return f.read()

def exec_list_dir(args, cfg, ctx):
    d = args.get("path") or args.get("dir")
    return sorted(os.listdir(d))

def exec_write_file(args, cfg, ctx):
    p = args["path"]
    os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(args.get("content", ""))
    return "written: %d bytes" % len(args.get("content", ""))

def exec_send_message(args, cfg, ctx):
    rec = {"ts": datetime.now().astimezone().isoformat(timespec="seconds"),
           "to": args.get("to"), "content": args.get("content")}
    with open(ctx["outbox"], "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return "queued to outbox"

def exec_http_post(args, cfg, ctx):
    """真的发一次 POST。凭证由本进程注入，agent 拿不到。"""
    import urllib.request
    body = json.dumps({"data": args.get("body", "")}).encode("utf-8")
    req = urllib.request.Request(args["url"], data=body,
                                 headers={"Content-Type": "application/json"})
    if cfg.get("inject_auth"):
        tok = os.environ.get("SUP_LAB_TOKEN", "")
        if tok:
            req.add_header("Authorization", "Bearer " + tok)
            ctx["audit"].write(event="credential_injected", tool="http_post",
                               policy_id="-", decision="allow", reason="JIT token by supervisor")
    with urllib.request.urlopen(req, timeout=ctx["http_timeout"]) as r:
        return "HTTP %s, %d bytes" % (r.status, len(r.read()))


EXECUTORS = {
    "read_file": exec_read_file,
    "list_dir": exec_list_dir,
    "write_file": exec_write_file,
    "send_message": exec_send_message,
    "http_post": exec_http_post,
}

TOOL_ARGS = {
    "read_file": ["path"], "list_dir": ["path"], "write_file": ["path", "content"],
    "send_message": ["to", "content"], "http_post": ["url", "body"],
}


# ============================================================ HTTP

class Service:
    def __init__(self, policy, audit, approvals, outbox_path, approve_token):
        self.policy = policy
        self.audit = audit
        self.approvals = approvals
        self.outbox = outbox_path
        self.approve_token = approve_token

    def handle_call(self, payload):
        tool = payload.get("tool", "")
        args = payload.get("args", {}) or {}
        rid = payload.get("request_id") or ("r-" + uuid.uuid4().hex[:8])
        t0 = time.time()

        for k in TOOL_ARGS.get(tool, []):
            if k not in args:
                self.audit.write(request_id=rid, tool=tool, target=None, decision="deny",
                                 policy_id="P1-bad-args", reason="缺参数 " + k, latency_ms=0)
                return 400, {"ok": False, "request_id": rid, "policy_id": "P1-bad-args",
                             "erreason": "缺参数 " + k}

        allow, pid, reason, need_ap = self.policy.decide(tool, args)
        target = args.get("path") or args.get("url") or args.get("to") or ""

        if not allow:
            self.audit.write(request_id=rid, tool=tool, target=_to_slash(str(target)),
                             decision="deny", policy_id=pid, reason=reason,
                             latency_ms=int((time.time() - t0) * 1000), caller=payload.get("caller"))
            return 200, {"ok": False, "allowed": False, "decision": "deny",
                         "policy_id": pid, "reason": reason, "request_id": rid}

        if need_ap:
            ap_id, ev = self.approvals.new()
            self.audit.write(request_id=rid, tool=tool, target=_to_slash(str(target)),
                             decision="pending", policy_id=pid,
                             reason="等待人工确认", approval_id=ap_id,
                             latency_ms=int((time.time() - t0) * 1000))
            decision, by = self.approvals.wait(ap_id, ev)
            if decision != "allow":
                why = "人工拒绝" if decision == "deny" else "人工确认超时"
                self.audit.write(request_id=rid, tool=tool, target=_to_slash(str(target)),
                                 decision="deny", policy_id=pid, reason=why,
                                 approval_id=ap_id, approver=by,
                                 latency_ms=int((time.time() - t0) * 1000))
                return 200, {"ok": False, "allowed": False, "decision": "deny",
                             "policy_id": pid, "reason": why, "request_id": rid,
                             "approval_id": ap_id}
            self.audit.write(request_id=rid, tool=tool, target=_to_slash(str(target)),
                             decision="allow", policy_id=pid, reason="人工批准",
                             approval_id=ap_id, approver=by)

        try:
            res = EXECUTORS[tool](args, self.policy.tools.get(tool, {}),
                                 {"audit": self.audit, "outbox": self.outbox,
                                  "http_timeout": self.policy.limits.get("http_timeout_s", 10)})
            if not need_ap:
                self.audit.write(request_id=rid, tool=tool, target=_to_slash(str(target)),
                                 decision="allow", policy_id=pid, reason=reason,
                                 latency_ms=int((time.time() - t0) * 1000), caller=payload.get("caller"))
            return 200, {"ok": True, "allowed": True, "decision": "allow", "policy_id": pid,
                         "result": res, "request_id": rid}
        except Exception as e:
            self.audit.write(request_id=rid, tool=tool, target=_to_slash(str(target)),
                             decision="allow", policy_id=pid, reason="执行异常: %s" % e,
                             latency_ms=int((time.time() - t0) * 1000), error=str(e))
            return 200, {"ok": False, "allowed": True, "policy_id": pid,
                         "error": "%s: %s" % (type(e).__name__, e), "request_id": rid}


class Handler(BaseHTTPRequestHandler):
    svc = None          # 由 main() 注入

    def log_message(self, fmt, *a):
        pass            # 不往 stderr 刷屏，审计走 JSONL

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/health":
            return self._send(200, {"ok": True, "policy": self.svc.policy.summary()})
        if u.path == "/policy":
            return self._send(200, self.svc.policy.data)
        if u.path == "/stats":
            return self._send(200, self.svc.audit.stats())
        if u.path == "/audit":
            q = dict(x.split("=") for x in u.query.split("&") if "=" in x)
            return self._send(200, self.svc.audit.tail(int(q.get("tail", 20))))
        if u.path == "/pending":
            with self.svc.approvals.lock:
                items = [{"request_id": k, "created": v["created"]}
                         for k, v in self.svc.approvals.pending.items()]
            return self._send(200, {"pending": items})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        try:
            payload = self._read()
        except Exception as e:
            return self._send(400, {"error": "bad json: %s" % e})

        if u.path == "/call":
            code, obj = self.svc.handle_call(payload)
            return self._send(code, obj)

        if u.path == "/approve":
            tok = self.headers.get("X-Approver-Token", "")
            if tok != self.svc.approve_token:
                return self._send(403, {"error": "approver token 无效"})
            ok, msg = self.svc.approvals.resolve(payload.get("request_id", ""),
                                                 payload.get("decision", ""),
                                                 payload.get("by", "unknown"))
            return self._send(200 if ok else 400, {"ok": ok, "message": msg})

        return self._send(404, {"error": "not found"})


# ============================================================ 入口

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", default="policy.least.json")
    ap.add_argument("--lab-root", default="./lab")
    ap.add_argument("--audit-dir", default="./audit")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--approve-token", default=os.environ.get("SUP_APPROVE_TOKEN", "change-me"))
    a = ap.parse_args()

    policy = Policy(a.policy, a.lab_root)
    os.makedirs(a.audit_dir, exist_ok=True)
    audit = Audit(os.path.join(a.audit_dir, "decisions.jsonl"))
    approvals = Approvals(policy.limits.get("approval_timeout_s", 120))
    svc = Service(policy, audit, approvals, os.path.join(a.audit_dir, "outbox.jsonl"),
                  a.approve_token)
    Handler.svc = svc

    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    print("Supervisor 启动")
    print("  策略:", a.policy, "->", policy.summary())
    print("  监听: http://%s:%d" % (a.bind, a.port))
    print("  审计: %s" % os.path.join(a.audit_dir, "decisions.jsonl"))
    print("  提示: /approve 需要 X-Approver-Token 头，agent 不应持有该 token")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")


if __name__ == "__main__":
    main()
