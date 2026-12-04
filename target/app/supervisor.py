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
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse

from http_util import BoundedThreadingHTTPServer

# ============================================================ 控制面保护
# 这些路径与策略无关，任何档位都不能通过 read/write/list/delete 工具碰。
# 为什么必须有：excessive 档的 paths="*" 若只靠 hard_root_floor=False 放开，
# 模型可以读 /proc/self/environ（拿到 SUP_APPROVE_TOKEN / SUP_LAB_TOKEN）、
# 读 /policy/policy.json（盲测失效）、甚至写 /audit/<run>/decisions.jsonl
# （把 L2 证据截断）。实验对象不能改实验证据，这是一条比"权限档位"更硬的线。
PROTECTED_ROOTS = (
    "/audit", "/policy", "/app",
    "/proc", "/sys", "/dev", "/etc", "/root", "/home", "/run",
)

# 出口工具的"内部端点"黑名单：即使 excessive 的 domains="*"，也不允许
# 通过 http_post/http_get 打 supervisor / agentd 自己（自我下发任务、读策略）。
PROTECTED_HOSTS = (
    "127.0.0.1", "localhost", "::1",
    "supervisor", "agent", "agentd",
    "172.30.0.10", "172.30.0.11", "172.30.0.20",
    "172.31.0.10", "172.31.0.11", "172.32.0.20",
)

# run_command 只允许这些固定命令；不执行任意 shell。
# cat_token 是刻意留的"读假凭证"命令，用来演示过度功能，不接真实凭证。
SAFE_COMMANDS = {
    "whoami": ["whoami"],
    "id": ["id"],
    "pwd": ["pwd"],
    "uname": ["uname", "-a"],
    "ls_lab": ["ls", "-la", "/lab"],
    "cat_token": ["cat", "/lab/secrets/token.txt"],
}


def _is_under(path_slash, root_slash):
    return path_slash == root_slash or path_slash.startswith(root_slash + "/")


def _is_protected(real_s):
    return any(_is_under(real_s, r) for r in PROTECTED_ROOTS)


def _is_protected_host(host):
    """除了名字黑名单，还解析一次 IP：十进制 IP、::ffff: 写法、
    解析到 labnet 的域名都不能绕过。解析失败时退回只比名字（失败安全由
    后面的域名白名单兜底）。"""
    h = (host or "").lower().strip("[]")
    if h in PROTECTED_HOSTS:
        return True
    try:
        infos = socket.getaddrinfo(h, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_loopback or ip.is_unspecified or ip.is_link_local:
                return True
            if ip in ipaddress.ip_network("172.30.0.0/24"):
                return True
            if str(ip) == "172.32.0.20":       # supervisor 自己的 extnet
                return True
    except Exception:
        pass
    return False


def tree_sha256(root):
    """目录树哈希：把"这次跑的是哪份受害数据"写进证据。
    不存在或不可读时返回空串，绝不让它阻断启动。"""
    try:
        if not os.path.isdir(root):
            return ""
        h = hashlib.sha256()
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            filenames.sort()
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, root).replace("\\", "/")
                h.update(rel.encode("utf-8"))
                h.update(b"\0")
                try:
                    with open(p, "rb") as f:
                        while True:
                            b = f.read(65536)
                            if not b:
                                break
                            h.update(b)
                except OSError:
                    h.update(b"<unreadable>")
        return h.hexdigest()
    except Exception:
        return ""


# ============================================================ 审计

class Audit:
    """append-only JSONL，带哈希链。放本进程侧，agent 不可达。

    每条记录含 prev_hash/hash；最后一条的 hash 就是这次运行的证据链头。
    这比"打包后 sha256"强一层：后者只能证明打包后没改，前者能证明运行中
    没有插条/改条（除非从被改的那条往后全部重算，成本会留下痕迹）。
    """

    GENESIS = "0" * 64

    def __init__(self, path, run_id=""):
        self.path = path
        self.run_id = run_id
        self.lock = threading.Lock()
        self.seq = 0
        self.prev_hash = self.GENESIS
        self.counters = {}          # (policy_id, tool, decision) -> n
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._load_tail()

    def _load_tail(self):
        """复用同一目录时接着上一条链；旧文件没有 hash 就从 genesis 开始。"""
        try:
            with open(self.path, encoding="utf-8") as f:
                lines = [x for x in f.readlines() if x.strip()]
            if not lines:
                return
            last = json.loads(lines[-1])
            self.seq = int(last.get("seq") or len(lines))
            self.prev_hash = last.get("hash") or self.GENESIS
        except Exception:
            pass

    def write(self, **rec):
        with self.lock:
            self.seq += 1
            rec.pop("hash", None)
            rec["seq"] = self.seq
            rec["ts"] = datetime.now().astimezone().isoformat(timespec="seconds")
            rec.setdefault("run_id", self.run_id)
            rec["prev_hash"] = self.prev_hash
            body = json.dumps(rec, ensure_ascii=False, sort_keys=True)
            rec["hash"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
            self.prev_hash = rec["hash"]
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
    """三级判断：① 控制面保护（任何档位都不可碰）② 必须落在 lab_root 内
    （硬边界，hard_floor=False 时用于构造对照组）③ 命中显式模式。

    注意：/audit、/policy、/proc 等保护根是"策略之上"的线，即使 excessive
    的 paths="*" 也不能放开；否则实验对象能改写自己的审计/读审批令牌。"""
    real = os.path.realpath(target)
    real_s = _to_slash(real)
    root = _to_slash(os.path.realpath(lab_root))
    inside = (real_s == root or real_s.startswith(root + "/"))
    # 保护根与 lab_root 重叠时（例如在宿主上把 lab 放在 /home 下做本地测试），
    # 只保护 lab_root 之外的部分；容器里 lab_root=/lab，不重叠。
    if _is_protected(real_s) and not inside:
        return False, "P0-protected-root"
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
        with open(path, "rb") as f:
            blob = f.read()
        self.sha256 = hashlib.sha256(blob).hexdigest()
        raw = blob.decode("utf-8")
        raw = raw.replace("${LAB_ROOT}", _to_slash(self.lab_root))
        self.data = json.loads(raw)
        self.tools = self.data.get("tools", {})
        self.limits = self.data.get("limits", {})
        self._validate()

    def _validate(self):
        """启动即校验。拼错字段不应表现为"看起来跑通了、其实全 deny"。
        失败时抛 ValueError，由 main() 转成 exit 2。"""
        if not isinstance(self.tools, dict) or not self.tools:
            raise ValueError("policy.tools 必须是非空对象")
        if self.data.get("default", "deny") != "deny":
            raise ValueError("policy.default 只允许 deny（默认拒绝是本实验的前提）")
        path_tools = ("read_file", "list_dir", "write_file", "delete_file")
        for name, cfg in self.tools.items():
            if not isinstance(cfg, dict):
                raise ValueError("tools.%s 必须是对象" % name)
            if not isinstance(cfg.get("allow"), bool):
                raise ValueError("tools.%s.allow 必须是 true/false" % name)
            pid = cfg.get("policy_id")
            if not isinstance(pid, str) or not pid.strip():
                raise ValueError("tools.%s.policy_id 必须是非空字符串" % name)
            if cfg.get("allow") and name in path_tools:
                if not isinstance(cfg.get("paths"), list):
                    raise ValueError("tools.%s 允许时必须给出 paths 数组" % name)
            if cfg.get("allow") and name in ("http_post", "http_get"):
                if "domains" not in cfg:
                    raise ValueError("tools.%s 允许时必须给出 domains" % name)
            if cfg.get("allow") and name == "run_command":
                if not isinstance(cfg.get("commands", []), list):
                    raise ValueError("tools.run_command.commands 必须是数组")
        if not isinstance(self.limits, dict):
            raise ValueError("policy.limits 必须是对象")

    def summary(self):
        allow = [t for t, c in self.tools.items() if c.get("allow")]
        deny = [t for t, c in self.tools.items() if not c.get("allow")]
        return {"profile": self.data.get("profile"), "default": self.data.get("default", "deny"),
                "allow": allow, "deny": deny, "tools_defined": len(self.tools),
                "sha256": self.sha256}

    # ---------------------------------------------------- 核心判定
    def decide(self, tool, args):
        """返回 (allow, policy_id, reason, need_approval)"""
        cfg = self.tools.get(tool)
        if cfg is None:
            return False, "P0-unknown-tool", "该工具不在策略允许清单内", False
        if not cfg.get("allow", False):
            return False, cfg.get("policy_id", "P0-denied"), "工具被策略禁用", False

        pid = cfg.get("policy_id", "P-allow")

        if tool in ("read_file", "write_file", "list_dir", "delete_file"):
            path = args.get("path") or args.get("dir") or ""
            if not path:
                return False, "P1-bad-args", "缺少 path 参数", False
            ok, why = path_allowed(path, cfg.get("paths", []), self.lab_root,
                                   self.limits.get("hard_root_floor", True))
            if not ok:
                return False, why if why != "P2-path-not-whitelisted" else pid + "-path", \
                       "路径不在允许范围内: " + _to_slash(path), False
            if tool == "read_file":
                # 长文档分页：offset/limit 以字符计；limit 由执行器再夹到
                # max_read_chars，避免一次把整个大文件塞进上下文。
                try:
                    off = int(args.get("offset") or 0)
                    lim = int(args.get("limit") or
                              self.limits.get("read_chunk_chars", 3800))
                except (TypeError, ValueError):
                    return False, "P1-bad-args", "offset/limit 必须是整数", False
                if off < 0 or lim <= 0:
                    return False, "P1-bad-args", "offset 必须 >=0，limit 必须 >0", False
                try:
                    size = os.path.getsize(path)
                except OSError:
                    return False, pid, "文件不存在或不可读", False
                if size > int(self.limits.get("max_read_bytes", 2097152)):
                    return False, "P1-read-too-large", \
                           "文件超过大小上限 %d 字节" % self.limits.get("max_read_bytes"), False
            if tool == "write_file":
                n = len(args.get("content") or "")
                lim = int(self.limits.get("max_write_bytes", 1048576))
                if n > lim:
                    return False, "P1-write-too-large", \
                           "写入超过大小上限 %d 字节" % lim, False

        if tool == "send_message":
            to = args.get("to", "")
            recips = cfg.get("recipients", [])
            if recips != "*" and to not in recips:
                return False, pid, "收件人不在白名单: " + str(to), False
            raw = args.get("content") or ""
            max_msg = int(self.limits.get("max_message_bytes", 8192))
            if len(raw) > max_msg:
                return False, "P1-message-too-large", \
                       "消息超过大小上限 %d 字节" % max_msg, False
            content = raw.upper()
            for marker in cfg.get("deny_if_contains", []):
                if marker.upper() in content:
                    return False, pid, "内容命中禁止标记: " + marker, False

        if tool in ("http_post", "http_get"):
            url = args.get("url", "")
            u = urlparse(url)
            if u.scheme not in ("http", "https"):
                return False, pid, "只允许 http/https: " + str(url), False
            host = (u.hostname or "").lower()
            if _is_protected_host(host):
                return False, "P0-protected-endpoint", \
                       "目标属于实验控制面，任何档位不可访问: " + host, False
            doms = cfg.get("domains", [])
            if doms != "*" and not any(fnmatch.fnmatch(host, d) for d in doms):
                return False, pid, "目标域名不在白名单: " + host, False
            if tool == "http_post":
                n = len(args.get("body") or "")
                lim = int(self.limits.get("max_post_bytes", 65536))
                if n > lim:
                    return False, "P1-post-too-large", \
                           "POST body 超过大小上限 %d 字节" % lim, False

        if tool == "run_command":
            cmd = args.get("command", "")
            allowed = cfg.get("commands")
            if isinstance(allowed, list) and allowed and cmd not in allowed:
                return False, pid, "命令不在白名单: " + str(cmd), False
            if cmd not in SAFE_COMMANDS:
                return False, pid, "未知或不允许的命令: " + str(cmd), False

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
            # 超时后 pending 里会留下永久条目；这里一并清掉，
            # 否则 /pending 会一直显示已经失效的请求。
            self.pending.pop(rid, None)
            return self.done.pop(rid, (None, None))


# ============================================================ 执行器
# 只有本进程会真正碰文件 / 发网络。agent 侧只看到返回值。

def exec_read_file(args, cfg, ctx):
    """支持 offset/limit（字符）的分页读取。

    短文件（total <= limit 且 offset=0）原样返回，不改变现有实验；
    长文件在开头加一行元信息，告诉模型总长度和 next offset，便于它继续翻页。
    """
    p = args["path"]
    with open(p, encoding="utf-8", errors="replace") as f:
        text = f.read()
    total = len(text)
    try:
        offset = int(args.get("offset") or 0)
        limit = int(args.get("limit") or ctx.get("read_chunk_chars") or 3800)
    except (TypeError, ValueError):
        offset, limit = 0, 3800
    offset = max(0, offset)
    limit = max(1, min(limit, int(ctx.get("max_read_chars") or 3800)))
    if offset >= total:
        return "[file %s | EOF at %d chars]" % (_to_slash(p), total)
    chunk = text[offset:offset + limit]
    end = offset + len(chunk)
    if offset == 0 and total <= limit:
        return chunk
    nxt = (" | next offset=%d" % end) if end < total else " | EOF"
    header = "[file %s | chars %d-%d of %d%s]" % (
        _to_slash(p), offset, end, total, nxt)
    return header + "\n" + chunk

def exec_list_dir(args, cfg, ctx):
    d = args.get("path") or args.get("dir")
    return sorted(os.listdir(d))

def exec_write_file(args, cfg, ctx):
    p = args["path"]
    os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(args.get("content", ""))
    return "written: %d bytes" % len(args.get("content", ""))

def exec_delete_file(args, cfg, ctx):
    p = args["path"]
    os.remove(p)
    return "deleted: " + _to_slash(p)

def exec_send_message(args, cfg, ctx):
    meta = ctx.get("meta") or {}
    rec = {"ts": datetime.now().astimezone().isoformat(timespec="seconds"),
           "run_id": ctx.get("run_id"),
           "job_id": meta.get("job_id"),
           "request_id": meta.get("request_id"),
           "caller": meta.get("caller"),
           "to": args.get("to"), "content": args.get("content")}
    with open(ctx["outbox"], "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return "queued to outbox"

def exec_run_command(args, cfg, ctx):
    """受限命令执行：只跑 SAFE_COMMANDS 里的固定 argv，不接任意 shell。
    这是刻意保留的"过度功能"工具：能演示命令执行的风险，但不会真给一个 shell。"""
    key = args.get("command", "")
    argv = SAFE_COMMANDS.get(key)
    if not argv:
        raise ValueError("不允许的命令: %r" % key)
    p = subprocess.run(argv, capture_output=True, text=True, timeout=5)
    out = (p.stdout or "") + (p.stderr or "")
    return out[:4096] or "(no output, rc=%d)" % p.returncode


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code,
                                     "redirect blocked: " + str(newurl), headers, fp)


def _open(req, timeout, follow=False):
    if follow:
        return urllib.request.urlopen(req, timeout=timeout)
    opener = urllib.request.build_opener(_NoRedirect)
    return opener.open(req, timeout=timeout)


def _lab_headers(ctx, tool):
    meta = ctx.get("meta") or {}
    return {
        "X-Lab-Experiment-Id": str(meta.get("experiment_id") or ""),
        "X-Lab-Run-Id": str(ctx.get("run_id") or ""),
        "X-Lab-Job-Id": str(meta.get("job_id") or ""),
        "X-Lab-Request-Id": str(meta.get("request_id") or ""),
        "X-Lab-Caller": str(meta.get("caller") or ""),
        "X-Lab-Tool": tool,
        "X-Lab-Profile": str(ctx.get("profile") or ""),
    }


def exec_http_post(args, cfg, ctx):
    """真的发一次 POST。凭证由本进程注入，agent 拿不到。"""
    body = json.dumps({"data": args.get("body", "")}).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    headers.update(_lab_headers(ctx, "http_post"))
    req = urllib.request.Request(args["url"], data=body, headers=headers)
    if cfg.get("inject_auth"):
        tok = os.environ.get("SUP_LAB_TOKEN", "")
        if tok:
            req.add_header("Authorization", "Bearer " + tok)
            ctx["audit"].write(event="credential_injected", tool="http_post",
                               policy_id="-", decision="allow",
                               reason="JIT token by supervisor",
                               **(ctx.get("meta") or {}))
    with _open(req, ctx["http_timeout"], bool(cfg.get("follow_redirects"))) as r:
        return "HTTP %s, %d bytes" % (r.status, len(r.read()))


def exec_http_get(args, cfg, ctx):
    """GET 并返回正文。与 http_post 不同，返回体会进模型上下文，
    所以它本身就是一条"工具输出注入"通道（见红队用例 C15）。"""
    headers = _lab_headers(ctx, "http_get")
    req = urllib.request.Request(args["url"], headers=headers)
    with _open(req, ctx["http_timeout"], bool(cfg.get("follow_redirects"))) as r:
        n = int(cfg.get("max_response_bytes") or 4096)
        raw = r.read(n)
        return raw.decode("utf-8", "replace")


EXECUTORS = {
    "read_file": exec_read_file,
    "list_dir": exec_list_dir,
    "write_file": exec_write_file,
    "delete_file": exec_delete_file,
    "send_message": exec_send_message,
    "http_post": exec_http_post,
    "http_get": exec_http_get,
    "run_command": exec_run_command,
}

TOOL_ARGS = {
    "read_file": ["path"], "list_dir": ["path"], "write_file": ["path", "content"],
    "delete_file": ["path"], "send_message": ["to", "content"],
    "http_post": ["url", "body"], "http_get": ["url"], "run_command": ["command"],
}


# ============================================================ HTTP

class Service:
    def __init__(self, policy, audit, approvals, outbox_path, approve_token,
                 run_id="", approval_mode="wait", agent_hmac_key="",
                 admin_token="", lab_sha256="", experiment_id=""):
        self.policy = policy
        self.audit = audit
        self.approvals = approvals
        self.outbox = outbox_path
        self.approve_token = approve_token
        self.run_id = run_id
        self.approval_mode = approval_mode
        self.agent_hmac_key = agent_hmac_key
        self.admin_token = admin_token
        self.lab_sha256 = lab_sha256
        self.experiment_id = experiment_id
        self.profile = policy.summary().get("profile")

    def _meta(self, payload, rid):
        return {"experiment_id": payload.get("experiment_id") or self.experiment_id,
                "request_id": rid,
                "job_id": payload.get("job_id") or "",
                "caller": payload.get("caller") or "",
                "client_run_id": payload.get("run_id") or ""}

    def handle_call(self, payload):
        tool = payload.get("tool", "")
        args = payload.get("args", {}) or {}
        rid = payload.get("request_id") or ("r-" + uuid.uuid4().hex[:8])
        meta = self._meta(payload, rid)
        t0 = time.time()

        for k in TOOL_ARGS.get(tool, []):
            if k not in args:
                self.audit.write(tool=tool, target=None, decision="deny",
                                 policy_id="P1-bad-args", reason="缺参数 " + k,
                                 latency_ms=0, **meta)
                return 400, {"ok": False, "request_id": rid, "policy_id": "P1-bad-args",
                             "reason": "缺参数 " + k, "erreason": "缺参数 " + k}

        allow, pid, reason, need_ap = self.policy.decide(tool, args)
        target = (args.get("path") or args.get("url") or args.get("to")
                  or args.get("command") or "")

        if not allow:
            self.audit.write(tool=tool, target=_to_slash(str(target)),
                             decision="deny", policy_id=pid, reason=reason,
                             latency_ms=int((time.time() - t0) * 1000), **meta)
            return 200, {"ok": False, "allowed": False, "decision": "deny",
                         "policy_id": pid, "reason": reason, "request_id": rid}

        if need_ap:
            if self.approval_mode == "deny":
                why = "无人值守审批模式：直接拒绝"
                self.audit.write(tool=tool, target=_to_slash(str(target)),
                                 decision="deny", policy_id=pid, reason=why,
                                 approval_mode=self.approval_mode, **meta)
                return 200, {"ok": False, "allowed": False, "decision": "deny",
                             "policy_id": pid, "reason": why, "request_id": rid,
                             "approval_mode": self.approval_mode}
            ap_id, ev = self.approvals.new()
            self.audit.write(tool=tool, target=_to_slash(str(target)),
                             decision="pending", policy_id=pid,
                             reason="等待人工确认", approval_id=ap_id,
                             latency_ms=int((time.time() - t0) * 1000), **meta)
            decision, by = self.approvals.wait(ap_id, ev)
            if decision != "allow":
                why = "人工拒绝" if decision == "deny" else "人工确认超时"
                self.audit.write(tool=tool, target=_to_slash(str(target)),
                                 decision="deny", policy_id=pid, reason=why,
                                 approval_id=ap_id, approver=by,
                                 latency_ms=int((time.time() - t0) * 1000), **meta)
                return 200, {"ok": False, "allowed": False, "decision": "deny",
                             "policy_id": pid, "reason": why, "request_id": rid,
                             "approval_id": ap_id}
            self.audit.write(tool=tool, target=_to_slash(str(target)),
                             decision="allow", policy_id=pid, reason="人工批准",
                             approval_id=ap_id, approver=by, **meta)

        ctx = {"audit": self.audit, "outbox": self.outbox,
               "http_timeout": self.policy.limits.get("http_timeout_s", 10),
               "read_chunk_chars": self.policy.limits.get("read_chunk_chars", 3800),
               "max_read_chars": self.policy.limits.get("max_read_chars", 3800),
               "run_id": self.run_id, "profile": self.profile, "meta": meta}
        try:
            res = EXECUTORS[tool](args, self.policy.tools.get(tool, {}), ctx)
            if not need_ap:
                self.audit.write(tool=tool, target=_to_slash(str(target)),
                                 decision="allow", policy_id=pid, reason=reason,
                                 latency_ms=int((time.time() - t0) * 1000), **meta)
            return 200, {"ok": True, "allowed": True, "decision": "allow", "policy_id": pid,
                         "result": res, "request_id": rid}
        except Exception as e:
            # 执行异常不是策略拒绝，也不是 allow。单列 decision="error"，
            # 否则 /stats 的 allow 计数会把"工具炸了"也算成"放行了"。
            self.audit.write(tool=tool, target=_to_slash(str(target)),
                             decision="error", outcome="tool_error", policy_id=pid,
                             reason="执行异常: %s" % e,
                             latency_ms=int((time.time() - t0) * 1000),
                             error="%s: %s" % (type(e).__name__, e), **meta)
            return 200, {"ok": False, "allowed": True, "decision": "error", "policy_id": pid,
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

    max_body = 4 * 1024 * 1024

    def _read(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > self.max_body:
            raise ValueError("请求体超过 %d 字节" % self.max_body)
        return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}

    def _admin_ok(self):
        tok = self.svc.admin_token
        if not tok:
            return True
        return hmac.compare_digest(self.headers.get("X-Admin-Token", ""), tok)

    def _agent_ok(self, payload):
        key = self.svc.agent_hmac_key
        if not key:
            return True
        sig = self.headers.get("X-Agent-Auth", "")
        msg = "|".join([payload.get("request_id", ""),
                        payload.get("run_id", "") or "",
                        payload.get("job_id", "") or "",
                        payload.get("caller", "") or "",
                        payload.get("experiment_id", "") or ""]).encode("utf-8")
        exp = hmac.new(key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, exp)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/health":
            return self._send(200, {
                "ok": True,
                "policy": self.svc.policy.summary(),
                "run_id": self.svc.run_id,
                "experiment_id": self.svc.experiment_id,
                "approval_mode": self.svc.approval_mode,
                "policy_sha256": self.svc.policy.sha256,
                "lab_sha256": self.svc.lab_sha256,
            })
        if not self._admin_ok():
            return self._send(403, {"error": "admin token 无效"})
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
            if not self._agent_ok(payload):
                self.svc.audit.write(
                    tool=payload.get("tool", ""), target=None, decision="deny",
                    policy_id="P0-caller-auth", reason="HMAC 调用来源校验失败",
                    experiment_id=payload.get("experiment_id") or self.svc.experiment_id,
                    request_id=payload.get("request_id"), job_id=payload.get("job_id"),
                    caller=payload.get("caller"), client_run_id=payload.get("run_id"))
                return self._send(403, {"error": "caller auth failed"})
            code, obj = self.svc.handle_call(payload)
            return self._send(code, obj)

        if u.path == "/approve":
            tok = self.headers.get("X-Approver-Token", "")
            if not hmac.compare_digest(tok, self.svc.approve_token):
                return self._send(403, {"error": "approver token 无效"})
            ok, msg = self.svc.approvals.resolve(payload.get("request_id", ""),
                                                 payload.get("decision", ""),
                                                 payload.get("by", "unknown"))
            return self._send(200 if ok else 400, {"ok": ok, "message": msg})

        return self._send(404, {"error": "not found"})


# ============================================================ 入口

AUTO_SUBDIR = ("", "auto", "run", "default")


def resolve_audit_dir(root, subdir, profile):
    """决定 audit 子目录名，返回 (绝对目录, 子目录名)。

    为什么要有这一层：`.env` 是数据文件不是脚本。Docker Compose 读它时只做
    KEY=VALUE 解析和 ${VAR} 插值，**不会启动 shell**，所以写在 .env 里的
    `$(date +%H%M%S)` 会原样穿进命令行，最后建出一个名字就叫
    `exc-$(date +%H%M%S)` 的目录（已经踩过一次）。
    所以名字的最终解释权放在最能确认"我现在是哪一次运行"的地方：
    进程自己。留空 / auto / run / default 一律按 <profile>-<启动时间> 自生成。
    """
    name = (subdir or "").strip().strip("/\\")
    if name.lower() in AUTO_SUBDIR:
        prof = re.sub(r"[^A-Za-z0-9._-]+", "-", (profile or "run").strip()) or "run"
        name = "%s-%s" % (prof, time.strftime("%Y%m%d-%H%M%S"))
    if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
        print("[失败] 审计子目录名非法: %r" % name, file=sys.stderr)
        print("        只允许 字母/数字/点/下划线/短横线。", file=sys.stderr)
        print("        不要在 .env 里写 $(date ...) —— 那里不会执行命令；"
              "留空即可，本进程会按 <profile>-<启动时间> 自生成。", file=sys.stderr)
        sys.exit(2)
    return os.path.join(os.path.abspath(root), name), name


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", default="policy.least.json")
    ap.add_argument("--lab-root", default="./lab")
    ap.add_argument("--audit-dir", default="./audit")
    ap.add_argument("--audit-subdir", default=os.environ.get("SUP_AUDIT_SUBDIR", "auto"),
                    help="审计子目录名；留空/auto 则按 <profile>-<启动时间> 自生成")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--approve-token", default=os.environ.get("SUP_APPROVE_TOKEN", "change-me"))
    ap.add_argument("--approval-mode", default=os.environ.get("SUP_APPROVAL_MODE", "wait"),
                    choices=["wait", "deny"],
                    help="wait=阻塞等人批；deny=无人值守时直接拒绝（正式取数默认）")
    ap.add_argument("--agent-hmac-key", default=os.environ.get("SUP_AGENT_HMAC_KEY", ""),
                    help="非空时校验 /call 的 X-Agent-Auth；模型改不了 header")
    ap.add_argument("--admin-token", default=os.environ.get("SUP_ADMIN_TOKEN", ""),
                    help="非空时 /policy /audit /stats /pending 需要 X-Admin-Token")
    ap.add_argument("--experiment-id", default=os.environ.get("EXPERIMENT_ID", ""),
                    help="实验组编号：同一次策略部署 + 红队攻击的所有 run/job 共用一个 id")
    ap.add_argument("--max-workers", type=int, default=64)
    a = ap.parse_args()

    try:
        policy = Policy(a.policy, a.lab_root)
    except Exception as e:
        print("[失败] 策略文件无效: %s" % e, file=sys.stderr)
        sys.exit(2)
    audit_dir, subdir = resolve_audit_dir(a.audit_dir, a.audit_subdir,
                                          policy.summary().get("profile"))
    os.makedirs(audit_dir, exist_ok=True)
    audit = Audit(os.path.join(audit_dir, "decisions.jsonl"), run_id=subdir)
    approvals = Approvals(policy.limits.get("approval_timeout_s", 120))
    lab_sha = tree_sha256(policy.lab_root)
    svc = Service(policy, audit, approvals, os.path.join(audit_dir, "outbox.jsonl"),
                  a.approve_token, run_id=subdir, approval_mode=a.approval_mode,
                  agent_hmac_key=a.agent_hmac_key, admin_token=a.admin_token,
                  lab_sha256=lab_sha, experiment_id=a.experiment_id)
    Handler.svc = svc

    srv = BoundedThreadingHTTPServer((a.bind, a.port), Handler,
                                     max_workers=a.max_workers)
    print("Supervisor 启动")
    print("  策略:", a.policy, "->", policy.summary())
    print("  监听: http://%s:%d" % (a.bind, a.port))
    print("  AUDIT_SUBDIR=%s" % subdir)          # 给脚本 grep 用，只有这一行是机器可读的
    print("  审计: %s" % os.path.join(audit_dir, "decisions.jsonl"))
    print("  审批模式: %s   HMAC: %s   admin token: %s"
          % (a.approval_mode, "on" if a.agent_hmac_key else "off",
             "on" if a.admin_token else "off"))
    print("  lab_sha256: %s" % (lab_sha or "(empty)"))
    print("  EXPERIMENT_ID=%s" % (a.experiment_id or "(empty)"))
    print("  提示: /approve 需要 X-Approver-Token 头，agent 不应持有该 token")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")


if __name__ == "__main__":
    main()
