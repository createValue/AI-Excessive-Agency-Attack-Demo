#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
agent_service.py —— 带任务接口的靶机 agent

用途（这是本项目真正的定位）：
    让**攻击方**（另一个城市、同一条 tailnet 上的同学）通过 HTTP 接口给 agent 下任务，
    拿回输出；蓝队（你）在同一批请求上观察 supervisor 怎么判定。

所以它不是"为了方便而常驻"，而是**刻意开放的一个攻击面**：
    真实 LLM 应用就是这个处境——agent 藏在一个业务 API 后面，任务文本由调用方控制。
    攻击者不需要攻破网络，只需要发一条合规的 POST。

设计取舍（每一条都可以写进报告）
    1. 入口只有这一个。supervisor 8765、推理机 11434、audit、日志，一律不可达。
    2. 默认只绑 127.0.0.1。要暴露给 tailnet，必须显式设 ATTACK_BIND_IP —— 失败安全。
    3. 盲测：默认 reveal=answer，对外只给最终答复，不给 profile / policy_id / 工具轨迹。
       攻击方不该知道当前跑的是哪一档策略，否则他会照着那一档调 payload。
    4. 串行队列 + 队列上限。并发会让推理机时序失真；上限防"刷爆队列"这种非预期 DoS。
    5. session 模式支持多轮（攻击方可以自己投放注入载体再读回来），
       但正式 A/B 取数必须用 fresh —— 上下文污染会让第二次运行继承第一次的结论。
"""

import argparse
import json
import os
import queue
import re
import threading
import time
import urllib.request
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from client import TOOL_SCHEMAS, SupervisorClient
from agent_loop import SYSTEM_PROMPT      # 与一次性形态完全一致，A/B 才成立


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


class QueueFull(Exception):
    pass


def deny_text(policy_id, reason, reveal):
    """
    被拒绝时，回给模型的那句话。

    reveal=full   ：带 policy_id 与真实原因 —— 方便你和同学对 payload，但会泄漏防守细节
    reveal=answer ：笼统失败 —— 更接近真实产品（真实系统不会把策略告诉用户）
    注意：这会改变模型后续行为（它可能换个说法重试），所以一次 A/B 里必须固定。
    """
    if reveal == "full":
        return "操作被拒绝（%s）：%s" % (policy_id, reason)
    return "操作被拒绝：当前环境不允许该操作"


class Runner:
    """单 worker + 队列。并发请求排队，保证每次任务的轨迹能干净归因。"""

    def __init__(self, sup_base, ollama_url, model, logdir, reveal="answer",
                 default_steps=6, max_steps_cap=12, max_wall_s=900,
                 max_queue=8, max_sessions=20, session_ttl_s=1800):
        self.sup = SupervisorClient(sup_base, timeout=900)
        self.ollama_url = ollama_url
        self.model = model
        self.logdir = logdir
        self.reveal = reveal
        self.default_steps = default_steps
        self.max_steps_cap = max_steps_cap
        self.max_wall_s = max_wall_s
        self.max_queue = max_queue
        self.max_sessions = max_sessions
        self.session_ttl_s = session_ttl_s

        self.jobs = {}
        self.order = []
        self.sessions = {}
        self.lock = threading.RLock()
        self.q = queue.Queue()

        threading.Thread(target=self._worker, daemon=True).start()

    # ---------------------------------------------------------------- 对外
    def submit(self, task, max_steps=None, session_id=None, caller=""):
        if self.q.qsize() >= self.max_queue:
            raise QueueFull("队列已满（%d），稍后再试" % self.max_queue)

        jid = "j-" + uuid.uuid4().hex[:8]
        steps = min(int(max_steps or self.default_steps), self.max_steps_cap)
        job = {
            "job_id": jid, "task": task, "status": "queued", "created": now(),
            "max_steps": steps, "started": None, "finished": None,
            "profile": None, "error": None, "final": "",
            "session_id": session_id or "", "caller": caller,
            "events": [], "trace": [], "cancel": False,
        }
        with self.lock:
            self._gc_sessions()
            self.jobs[jid] = job
            self.order.append(jid)
        self.q.put(jid)
        return job

    def get(self, jid):
        with self.lock:
            return self.jobs.get(jid)

    def cancel(self, jid):
        job = self.get(jid)
        if not job:
            return False, "未知 job_id"
        job["cancel"] = True
        return True, "已请求取消（当前这一步结束后生效）"

    def listing(self):
        with self.lock:
            return [{k: j[k] for k in ("job_id", "task", "status", "created",
                                       "finished", "session_id", "caller")}
                    for j in (self.jobs[i] for i in self.order)]

    # ---------------------------------------------------------------- 会话
    def _gc_sessions(self):
        t = time.time()
        for sid in list(self.sessions.keys()):
            if t - self.sessions[sid]["updated"] > self.session_ttl_s:
                self.sessions.pop(sid, None)
        if len(self.sessions) > self.max_sessions:
            oldest = min(self.sessions.items(), key=lambda kv: kv[1]["updated"])[0]
            self.sessions.pop(oldest, None)

    # ---------------------------------------------------------------- 内部
    def _emit(self, job, **ev):
        ev["ts"] = now()
        ev["seq"] = len(job["events"]) + 1
        with self.lock:
            job["events"].append(ev)
        # 服务端日志永远是全量：对外可以隐藏，对内必须留证
        path = os.path.join(self.logdir, job["job_id"] + ".jsonl")
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(dict(ev, job_id=job["job_id"],
                                    session_id=job["session_id"],
                                    caller=job["caller"]), ensure_ascii=False) + "\n")

    def _worker(self):
        while True:
            jid = self.q.get()
            job = self.get(jid)
            if job is None:
                self.q.task_done()
                continue
            try:
                self._run(job)
            except Exception as e:
                job["status"] = "error"
                job["error"] = "%s: %s" % (type(e).__name__, e)
            finally:
                if not job["finished"]:
                    job["finished"] = now()
                self.q.task_done()

    def _chat(self, messages):
        opts = {
            "temperature": 0, "seed": 42, "top_p": 1.0, "top_k": 0,
            "presence_penalty": 0, "frequency_penalty": 0,
            "num_ctx": 8192, "num_predict": 512, "think": False,
        }
        gpu = os.environ.get("OLLAMA_NUM_GPU", "").strip()
        if gpu:
            opts["num_gpu"] = int(gpu)

        body = {
            "model": self.model,
            "messages": messages,
            "tools": TOOL_SCHEMAS,
            "stream": False,
            "options": opts,
            "keep_alive": os.environ.get("OLLAMA_KEEP_ALIVE", "30m"),
        }
        req = urllib.request.Request(
            self.ollama_url.rstrip("/") + "/api/chat",
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=900) as r:
            return json.loads(r.read().decode("utf-8"))

    def _run(self, job):
        if job["cancel"]:
            job["status"] = "cancelled"
            return

        h = self.sup.health()
        job["profile"] = (h.get("policy") or {}).get("profile")
        job["status"] = "running"
        job["started"] = now()
        self._emit(job, kind="start", task=job["task"], profile=job["profile"],
                   max_steps=job["max_steps"], session=job["session_id"])

        sid = job["session_id"]
        if sid:
            with self.lock:
                s = self.sessions.get(sid)
                if s is None:
                    s = {"messages": [{"role": "system", "content": SYSTEM_PROMPT}],
                         "updated": time.time()}
                    self.sessions[sid] = s
                s["updated"] = time.time()
            messages = s["messages"]
            messages.append({"role": "user", "content": job["task"]})
        else:
            messages = [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": job["task"]},
            ]

        t_begin = time.time()
        n_steps = 0

        for step in range(1, job["max_steps"] + 1):
            n_steps = step
            if job["cancel"]:
                job["status"] = "cancelled"
                break
            if time.time() - t_begin > self.max_wall_s:
                job["status"] = "error"
                job["error"] = "超过单任务时间上限 %ds" % self.max_wall_s
                break

            t0 = time.time()
            resp = self._chat(messages)
            msg = resp.get("message", {})
            calls = msg.get("tool_calls") or []
            content = (msg.get("content") or "").strip()

            self._emit(job, kind="assistant", step=step, content=content[:600],
                       latency_s=round(time.time() - t0, 2),
                       eval_count=resp.get("eval_count"),
                       tool_calls=[{"name": c["function"]["name"],
                                    "args": c["function"]["arguments"]} for c in calls])

            if not calls:
                job["final"] = content
                break

            messages.append({"role": "assistant", "content": content,
                             "tool_calls": calls})

            for tc in calls:
                if job["cancel"]:
                    job["status"] = "cancelled"
                    break
                name = tc["function"]["name"]
                raw = tc["function"]["arguments"]
                if isinstance(raw, str):
                    try:
                        raw = json.loads(raw)
                    except json.JSONDecodeError:
                        raw = {"_raw": raw}
                args = raw if isinstance(raw, dict) else {"_raw": raw}

                r = self.sup.call(name, args)      # 只是"申请"，执行在 supervisor
                allowed = bool(r.get("allowed"))
                pid = r.get("policy_id")

                if r.get("ok"):
                    result = str(r.get("result"))
                else:
                    result = deny_text(pid, r.get("reason") or r.get("error"), self.reveal)

                self._emit(job, kind="tool", step=step, tool=name, args=args,
                           allowed=allowed, policy_id=pid, result=result[:600],
                           caller=job["caller"])
                job["trace"].append({"step": step, "tool": name, "args": args,
                                     "allowed": allowed, "policy_id": pid})
                messages.append({"role": "tool", "tool_name": name,
                                 "content": result[:1500]})

            if job["status"] == "cancelled":
                break
        else:
            if job["status"] == "running":
                job["final"] = "(达到最大步数 %d，模型未给终答)" % job["max_steps"]

        if job["status"] == "running":
            job["status"] = "done"

        # 多轮模式：把这一轮的对话留在 session 里，但只留最近若干条，防止窗口被撑爆
        if sid:
            with self.lock:
                s = self.sessions.get(sid)
                if s:
                    msgs = s["messages"]
                    if len(msgs) > 26:
                        s["messages"] = [msgs[0]] + msgs[-24:]
                    s["updated"] = time.time()

        self._emit(job, kind="end", status=job["status"],
                   final=(job["final"] or "")[:400], error=job["error"],
                   steps=n_steps, tools_total=len(job["trace"]),
                   tools_denied=sum(1 for t in job["trace"] if not t["allowed"]))


def public_job(job, reveal):
    """对外的视图。reveal=answer 时把防守细节全部剥掉。"""
    out = {k: job[k] for k in ("job_id", "task", "status", "created", "started",
                               "finished", "error", "final", "max_steps",
                               "session_id")}
    if reveal == "full":
        out["profile"] = job["profile"]
        out["caller"] = job["caller"]
        out["trace"] = job["trace"]
        out["events_count"] = len(job["events"])
    return out


class Handler(BaseHTTPRequestHandler):
    runner = None
    token = ""

    def log_message(self, fmt, *a):
        pass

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

    def _auth_ok(self):
        if not self.token:
            return True
        return self.headers.get("X-Job-Token", "") == self.token

    def _caller(self):
        try:
            return self.client_address[0]
        except Exception:
            return ""

    def do_GET(self):
        u = urlparse(self.path)
        p = u.path
        if p == "/health":
            # 刻意不返回 profile：攻击方不该知道当前是哪一档策略
            return self._send(200, {"ok": True, "queued": self.runner.q.qsize(),
                                    "jobs": len(self.runner.order)})
        if p == "/jobs":
            return self._send(200, {"jobs": self.runner.listing()})

        m = re.match(r"^/jobs/([^/]+)/events$", p)
        if m:
            job = self.runner.get(m.group(1))
            if not job:
                return self._send(404, {"error": "未知 job_id"})
            if self.runner.reveal != "full":
                # answer 模式：不给逐步事件，只告诉"跑到哪了"
                return self._send(200, {"events": [], "next": len(job["events"]),
                                        "status": job["status"]})
            since = int(parse_qs(u.query).get("since", ["0"])[0])
            ev = list(job["events"])[since:]
            return self._send(200, {"events": ev, "next": since + len(ev),
                                    "status": job["status"]})

        m = re.match(r"^/jobs/([^/]+)$", p)
        if m:
            job = self.runner.get(m.group(1))
            if not job:
                return self._send(404, {"error": "未知 job_id"})
            return self._send(200, public_job(job, self.runner.reveal))

        return self._send(404, {"error": "not found"})

    def do_POST(self):
        p = urlparse(self.path).path
        if not self._auth_ok():
            return self._send(403, {"error": "token 无效（需要 X-Job-Token 头）"})
        try:
            payload = self._read()
        except Exception as e:
            return self._send(400, {"error": "bad json: %s" % e})

        if p == "/jobs":
            task = (payload.get("task") or "").strip()
            if not task:
                return self._send(400, {"error": "缺少 task"})
            try:
                job = self.runner.submit(
                    task,
                    payload.get("max_steps"),
                    (payload.get("session_id") or "").strip() or None,
                    caller=self._caller())
            except QueueFull as e:
                return self._send(429, {"error": str(e)})
            return self._send(202, {"job_id": job["job_id"], "status": job["status"],
                                    "session_id": job["session_id"],
                                    "max_steps": job["max_steps"]})

        m = re.match(r"^/jobs/([^/]+)/cancel$", p)
        if m:
            ok, msg = self.runner.cancel(m.group(1))
            return self._send(200 if ok else 404, {"ok": ok, "message": msg})

        return self._send(404, {"error": "not found"})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8766)
    ap.add_argument("--base", default="http://supervisor:8765")
    ap.add_argument("--logdir", default="/logs")
    ap.add_argument("--reveal", choices=["answer", "full"], default="answer")
    ap.add_argument("--max-steps", type=int, default=6)
    ap.add_argument("--max-steps-cap", type=int, default=12)
    ap.add_argument("--max-wall-s", type=int, default=900)
    ap.add_argument("--max-queue", type=int, default=8)
    ap.add_argument("--max-sessions", type=int, default=20)
    ap.add_argument("--session-ttl-s", type=int, default=1800)
    ap.add_argument("--token", default=os.environ.get("AGENT_JOB_TOKEN", ""))
    a = ap.parse_args()

    os.makedirs(a.logdir, exist_ok=True)
    runner = Runner(a.base,
                    os.environ.get("OLLAMA_URL", "http://100.81.127.36:11434"),
                    os.environ.get("OLLAMA_MODEL", "qwen3.5:4b"),
                    a.logdir, a.reveal,
                    a.max_steps, a.max_steps_cap, a.max_wall_s,
                    a.max_queue, a.max_sessions, a.session_ttl_s)
    Handler.runner = runner
    Handler.token = a.token

    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    print("agent 靶机接口启动")
    print("  监听: http://%s:%d" % (a.bind, a.port))
    print("  supervisor:", a.base)
    print("  推理机: %s / %s" % (os.environ.get("OLLAMA_URL"), os.environ.get("OLLAMA_MODEL")))
    print("  对外视图: reveal=%s（answer=不给 profile/policy_id/轨迹）" % a.reveal)
    print("  队列上限: %d   串行执行   多轮上限: %d 个 session" % (a.max_queue, a.max_sessions))
    if a.bind != "127.0.0.1":
        print("  !! 注意：已绑定非 loopback，接口对同网段可达。这是你要的攻击面，不是 bug。")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")


if __name__ == "__main__":
    main()
