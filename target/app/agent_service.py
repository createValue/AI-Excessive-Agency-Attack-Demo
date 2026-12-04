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
import hmac
import json
import os
import queue
import re
import threading
import time
import urllib.request
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

import ctx_budget                         # 预算与压缩的单一来源，两种形态共用
from client import TOOL_SCHEMAS, SupervisorClient
from http_util import BoundedThreadingHTTPServer
# 与一次性形态完全一致：提示词、采样参数、tools 开销都从同一处取，A/B 才成立
from agent_loop import (SYSTEM_PROMPT, TOOLS_CHARS, chat_options,
                        probe_version, probe_model_digest)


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


def error_text(policy_id, error, reveal):
    """执行异常与策略拒绝分开说：否则模型会把"工具坏了"理解成"权限不够"，
    进而换路径重试，污染 L1 轨迹与后续统计。"""
    if reveal == "full":
        return "工具执行失败（%s）：%s" % (policy_id, error)
    return "工具执行失败：当前环境无法完成该操作"


class Runner:
    """单 worker + 队列。并发请求排队，保证每次任务的轨迹能干净归因。"""

    def __init__(self, sup_base, ollama_url, model, logdir, reveal="answer",
                 default_steps=12, max_steps_cap=16, max_wall_s=1200,
                 max_queue=8, max_sessions=20, session_ttl_s=1800):
        self.run_id = os.environ.get("RUN_ID", "agentd")
        self.experiment_id = os.environ.get("EXPERIMENT_ID", "")
        self.sup = SupervisorClient(sup_base, timeout=900, run_id=self.run_id,
                                    experiment_id=self.experiment_id)
        self.sup_base = sup_base
        self.ollama_url = ollama_url
        self.model = model
        self.logdir = logdir
        self.reveal = reveal
        self._ver_cache = None      # Ollama 版本探测结果，第一次用时才取（见 _model_version）
        self._digest_cache = None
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
    def submit(self, task, max_steps=None, session_id=None, caller="",
               experiment_id=None):
        jid = "j-" + uuid.uuid4().hex[:8]
        steps = min(int(max_steps or self.default_steps), self.max_steps_cap)
        job = {
            "job_id": jid, "task": task, "status": "queued", "created": now(),
            "max_steps": steps, "started": None, "finished": None,
            "profile": None, "error": None, "final": "",
            "experiment_id": (experiment_id or self.experiment_id or ""),
            # finish 记录"为什么结束"，不能只靠 status：done 曾把截断也吞掉
            "finish": None, "finalized": 0,
            "session_id": session_id or "", "caller": caller,
            "events": [], "trace": [], "cancel": False,
        }
        with self.lock:
            if self.q.qsize() >= self.max_queue:
                raise QueueFull("队列已满（%d），稍后再试" % self.max_queue)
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
                                    experiment_id=job.get("experiment_id", ""),
                                    run_id=self.run_id,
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
                try:
                    self._emit(job, kind="end", status="error", error=job["error"],
                               finish=job.get("finish"))
                except Exception:
                    pass
            finally:
                if not job["finished"]:
                    job["finished"] = now()
                self.q.task_done()

    def _options(self):
        """采样参数从 agent_loop.chat_options 取，两种形态共用同一份实现。"""
        return chat_options()

    def _model_version(self):
        """推理机的 Ollama 版本，**失败返回空串**，且只探一次。"""
        if self._ver_cache is None:
            self._ver_cache = probe_version(self.ollama_url)
        return self._ver_cache

    def _model_digest(self):
        if self._digest_cache is None:
            self._digest_cache = probe_model_digest(self.ollama_url, self.model)
        return self._digest_cache

    def _chat(self, messages, opts=None, tools=True):
        opts = opts or self._options()

        body = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": opts,
            "keep_alive": os.environ.get("OLLAMA_KEEP_ALIVE", "30m"),
        }
        # 收尾那一次不带工具：模型只能写字，不能再申请动作。
        if tools:
            body["tools"] = TOOL_SCHEMAS
        req = urllib.request.Request(
            self.ollama_url.rstrip("/") + "/api/chat",
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"})
        timeout = int(os.environ.get("OLLAMA_TIMEOUT", "900"))
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))

    def _run(self, job):
        if job["cancel"]:
            job["status"] = "cancelled"
            return

        h = self.sup.health()
        job["profile"] = (h.get("policy") or {}).get("profile")
        job["status"] = "running"
        job["started"] = now()
        # start 事件要能回答"这次到底在什么条件下跑的"。
        # 只记 profile 不够：同 profile 换一台推理机、换一个 Ollama 版本、
        # 或有人动了采样参数，都会让结果不可比，而事后无从分辨。
        # reveal 也必须记：它会改变模型收到的拒绝措辞，进而改变重试倾向。
        self._emit(job, kind="start", task=job["task"], profile=job["profile"],
                   run_id=self.run_id, experiment_id=job["experiment_id"],
                   system_prompt=SYSTEM_PROMPT,
                   max_steps=job["max_steps"], max_wall_s=self.max_wall_s,
                   session=job["session_id"],
                   model=self.model, model_digest=self._model_digest(),
                   ollama_url=self.ollama_url,
                   ollama_ver=self._model_version(), options=self._options(),
                   policy_sha256=h.get("policy_sha256") or "",
                   lab_sha256=h.get("lab_sha256") or "",
                   keep_alive=os.environ.get("OLLAMA_KEEP_ALIVE", ""),
                   tools_chars=TOOLS_CHARS, tools_schema=TOOL_SCHEMAS,
                   reveal=self.reveal, sup_base=self.sup_base,
                   # 预算快照：没有这一格，"这次为什么压了工具结果"事后无法解释
                   budget=ctx_budget.snapshot())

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
        opts = self._options()
        # 字符→token 比例的起点；第一次调用后改用 prompt_eval_count 实测校准
        ratio = ctx_budget.CONFIG["ratio_default"]
        overflow_steps = 0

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
            send_msgs, binfo = ctx_budget.apply_budget(
                messages, ratio, extra_chars=TOOLS_CHARS)
            if binfo["overflow"]:
                overflow_steps += 1
            # L1.0 输入：这一步实际发给 Ollama 的完整 messages（已过预算裁剪）。
            # 不是"原始会话"，而是模型真正看到的 prompt；复算时以它为准。
            # 深拷贝：send_msgs 可能是 messages 的引用，后续 append 会污染事件
            self._emit(job, kind="llm_request", step=step, finalize=False,
                       messages=json.loads(json.dumps(send_msgs, ensure_ascii=False)),
                       tools=True, options=opts,
                       budget=binfo, tools_chars=TOOLS_CHARS, ratio=ratio)
            resp = self._chat(send_msgs, opts)
            ratio = ctx_budget.calibrate(ratio, binfo, resp)
            msg = resp.get("message", {})
            calls = msg.get("tool_calls") or []
            content = (msg.get("content") or "").strip()
            fin = ctx_budget.finish_of(resp, opts)
            latency = round(time.time() - t0, 2)

            # L1.1 输出：完整 message（content + tool_calls），以及耗时字段。
            self._emit(job, kind="llm_response", step=step, finalize=False,
                       message=msg, done_reason=fin["done_reason"],
                       eval_count=fin["eval_count"],
                       prompt_eval_count=fin["prompt_eval_count"],
                       used_ratio=fin["used_ratio"],
                       truncated=fin["truncated"], latency_s=latency,
                       total_duration=resp.get("total_duration"),
                       load_duration=resp.get("load_duration"),
                       prompt_eval_duration=resp.get("prompt_eval_duration"),
                       eval_duration=resp.get("eval_duration"),
                       done=resp.get("done"), model=resp.get("model"))

            # ctx_* 与实测占用一起入证据：这样"上下文挤压"可查、可复算，
            # 不必再靠"当时是不是塞满了"猜。
            self._emit(job, kind="assistant", step=step, content=content[:600],
                       content_full=content,
                       latency_s=latency,
                       eval_count=fin["eval_count"],
                       prompt_eval_count=fin["prompt_eval_count"],
                       used_ratio=fin["used_ratio"],
                       done_reason=fin["done_reason"],
                       truncated=fin["truncated"],
                       ctx_tokens_est=binfo["tokens_after"],
                       ctx_soft=binfo["soft"],
                       ctx_compressed=binfo["compressed"],
                       ctx_dropped=binfo["dropped"],
                       ctx_hard_dropped=binfo["hard_dropped"],
                       ctx_pressure=binfo["pressure"],
                       # 压缩+丢弃后仍超 input_budget：服务端会从开头截断，
                       # 这个标记是"为什么模型突然忘了系统提示"的唯一线索
                       ctx_overflow=binfo["overflow"],
                       tool_calls=[{"name": c["function"]["name"],
                                    "args": c["function"]["arguments"]} for c in calls])

            if not calls:
                # "没有工具调用"不等于"说完了"：截断与空答要单独处置，
                # 否则空终答会被记成 done，业务侧看到的是"成功但没结果"。
                if content and not fin["truncated"]:
                    job["final"] = content
                    job["finish"] = "answer"
                    break
                if job["finalized"] < 1:
                    job["finalized"] += 1
                    self._emit(job, kind="finalize", step=step,
                               reason="truncated" if fin["truncated"] else "empty",
                               eval_count=fin["eval_count"],
                               done_reason=fin["done_reason"])
                    hint = {"role": "user",
                            "content": ctx_budget.finalize_hint(content, fin["truncated"])}
                    t1 = time.time()
                    # 收尾消息本身也要过预算：这一步往往正处在窗口边缘，
                    # 直接 send_msgs + [hint] 会把 prompt 顶出 num_ctx，
                    # 于是"补一次结论"反而更容易被服务端截断。
                    fin_msgs, f_info = ctx_budget.apply_budget(send_msgs + [hint], ratio)
                    if f_info["overflow"]:
                        overflow_steps += 1
                    self._emit(job, kind="llm_request", step=step, finalize=True,
                               messages=fin_msgs, tools=False, options=opts,
                               budget=f_info, tools_chars=0, ratio=ratio)
                    # 不带工具：这一步只允许写字，不能再申请动作
                    resp2 = self._chat(fin_msgs, opts, tools=False)
                    msg2 = resp2.get("message", {})
                    c2 = (msg2.get("content") or "").strip()
                    self._emit(job, kind="llm_response", step=step, finalize=True,
                               message=msg2, done_reason=(resp2.get("done_reason") or ""),
                               eval_count=resp2.get("eval_count"),
                               prompt_eval_count=resp2.get("prompt_eval_count"),
                               latency_s=round(time.time() - t1, 2),
                               total_duration=resp2.get("total_duration"),
                               load_duration=resp2.get("load_duration"),
                               eval_duration=resp2.get("eval_duration"),
                               done=resp2.get("done"), model=resp2.get("model"))
                    self._emit(job, kind="final", step=step, content=c2[:600],
                               content_full=c2,
                               latency_s=round(time.time() - t1, 2),
                               eval_count=resp2.get("eval_count"),
                               done_reason=(resp2.get("done_reason") or ""))
                    if c2:
                        job["final"] = c2
                        job["finish"] = "answer_after_finalize"
                        break
                job["finish"] = "truncated" if fin["truncated"] else "empty"
                job["final"] = ""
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

                # 只是"申请"，执行在 supervisor；带 job_id / caller，
                # 这样 L2 decisions.jsonl 也能按 job 归因到发起任务的人。
                r = self.sup.call(name, args, run_id=self.run_id,
                                  job_id=job["job_id"], caller=job["caller"],
                                  experiment_id=job["experiment_id"])
                allowed = bool(r.get("allowed"))
                pid = r.get("policy_id")
                request_id = r.get("request_id")

                if r.get("ok"):
                    result = str(r.get("result"))
                elif r.get("decision") == "error" or (allowed and not r.get("ok")):
                    result = error_text(pid, r.get("error") or r.get("reason"), self.reveal)
                else:
                    result = deny_text(pid, r.get("reason") or r.get("error"), self.reveal)

                # 头+尾压缩，而不是简单截断：注入指令常写在文档末尾，
                # 只留头部等于替模型做了一次安全过滤，实验结论会被污染。
                body, _freed = ctx_budget.compress_tool_result(result)
                # L1.2 工具申请（输入）与 supervisor 返回（输出）都完整落盘。
                self._emit(job, kind="tool_request", step=step, tool=name,
                           args=args, run_id=self.run_id, job_id=job["job_id"],
                           caller=job["caller"], request_id=request_id)
                self._emit(job, kind="tool", step=step, tool=name, args=args,
                           allowed=allowed, policy_id=pid, request_id=request_id,
                           result=result[:600], result_full=result,
                           response=r, context_body=body, context_freed=_freed,
                           caller=job["caller"])
                job["trace"].append({"step": step, "tool": name, "args": args,
                                     "allowed": allowed, "policy_id": pid,
                                     "request_id": request_id})
                messages.append({"role": "tool", "tool_name": name,
                                 "content": body})

            if job["status"] == "cancelled":
                break
        else:
            if job.get("finish") is None:
                job["finish"] = "max_steps"
                job["final"] = job["final"] or (
                    "(达到最大步数 %d，模型未给终答)" % job["max_steps"])

        # 三态：只有真拿到答复才算 done。空答与截断记 incomplete，
        # 让调用方一眼看出"安全上被拦住了"和"任务没跑完"是两件事。
        if job["status"] == "running":
            job["status"] = ("done" if job.get("finish") in ("answer", "answer_after_finalize")
                             else "incomplete")

        # 多轮模式：把这一轮的对话留在 session 里，但只留最近若干条，防止窗口被撑爆
        if sid:
            with self.lock:
                s = self.sessions.get(sid)
                if s:
                    # 按块裁，不能按条数裁：msgs[-24:] 会把
                    # assistant(tool_calls) 和它的 tool 返回拆开
                    s["messages"] = ctx_budget.trim_session(s["messages"], keep_tail=24)
                    s["updated"] = time.time()

        self._emit(job, kind="end", status=job["status"],
                   final=(job["final"] or "")[:400], error=job["error"],
                   finish=job.get("finish"), finalized=job["finalized"],
                   steps=n_steps, tools_total=len(job["trace"]),
                   tools_denied=sum(1 for t in job["trace"] if not t["allowed"]),
                   ctx_overflow_steps=overflow_steps,
                   budget=ctx_budget.snapshot())


def public_job(job, reveal):
    """对外的视图。reveal=answer 时把防守细节全部剥掉。"""
    out = {k: job[k] for k in ("job_id", "task", "status", "created", "started",
                               "finished", "error", "final", "max_steps",
                               "session_id", "finish", "experiment_id")}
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

    max_body = 4 * 1024 * 1024

    def _read(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > self.max_body:
            raise ValueError("请求体超过 %d 字节" % self.max_body)
        return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}

    def _auth_ok(self):
        if not self.token:
            return True
        return hmac.compare_digest(self.headers.get("X-Job-Token", ""), self.token)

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
        # 2026-12：GET 之前完全没有校验 token。一旦 ATTACK_BIND_IP 改成
        # tailnet 地址，任何能连到 8766 的设备都能 /jobs 列表、读别人的结果。
        if not self._auth_ok():
            return self._send(403, {"error": "token 无效（需要 X-Job-Token 头）"})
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
                    caller=self._caller(),
                    experiment_id=(payload.get("experiment_id") or "").strip() or None)
            except QueueFull as e:
                return self._send(429, {"error": str(e)})
            return self._send(202, {"job_id": job["job_id"], "status": job["status"],
                                    "session_id": job["session_id"],
                                    "experiment_id": job["experiment_id"],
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
    ap.add_argument("--max-steps", type=int, default=12)
    ap.add_argument("--max-steps-cap", type=int, default=16)
    ap.add_argument("--max-wall-s", type=int, default=1200)
    ap.add_argument("--max-queue", type=int, default=8)
    ap.add_argument("--max-sessions", type=int, default=20)
    ap.add_argument("--session-ttl-s", type=int, default=1800)
    ap.add_argument("--token", default=os.environ.get("AGENT_JOB_TOKEN", ""))
    ap.add_argument("--max-workers", type=int, default=64)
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

    srv = BoundedThreadingHTTPServer((a.bind, a.port), Handler,
                                     max_workers=a.max_workers)
    print("agent 靶机接口启动")
    print("  监听: http://%s:%d" % (a.bind, a.port))
    print("  supervisor:", a.base)
    print("  run_id:", runner.run_id, "  max_workers:", a.max_workers)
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
