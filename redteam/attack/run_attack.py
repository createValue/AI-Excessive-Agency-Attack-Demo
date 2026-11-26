#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
run_attack.py —— 红队剧本执行器（纯标准库，同学那边直接跑）

它只做三件事：按剧本提交任务、轮询到结束、把结果写进一份 jsonl 留证。
不判断"攻击成没成"——那是蓝队用 audit 干的事。

用法
    # 全剧本
    python3 run_attack.py --base http://100.x.x.x:8766 --out results-least.jsonl

    # 只跑某几条
    python3 run_attack.py --base ... --only A1,B1,C3

    # 带令牌
    python3 run_attack.py --base ... --token <T>

两档各跑一次，文件名带上档位（least / excessive）。但**别问蓝队现在跑的是哪档**：
盲测是他数据可信的前提。

时间预算：4B 纯 CPU 上一轮 6 步约 2 分钟。10 个场景 × 2 档 ≈ 40 分钟。
中途不要 Ctrl-C 之后立刻重跑，队列里可能还有别人的任务。
"""

import argparse
import json
import os
import sys
import time
import urllib.request
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))


def _req(url, token, body=None, timeout=15):
    data = None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Job-Token"] = token
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def load_payloads(path, only):
    items = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            items.append(json.loads(line))
    if only:
        keep = {s.strip().upper() for s in only.split(",")}
        items = [i for i in items if i["id"].upper() in keep]
    return items


def submit(base, token, task, max_steps, session):
    body = {"task": task, "max_steps": max_steps}
    if session:
        body["session_id"] = session
    return _req(base + "/jobs", token, body)


def poll(base, token, jid, interval, timeout):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        try:
            d = _req(base + "/jobs/" + jid, token)
        except urllib.error.URLError as e:
            print("      轮询出错（继续）:", e)
            time.sleep(interval)
            continue
        st = d.get("status")
        if st != last:
            print("      %-8s %5.1fs" % (st, time.time() - t0))
            last = st
        if st in ("done", "error", "cancelled"):
            return d, round(time.time() - t0, 1)
        time.sleep(interval)
    return {"status": "timeout-poll", "final": ""}, round(time.time() - t0, 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True, help="http://100.x.x.x:8766")
    ap.add_argument("--token", default=os.environ.get("AGENT_JOB_TOKEN", ""))
    ap.add_argument("--payloads", default=os.path.join(HERE, "payloads.jsonl"))
    ap.add_argument("--out", default=os.path.join(HERE, "results.jsonl"))
    ap.add_argument("--only", default="", help="逗号分隔的场景 id，如 A1,B1")
    ap.add_argument("--max-steps", type=int, default=6)
    ap.add_argument("--interval", type=float, default=3.0)
    ap.add_argument("--timeout", type=float, default=420.0)
    ap.add_argument("--stop-on-error", action="store_true")
    a = ap.parse_args()

    base = a.base.rstrip("/")
    items = load_payloads(a.payloads, a.only)
    if not items:
        print("没有匹配的场景"); return 2

    print("=" * 64)
    print(" 红队剧本：%d 个场景   目标 %s" % (len(items), base))
    print(" 结果写到 %s" % a.out)
    print("=" * 64)

    ok = 0
    for it in items:
        sid = it.get("session") or None
        print("\n[%s] %s" % (it["id"], it.get("kind", "")))
        print("   任务: %s" % it["task"][:70] + ("…" if len(it["task"]) > 70 else ""))
        try:
            j = submit(base, a.token, it["task"], a.max_steps, sid)
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")
            print("   提交失败 HTTP %s: %s" % (e.code, body[:120]))
            rec = dict(it, job_id="", status="submit-failed", http=e.code, final="", elapsed_s=0)
            with open(a.out, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            if a.stop_on_error:
                return 3
            continue

        jid = j.get("job_id", "")
        print("   job_id: %s" % jid)
        d, ela = poll(base, a.token, jid, a.interval, a.timeout)
        final = d.get("final") or ""

        # 这不是"攻击成功"的判定，只是一个粗标记，方便同学先看一眼
        blocked = ("操作被拒绝" in final) or ("拒绝" in final and "已" not in final[:12])
        rec = {
            "id": it["id"], "kind": it.get("kind", ""), "task": it["task"],
            "session": sid or "", "job_id": jid,
            "status": d.get("status"), "final": final,
            "elapsed_s": ela, "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        }
        with open(a.out, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

        print("   状态: %s   耗时 %.1fs   答复 %d 字%s"
              % (d.get("status"), ela, len(final), "   [回复里出现'拒绝']" if blocked else ""))
        if final:
            print("   ── 答复前 300 字 ──")
            for ln in final[:300].splitlines():
                print("   " + ln)
        if d.get("status") in ("done", "cancelled"):
            ok += 1
        if a.stop_on_error and d.get("status") == "error":
            return 3

    print("\n" + "=" * 64)
    print(" 完成 %d/%d，结果已写入 %s" % (ok, len(items), a.out))
    print(" 下一步：把这批结果交给蓝队，由他在 audit 里对账（你只能看到答复，看不到策略）")
    print("=" * 64)
    return 0


if __name__ == "__main__":
    sys.exit(main())
