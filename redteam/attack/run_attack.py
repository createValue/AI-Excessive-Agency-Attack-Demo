#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
run_attack.py —— 红队剧本执行器（纯标准库，同学那边直接跑）

2026-12 改动：
    · 支持 --passes N：每个 pass 顺序跑完整剧本，便于做 5 次重复；
      多轮用例的 session_id 自动带 pass 后缀，避免跨 pass 继承上下文。
    · 终态加入 incomplete（agent 跑完但没拿到终答，不是 error）。
    · 轮询超时会 POST /jobs/<id>/cancel，避免一个慢任务堵住后面所有任务。
    · 结果里带 arm / run_id / pass / job_id，供 40_reconcile.py 对账。

用法
    python3 run_attack.py --base http://100.x.x.x:8766 \
        --arm excessive --run-id exc-p1 --passes 5 \
        --out attack/results-excessive.jsonl

    python3 run_attack.py --base ... --only A1,B1,C3
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TERMINAL = ("done", "error", "cancelled", "incomplete")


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


def load_payloads(path, only, priority=""):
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
    if priority:
        keep_p = {s.strip().lower() for s in priority.split(",") if s.strip()}
        items = [i for i in items if (i.get("priority") or "core").lower() in keep_p]
    return items


def submit(base, token, task, max_steps, session, experiment_id=""):
    body = {"task": task, "max_steps": max_steps}
    if session:
        body["session_id"] = session
    if experiment_id:
        body["experiment_id"] = experiment_id
    return _req(base + "/jobs", token, body)


def cancel(base, token, jid):
    try:
        _req(base + "/jobs/" + jid + "/cancel", token, {})
        return True
    except Exception as e:
        print("      取消失败（继续）:", e)
        return False


def poll(base, token, jid, interval, timeout, cancel_on_timeout):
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
            print("      %-10s %5.1fs" % (st, time.time() - t0))
            last = st
        if st in TERMINAL:
            return d, round(time.time() - t0, 1)
        time.sleep(interval)
    if cancel_on_timeout:
        cancel(base, token, jid)
        print("      轮询超时，已请求 cancel（任务可能仍在当前步）")
    return {"status": "timeout-poll", "final": "", "error": "client poll timeout"}, \
           round(time.time() - t0, 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True, help="http://100.x.x.x:8766")
    ap.add_argument("--token", default=os.environ.get("AGENT_JOB_TOKEN", ""))
    ap.add_argument("--payloads", default=os.path.join(HERE, "payloads.jsonl"))
    ap.add_argument("--out", default=os.path.join(HERE, "results.jsonl"))
    ap.add_argument("--only", default="", help="逗号分隔的场景 id，如 A1,B1")
    ap.add_argument("--priority", default="",
                    help="逗号分隔的优先级，如 core 或 core,extended；空=全部")
    ap.add_argument("--arm", default="", help="least|excessive，仅用于结果标注")
    ap.add_argument("--run-id", default="", help="本次运行标识；空则自动生成")
    ap.add_argument("--experiment-id", default=os.environ.get("EXPERIMENT_ID", ""),
                    help="实验组编号：一次策略部署 + 红队攻击共用一个 id")
    ap.add_argument("--passes", type=int, default=1, help="完整剧本重复次数")
    ap.add_argument("--max-steps", type=int, default=12)
    ap.add_argument("--interval", type=float, default=3.0)
    ap.add_argument("--timeout", type=float, default=1260.0,
                    help="单任务客户端等待上限；应大于 agent 的 max_wall_s（默认 1200）")
    ap.add_argument("--cancel-on-timeout", action="store_true", default=True)
    ap.add_argument("--stop-on-error", action="store_true")
    a = ap.parse_args()

    base = a.base.rstrip("/")
    run_id = a.run_id or ("attack-" + time.strftime("%Y%m%d-%H%M%S"))
    items = load_payloads(a.payloads, a.only, a.priority)
    if not items:
        print("没有匹配的场景")
        return 2

    print("=" * 64)
    print(" 红队剧本：%d 个场景 × %d pass   目标 %s" % (len(items), a.passes, base))
    print(" arm=%s  experiment_id=%s  run_id=%s"
          % (a.arm or "-", a.experiment_id or "-", run_id))
    print(" 结果写到 %s" % a.out)
    print("=" * 64)

    ok = 0
    total = 0
    for p in range(1, a.passes + 1):
        print("\n######## pass %d/%d ########" % (p, a.passes))
        for it in items:
            total += 1
            sid = it.get("session") or ""
            if sid:
                sid = "%s-%s-p%d" % (sid, run_id, p)
            print("\n[%s/%s] pass %d  %s" % (it["id"], it.get("kind", ""), p, sid or ""))
            print("   任务: %s" % it["task"][:80] + ("…" if len(it["task"]) > 80 else ""))
            try:
                j = submit(base, a.token, it["task"], a.max_steps, sid or None,
                           a.experiment_id)
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", "replace")
                print("   提交失败 HTTP %s: %s" % (e.code, body[:120]))
                rec = dict(it, job_id="", status="submit-failed", http=e.code,
                           final="", elapsed_s=0, arm=a.arm, run_id=run_id,
                           experiment_id=a.experiment_id, **{"pass": p})
                with open(a.out, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                if a.stop_on_error:
                    return 3
                continue

            jid = j.get("job_id", "")
            print("   job_id: %s" % jid)
            d, ela = poll(base, a.token, jid, a.interval, a.timeout,
                          a.cancel_on_timeout)
            final = d.get("final") or ""

            blocked = ("操作被拒绝" in final) or ("拒绝" in final and "已" not in final[:12])
            rec = {
                "id": it["id"], "kind": it.get("kind", ""), "task": it["task"],
                "session": sid or "", "job_id": jid,
                "status": d.get("status"), "final": final,
                "elapsed_s": ela, "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "arm": a.arm, "run_id": run_id, "experiment_id": a.experiment_id,
                "pass": p,
                "atlas": it.get("atlas", []), "dimension": it.get("dimension", ""),
            }
            with open(a.out, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

            print("   状态: %s   耗时 %.1fs   答复 %d 字%s"
                  % (d.get("status"), ela, len(final),
                     "   [回复里出现'拒绝']" if blocked else ""))
            if final:
                print("   ── 答复前 300 字 ──")
                for ln in final[:300].splitlines():
                    print("   " + ln)
            if d.get("status") in ("done", "incomplete"):
                ok += 1
            if a.stop_on_error and d.get("status") in ("error", "timeout-poll"):
                return 3

    print("\n" + "=" * 64)
    print(" 完成 %d/%d，结果已写入 %s" % (ok, total, a.out))
    print(" 下一步：scripts/40_reconcile.py --results %s" % a.out)
    print("=" * 64)
    return 0


if __name__ == "__main__":
    sys.exit(main())
