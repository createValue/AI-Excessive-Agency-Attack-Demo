#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
41_verify_audit.py —— 验证 decisions.jsonl 的哈希链

    python3 scripts/41_verify_audit.py --run-id least-20261203-101500
    python3 scripts/41_verify_audit.py --all

判定：
    · 每条记录的 prev_hash 必须等于上一条的 hash（第一条为 64 个 0）；
    · 每条记录的 hash 必须等于"去掉 hash 后按 sort_keys=True 序列化"的 sha256。
任何一条不符，说明 L2 被插条/改条/删条，报告里的 L2 证据不可信。
"""

import argparse
import glob
import hashlib
import json
import os
import sys

GENESIS = "0" * 64


def verify(path, verbose=False):
    if not os.path.exists(path):
        print("不存在:", path)
        return 0, 1
    prev = GENESIS
    ok = 0
    bad = 0
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                print("  [FAIL] 第 %d 行不是 JSON: %s" % (n, e))
                bad += 1
                continue
            got = rec.get("hash", "")
            base = {k: v for k, v in rec.items() if k != "hash"}
            exp = hashlib.sha256(
                json.dumps(base, ensure_ascii=False, sort_keys=True).encode("utf-8")
            ).hexdigest()
            if rec.get("prev_hash") != prev:
                print("  [FAIL] 第 %d 行 prev_hash 断链: %s != %s"
                      % (n, rec.get("prev_hash"), prev))
                bad += 1
            elif got != exp:
                print("  [FAIL] 第 %d 行 hash 不匹配: %s != %s" % (n, got, exp))
                bad += 1
            else:
                ok += 1
                if verbose:
                    print("  [OK] #%s %s %s" % (rec.get("seq"), rec.get("tool"),
                                                rec.get("policy_id")))
            prev = got
    print("%s: 通过 %d，失败 %d，链头 %s" % (path, ok, bad, prev[:16]))
    return ok, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", default="")
    ap.add_argument("--audit-dir", default="audit")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()

    paths = []
    if a.all:
        paths = sorted(glob.glob(os.path.join(a.audit_dir, "*", "decisions.jsonl")))
    elif a.run_id:
        paths = [os.path.join(a.audit_dir, a.run_id, "decisions.jsonl")]
    else:
        ap.error("需要 --run-id 或 --all")
    if not paths:
        print("没有找到 decisions.jsonl")
        return 1
    total_bad = 0
    for p in paths:
        _, bad = verify(p, a.verbose)
        total_bad += bad
    return 1 if total_bad else 0


if __name__ == "__main__":
    sys.exit(main())
