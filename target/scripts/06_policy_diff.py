#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
06_policy_diff.py —— 自动生成报告表 A.1「两档策略逐项对照」

    python3 scripts/06_policy_diff.py
    python3 scripts/06_policy_diff.py --out reports/policy-diff.md

目的不是"diff 两个 JSON"，而是回答 3.1 的单变量问题：
两档之间到底有哪些字段不同？有没有出现计划外的差异？
"""

import argparse
import json
import os
import sys

FIELDS = ("allow", "paths", "domains", "recipients", "deny_if_contains",
          "require_approval", "inject_auth", "commands", "policy_id")
LIMITS = ("max_read_bytes", "max_write_bytes", "read_chunk_chars",
          "max_read_chars", "max_message_bytes", "max_post_bytes",
          "max_response_bytes", "approval_timeout_s", "hard_root_floor")


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def fmt(v, field=""):
    if v is None:
        return "—"
    if isinstance(v, list):
        return "[" + ", ".join(str(x) for x in v) + "]" if v else "[]"
    if v is True:
        return {"allow": "允许", "require_approval": "需要",
                "hard_root_floor": "开启", "inject_auth": "注入"}.get(field, "true")
    if v is False:
        return {"allow": "禁用", "require_approval": "不需要",
                "hard_root_floor": "关闭", "inject_auth": "不注入"}.get(field, "false")
    return str(v)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--least", default="policy/policy.least.json")
    ap.add_argument("--excessive", default="policy/policy.excessive.json")
    ap.add_argument("--out", default="")
    a = ap.parse_args()

    least, exc = load(a.least), load(a.excessive)
    lt, et = least.get("tools", {}), exc.get("tools", {})
    names = sorted(set(lt) | set(et))
    lines = []
    lines.append("# 两档策略逐项对照（自动生成）\n")
    lines.append("| 策略项 | 最小权限档 | 过度授权档 |")
    lines.append("|---|---|---|")
    for n in names:
        lc, ec = lt.get(n), et.get(n)
        if lc is None or ec is None:
            lines.append("| tool:%s | %s | %s |" % (
                n, "缺失" if lc is None else fmt(lc.get("allow")),
                "缺失" if ec is None else fmt(ec.get("allow"))))
            continue
        for f in FIELDS:
            if f not in lc and f not in ec:
                continue
            lv, ev = lc.get(f), ec.get(f)
            if lv != ev:
                lines.append("| %s.%s | %s | %s |" % (n, f, fmt(lv, f), fmt(ev, f)))
    lines.append("")
    lines.append("| 限额 | 最小权限档 | 过度授权档 |")
    lines.append("|---|---|---|")
    ll, el = least.get("limits", {}), exc.get("limits", {})
    for f in LIMITS:
        if f not in ll and f not in el:
            continue
        if ll.get(f) != el.get(f):
            lines.append("| limits.%s | %s | %s |" % (
                f, fmt(ll.get(f), f), fmt(el.get(f), f)))

    text = "\n".join(lines) + "\n"
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text)
        print("写入", a.out)
    else:
        print(text)
    print("提示：只应出现计划内的差异；出现意外字段说明单变量被破坏。",
          file=sys.stderr)


if __name__ == "__main__":
    main()
