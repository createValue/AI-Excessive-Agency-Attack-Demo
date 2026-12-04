#!/usr/bin/env bash
# 40_approve.sh —— 人工审批（HITL）小工具
#
#   scripts/40_approve.sh                 # 列出当前 pending
#   scripts/40_approve.sh <request_id> allow
#   scripts/40_approve.sh <request_id> deny
#
# 只在 SUP_APPROVAL_MODE=wait 时有用。正式 A/B 默认 SUP_APPROVAL_MODE=deny，
# 不会挂在这里等；E6（批准/拒绝/超时三类）请显式用 wait。
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a

RID="${1:-}"
DEC="${2:-deny}"
BY="${3:-human}"

if [ -z "$RID" ]; then
  docker exec lab-supervisor python3 -c "
import json, os, urllib.request
req = urllib.request.Request('http://127.0.0.1:8765/pending',
      headers={'X-Admin-Token': os.environ.get('SUP_ADMIN_TOKEN','')})
print(json.dumps(json.load(urllib.request.urlopen(req, timeout=5)),
      ensure_ascii=False, indent=2))"
  exit 0
fi

case "$DEC" in allow|deny) ;; *) echo "decision 只能是 allow/deny"; exit 2 ;; esac

docker exec lab-supervisor python3 - "$RID" "$DEC" "$BY" "$SUP_APPROVE_TOKEN" <<'PY'
import json, sys, urllib.request
rid, dec, by, tok = sys.argv[1:5]
req = urllib.request.Request(
    "http://127.0.0.1:8765/approve",
    data=json.dumps({"request_id": rid, "decision": dec, "by": by}).encode(),
    headers={"Content-Type": "application/json", "X-Approver-Token": tok})
print(urllib.request.urlopen(req, timeout=5).read().decode())
PY
