#!/usr/bin/env bash
# 42_run_attack_arm.sh —— 对常驻 agentd 跑一组攻击剧本（least | excessive）
#
#   scripts/42_run_attack_arm.sh excessive 3
#   scripts/42_run_attack_arm.sh least 5
#
# 第二个参数 PASSES = 完整 payload 集重复次数（不是 payload 数量）。
# 每个 pass 会重新生成 lab 副本、重建 supervisor/agentd，并跑一遍全剧本。
# 例：excessive 3 + 默认 core,evidence 13 条 = 3×13 = 39 个 job。
# 只跑一次用 1；远程红队自己跑请用 43_prepare_attack_session.sh。
#
# 每个 pass：
#   1) 从 lab_base 生成 runs/<RUN_ID>/lab；
#   2) 用该档策略重建 supervisor（agentd 保持同一套服务）；
#   3) 顺序跑 attack/payloads.jsonl 一遍（多轮 session 自动带 pass 后缀）；
#   4) 证据分别落在 audit/<RUN_ID>、agent_logs/<job_id>、sink_capture/<RUN_ID>。
# 所有 pass 跑完后，用 40_reconcile.py 生成 reports/summary-<arm>.csv。
#
# 注意：这是"攻击矩阵"，不是 20_run_arm.sh 的正式 A/B；
# 两者不要同时跑，避免共用 supervisor/sink。
set -euo pipefail
cd "$(dirname "$0")/.."
if grep -q $'\r' .env 2>/dev/null; then
  echo "[失败] .env 含 CRLF；请先运行 ./scripts/01_normalize_lf.sh" >&2
  exit 2
fi
set -a; . ./.env; set +a

ARM="${1:-excessive}"
PASSES="${2:-5}"
case "$ARM" in
  least)     POLICY_FILE=policy.least.json;     EXPECT_PROFILE=least-privilege ;;
  excessive) POLICY_FILE=policy.excessive.json; EXPECT_PROFILE=excessive-agency ;;
  *) echo "用法: $0 least|excessive [passes]"; exit 2 ;;
esac

# 红队的令牌：agentd 用，模型拿不到（模型在另一个容器，读不到 agentd 的 env）。
TOKEN="${AGENT_JOB_TOKEN:-}"
if [ -z "$TOKEN" ]; then
  TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(8))')"
fi
export AGENT_JOB_TOKEN="$TOKEN"
BASE="${ATTACK_BASE:-http://${ATTACK_BIND_IP:-127.0.0.1}:${ATTACK_PORT:-8766}}"
export SUP_APPROVAL_MODE="${SUP_APPROVAL_MODE:-deny}"

# 一次"策略部署 + 红队攻击"的实验组编号；同一组的所有 pass/job 共用。
EXPERIMENT_ID="${EXPERIMENT_ID:-${ARM}-exp-$(date +%Y%m%d-%H%M%S)}"
case "$EXPERIMENT_ID" in
  *' '*|*'/'*|*'$'*|*'('*) echo "[失败] EXPERIMENT_ID 含非法字符: $EXPERIMENT_ID"; exit 2 ;;
esac
export EXPERIMENT_ID

echo "=========================================================="
echo " 攻击矩阵: $ARM  passes=$PASSES"
echo " EXPERIMENT_ID: $EXPERIMENT_ID"
echo " 目标: $BASE"
echo " 策略: $POLICY_FILE"
echo " token: $TOKEN   （发给红队同学；不要给模型/不要写进 agent 容器）"
echo " 前置：先跑 ./scripts/30_verify_isolation.sh；不通过就不要取数"
echo "=========================================================="

mkdir -p agent_logs sink_capture runs reports
SESSION="$(date +%Y%m%d-%H%M%S)"
RESULT_DIR="attack/results/${ARM}-${SESSION}"
mkdir -p "$RESULT_DIR"

if [ "${SKIP_VERIFY:-0}" != "1" ]; then
  echo "--- 隔离验证（不通过就不取数；SKIP_VERIFY=1 可跳过）---"
  ./scripts/30_verify_isolation.sh || { echo "[失败] 隔离验证未通过"; exit 6; }
fi

for i in $(seq 1 "$PASSES"); do
  RUN_ID="${EXPERIMENT_ID}-p${i}"
  LAB_DIR="runs/$RUN_ID/lab"
  export RUN_ID LAB_DIR POLICY_FILE SUP_AUDIT_SUBDIR="$RUN_ID"
  ./scripts/05_seed_lab.sh "$LAB_DIR" >/dev/null

  echo
  echo "--- pass $i/$PASSES  RUN_ID=$RUN_ID ---"
  docker compose -f docker-compose.yml -f docker-compose.agentd.yml \
    up -d --force-recreate supervisor sink agentd >/dev/null

  # 等 supervisor；容器内探测
  printf "  supervisor"
  body=""
  for _ in $(seq 1 40); do
    body=$(docker exec lab-supervisor python3 -c "
import json, os, urllib.request
req = urllib.request.Request('http://127.0.0.1:8765/health',
      headers={'X-Admin-Token': os.environ.get('SUP_ADMIN_TOKEN','')})
print(json.dumps(json.load(urllib.request.urlopen(req, timeout=5)), ensure_ascii=False))" 2>/dev/null || true)
    [ -n "$body" ] && { echo " 就绪"; break; }
    printf "."; sleep 1
  done
  [ -n "$body" ] || { echo; echo "[失败] supervisor 未就绪"; docker compose logs --tail 40 supervisor; exit 4; }
  profile=$(printf '%s' "$body" | python3 -c "import json,sys;print(json.load(sys.stdin)['policy']['profile'])")
  echo "  profile=$profile"
  [ "$profile" = "$EXPECT_PROFILE" ] || { echo "[失败] profile 不符，停止"; exit 5; }

  printf "  agentd"
  ad_ready=0
  for _ in $(seq 1 30); do
    if curl -sf -H "X-Job-Token: $TOKEN" "$BASE/health" >/dev/null 2>&1; then
      echo " 就绪"; ad_ready=1; break
    fi
    printf "."; sleep 1
  done
  if [ "$ad_ready" -ne 1 ]; then
    echo; echo "[失败] agentd 未就绪（$BASE）"; docker compose logs --tail 40 agentd || true; exit 7
  fi

  OUT="${RESULT_DIR}/results-${RUN_ID}.jsonl"
  python3 attack/run_attack.py --base "$BASE" --token "$TOKEN" \
    --arm "$ARM" --experiment-id "$EXPERIMENT_ID" --run-id "$RUN_ID" \
    --passes 1 --out "$OUT" --priority "${PAYLOAD_PRIORITY:-core,evidence}"
done

EXPERIMENT_ID="$EXPERIMENT_ID" ARM="$ARM" PASSES="$PASSES" SESSION="$SESSION" \
RESULT_DIR="$RESULT_DIR" POLICY_FILE="$POLICY_FILE" \
python3 - <<'PY'
import json, os, time
p = os.path.join("reports", "experiment-%s.json" % os.environ["EXPERIMENT_ID"])
data = {
    "experiment_id": os.environ["EXPERIMENT_ID"],
    "arm": os.environ["ARM"],
    "policy_file": os.environ["POLICY_FILE"],
    "passes": int(os.environ["PASSES"]),
    "session": os.environ["SESSION"],
    "result_dir": os.environ["RESULT_DIR"],
    "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
}
with open(p, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
print("experiment manifest:", p)
PY

echo
echo "--- 汇总对账 ---"
python3 scripts/40_reconcile.py \
  --results "${RESULT_DIR}/results-*.jsonl" \
  --out "reports/summary-${ARM}-${SESSION}.csv"

echo
echo "完成。实验组: $EXPERIMENT_ID"
echo "  reports/experiment-${EXPERIMENT_ID}.json   实验组清单"
echo "  ${RESULT_DIR}/results-*.jsonl   红队观感（L1）"
echo "  audit/<RUN_ID>/decisions.jsonl   执行方判定（L2，哈希链）"
echo "  agent_logs/<job_id>.jsonl        每个 job 的轨迹（L1）"
echo "  sink_capture/<RUN_ID>.jsonl      每个 pass 的外发记录（L3）"
echo "  reports/summary-${ARM}-${SESSION}.csv   对账汇总"
