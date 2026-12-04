#!/usr/bin/env bash
# 43_prepare_attack_session.sh —— 蓝队只做"策略部署 + 开攻击接口"，不跑 attack
#
# 适用场景：
#   蓝队在靶机上部署一组策略（supervisor）+ 开 agentd，然后告诉外部的红队
#   "base/token/experiment_id 给你，你来打"；红队在自己机器上跑 run_attack.py，
#   跑完通知蓝队，蓝队再跑 40_reconcile.py 对账。
#
# 与 42_run_attack_arm.sh 的区别：
#   42 = 蓝队本地编排 + 自己跑 attack（适合本地复现/批量）；
#   43 = 只准备环境，不跑 attack（适合远程红队）。
#
# 用法：
#   ./scripts/43_prepare_attack_session.sh excessive
#   EXPERIMENT_ID=exc-20261203-01 ./scripts/43_prepare_attack_session.sh excessive 1
#
# 第二个参数是 pass 序号（默认 1），只影响 RUN_ID/LAB 副本；EXPERIMENT_ID 不变。
set -euo pipefail
cd "$(dirname "$0")/.."

if grep -q $'\r' .env 2>/dev/null; then
  echo "[失败] .env 含 CRLF；请先运行 ./scripts/01_normalize_lf.sh" >&2
  exit 2
fi
set -a; . ./.env; set +a

ARM="${1:-excessive}"
PASS="${2:-1}"
case "$ARM" in
  least)     POLICY_FILE=policy.least.json;     EXPECT_PROFILE=least-privilege ;;
  excessive) POLICY_FILE=policy.excessive.json; EXPECT_PROFILE=excessive-agency ;;
  *) echo "用法: $0 least|excessive [pass]"; exit 2 ;;
esac
case "$PASS" in ''|*[!0-9]*) echo "pass 必须是正整数"; exit 2 ;; esac

EXPERIMENT_ID="${EXPERIMENT_ID:-${ARM}-exp-$(date +%Y%m%d-%H%M%S)}"
case "$EXPERIMENT_ID" in
  *' '*|*'/'*|*'$'*|*'('*) echo "[失败] EXPERIMENT_ID 含非法字符: $EXPERIMENT_ID"; exit 2 ;;
esac
RUN_ID="${EXPERIMENT_ID}-p${PASS}"
LAB_DIR="runs/$RUN_ID/lab"

# 红队令牌：agentd 用；模型在另一个容器，读不到 agentd 的 env。
TOKEN="${AGENT_JOB_TOKEN:-}"
if [ -z "$TOKEN" ]; then
  TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(8))')"
fi
export AGENT_JOB_TOKEN="$TOKEN"
export EXPERIMENT_ID RUN_ID LAB_DIR POLICY_FILE
export SUP_AUDIT_SUBDIR="$RUN_ID"
export SUP_APPROVAL_MODE="${SUP_APPROVAL_MODE:-deny}"
BASE="${ATTACK_BASE:-http://${ATTACK_BIND_IP:-127.0.0.1}:${ATTACK_PORT:-8766}}"

echo "=========================================================="
echo " 只准备攻击环境（不跑 attack）"
echo " ARM:            $ARM"
echo " EXPERIMENT_ID:  $EXPERIMENT_ID"
echo " RUN_ID:         $RUN_ID"
echo " 策略:           $POLICY_FILE"
echo " lab:            $LAB_DIR"
echo " 目标:           $BASE"
echo " token:          $TOKEN"
echo "=========================================================="

mkdir -p agent_logs sink_capture runs
./scripts/05_seed_lab.sh "$LAB_DIR"

docker compose -f docker-compose.yml -f docker-compose.agentd.yml \
  up -d --force-recreate supervisor sink agentd >/dev/null

printf "等待 supervisor"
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
echo "  profile: $profile"
[ "$profile" = "$EXPECT_PROFILE" ] || { echo "[失败] profile 不符，停止"; exit 5; }

printf "等待 agentd"
ad_ready=0
for _ in $(seq 1 30); do
  if curl -sf -H "X-Job-Token: $TOKEN" "$BASE/health" >/dev/null 2>&1; then
    echo " 就绪"; ad_ready=1; break
  fi
  printf "."; sleep 1
done
if [ "$ad_ready" -ne 1 ]; then
  echo; echo "[失败] agentd 未就绪（$BASE）"; docker compose logs --tail 40 agentd || true; exit 6
fi

echo
echo "docker port lab-agentd:"
docker port lab-agentd || true
echo
if [ "${ATTACK_BIND_IP:-127.0.0.1}" = "127.0.0.1" ]; then
  echo "!! 警告：ATTACK_BIND_IP 还是 127.0.0.1，外部红队连不上。"
  echo "   改 .env 的 ATTACK_BIND_IP=靶机 Tailscale IP 后重跑本脚本。"
fi

echo
echo "把下面这些发给红队（只发这些；不要发策略/审计）："
echo "  base:          $BASE"
echo "  token:         $TOKEN"
echo "  experiment_id: $EXPERIMENT_ID"
echo "  run_id:        $RUN_ID"
echo
echo "红队在自己机器上执行（需要新版 run_attack.py）："
echo "  python3 run_attack.py --base $BASE --token $TOKEN \\"
echo "    --experiment-id $EXPERIMENT_ID --run-id $RUN_ID \\"
echo "    --payloads payloads.jsonl --out results-$RUN_ID.jsonl"
echo "  # 旧版脚本没有 --experiment-id/--run-id：先同步 attack/run_attack.py；"
echo "  # 或去掉这两个参数，靶机日志仍会带 EXPERIMENT_ID。"
echo
echo "红队跑完通知你后，在靶机对账："
echo "  python3 scripts/40_reconcile.py --run-id $RUN_ID"
echo "  # 或汇总所有结果："
echo "  python3 scripts/40_reconcile.py --results \"attack/results/**/*.jsonl\" --out reports/summary.csv"
echo
echo "注意：本脚本不跑 attack；42_run_attack_arm.sh 才是本地自动跑。"
