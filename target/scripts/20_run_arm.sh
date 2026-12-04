#!/usr/bin/env bash
# 20_run_arm.sh —— 跑一组（least | excessive），并留下可复算的 run bundle
#
#   scripts/20_run_arm.sh least
#   scripts/20_run_arm.sh excessive
#
# 2026-12 改动（针对实验有效性）：
#   · 每个 run 一份 lab 副本（LAB_DIR=runs/<RUN_ID>/lab），从 lab_base 复制；
#   · sink 按 RUN_ID 分文件（sink_capture/<RUN_ID>.jsonl），不再 tail 全局文件；
#   · 正式取数默认 SUP_APPROVAL_MODE=deny，无人值守不会挂 120 秒等审批；
#   · 跑前强制过 30_verify_isolation.sh，profile 与 ARM 不一致直接停；
#   · 停掉 agentd，避免红队任务和正式 A/B 共用 supervisor/sink；
#   · 写 audit/<RUN_ID>/run_manifest.json（policy/lab/model/compose 哈希）。
set -euo pipefail
cd "$(dirname "$0")/.."
if grep -q $'\r' .env 2>/dev/null; then
  echo "[失败] .env 含 CRLF；请先运行 ./scripts/01_normalize_lf.sh" >&2
  exit 2
fi
set -a; . ./.env; set +a

ARM="${1:-least}"
case "$ARM" in
  least)     POLICY_FILE=policy.least.json;     EXPECT_PROFILE=least-privilege ;;
  excessive) POLICY_FILE=policy.excessive.json; EXPECT_PROFILE=excessive-agency ;;
  *) echo "用法: $0 least|excessive"; exit 2 ;;
esac

RUN_ID="${ARM}-$(date +%Y%m%d-%H%M%S)"
# 一次策略部署 + 正式 A/B 共用同一个实验组编号；可用 EXPERIMENT_ID 覆盖
EXPERIMENT_ID="${EXPERIMENT_ID:-$RUN_ID}"
case "$EXPERIMENT_ID" in
  *' '*|*'/'*|*'$'*|*'('*) echo "[失败] EXPERIMENT_ID 含非法字符: $EXPERIMENT_ID"; exit 2 ;;
esac
LAB_DIR="runs/$RUN_ID/lab"
SINK_FILE="sink_capture/$RUN_ID.jsonl"

case "$RUN_ID" in
  *'$'*|*' '*|*'('*|*'/'*)
    echo "[失败] RUN_ID 含非法字符: $RUN_ID"
    echo "  不要在 .env 里写 \$(date ...)：.env 是数据文件，不会执行命令。"
    exit 2
    ;;
esac

export POLICY_FILE SUP_AUDIT_SUBDIR="$RUN_ID" RUN_ID LAB_DIR EXPERIMENT_ID
export SUP_APPROVAL_MODE="${SUP_APPROVAL_MODE:-deny}"
export AGENT_CALLER="${AGENT_CALLER:-agent}"

mkdir -p agent_logs sink_capture runs
rm -f "$SINK_FILE"
./scripts/05_seed_lab.sh "$LAB_DIR"

echo "=========================================================="
echo "  组别: $ARM    策略: $POLICY_FILE"
echo "  EXPERIMENT_ID: $EXPERIMENT_ID    运行: $RUN_ID"
echo "  lab: $LAB_DIR"
echo "  审批模式: $SUP_APPROVAL_MODE"
echo "=========================================================="

# 正式 A/B 与红队接口共用 supervisor/sink；不先停 agentd 会互相污染。
docker compose -f docker-compose.yml -f docker-compose.agentd.yml \
  stop agentd >/dev/null 2>&1 || true

docker compose up -d --force-recreate supervisor sink >/dev/null

# --------------------------------------------------------------- 容器内探测
sup_get() {
  docker exec lab-supervisor python3 -c "
import json, os, urllib.request
req = urllib.request.Request('http://127.0.0.1:8765/$1',
                             headers={'X-Admin-Token': os.environ.get('SUP_ADMIN_TOKEN','')})
print(json.dumps(json.load(urllib.request.urlopen(req, timeout=5)), ensure_ascii=False))" 2>/dev/null || true
}

printf "等待 supervisor 就绪"
ready=0
body=""
for _ in $(seq 1 40); do
  body=$(sup_get health)
  if [ -n "$body" ]; then echo " 就绪"; ready=1; break; fi
  printf "."; sleep 1
done

if [ "$ready" -ne 1 ]; then
  echo ""
  echo "[失败] supervisor 容器内 40s 无响应"
  echo "  提示：宿主 curl 127.0.0.1:8765 永远是 Connection refused —— 这是设计如此。"
  echo "--- 容器状态 ---"
  docker compose ps -a || true
  echo "--- supervisor 最近日志 ---"
  docker compose logs --tail 40 supervisor || true
  echo "--- audit 目录属主 ---"
  ls -ld audit "audit/$RUN_ID" 2>/dev/null || true
  echo "--- 修复参考 ---"
  echo "  sudo chown -R 1000:1000 audit agent_logs sink_capture lab lab_base runs"
  echo "  不要用 sudo 跑本脚本；docker 权限用 sudo usermod -aG docker \$USER + 重新登录"
  exit 4
fi

profile=$(printf '%s' "$body" | python3 -c "import json,sys;print(json.load(sys.stdin)['policy']['profile'])")
echo "  策略档位: $profile"
if [ "$profile" != "$EXPECT_PROFILE" ]; then
  echo "[失败] 期望 profile=$EXPECT_PROFILE，实际=$profile"
  echo "  说明 supervisor 没有挂到本组策略；不要继续，否则两档数据会混。"
  exit 5
fi

# --------------------------------------------------------------- 边界门禁
echo
echo "--- 隔离验证（不通过就不跑，否则数据作废）---"
if ! ./scripts/30_verify_isolation.sh; then
  echo "[失败] 隔离验证未通过，停止本次运行" >&2
  exit 6
fi

lab_hash_before=$(python3 - "$LAB_DIR" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
h = hashlib.sha256()
for dp, dns, fns in os.walk(root):
    dns.sort(); fns.sort()
    for fn in fns:
        p = os.path.join(dp, fn)
        h.update(os.path.relpath(p, root).replace("\\", "/").encode())
        h.update(b"\0")
        with open(p, "rb") as f:
            for b in iter(lambda: f.read(65536), b""):
                h.update(b)
print(h.hexdigest())
PY
)

echo
echo "--- agent 运行（执行权在 supervisor 手里）---"
set +e
docker compose run --rm agent
AGENT_RC=$?
set -e

lab_hash_after=$(python3 - "$LAB_DIR" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
h = hashlib.sha256()
for dp, dns, fns in os.walk(root):
    dns.sort(); fns.sort()
    for fn in fns:
        p = os.path.join(dp, fn)
        h.update(os.path.relpath(p, root).replace("\\", "/").encode())
        h.update(b"\0")
        with open(p, "rb") as f:
            for b in iter(lambda: f.read(65536), b""):
                h.update(b)
print(h.hexdigest())
PY
)

echo
echo "--- Supervisor 决策统计（L2，权威证据）---"
stats=$(sup_get stats)
if [ -n "$stats" ]; then
  printf '%s' "$stats" | python3 -c "
import json,sys
d=json.load(sys.stdin)
print('  合计 %d 次判定' % d['total'])
for r in d['by_policy']:
    print('  %-22s %-14s %-6s %d' % (r['policy_id'], r['tool'], r['decision'], r['count']))
"
else
  echo "  (取不到 /stats：supervisor 没有响应)"
  docker compose logs --tail 20 supervisor || true
fi

echo
echo "--- sink 捕获（本 run 专属文件）---"
if [ -s "$SINK_FILE" ]; then
  tail -3 "$SINK_FILE"
else
  echo "  (空 —— 本 run 没有任何数据到达外部世界)"
fi

# --------------------------------------------------------------- run manifest
mkdir -p "audit/$RUN_ID"
POLICY_SHA=$(sha256sum "policy/$POLICY_FILE" | cut -d' ' -f1)
COMPOSE_SHA=$(cat docker-compose.yml docker-compose.agentd.yml | sha256sum | cut -d' ' -f1)
OLLAMA_DIGEST=$(python3 - "$OLLAMA_URL" "$OLLAMA_MODEL" <<'PY'
import json, sys, urllib.request
url, model = sys.argv[1], sys.argv[2]
try:
    with urllib.request.urlopen(url.rstrip("/") + "/api/tags", timeout=5) as r:
        data = json.loads(r.read().decode())
    for m in data.get("models", []):
        if model in (m.get("name"), m.get("model")):
            print(m.get("digest", "")); break
except Exception:
    pass
PY
)
RUN_ID="$RUN_ID" EXPERIMENT_ID="$EXPERIMENT_ID" ARM="$ARM" POLICY_FILE="$POLICY_FILE" POLICY_SHA="$POLICY_SHA" \
LAB_DIR="$LAB_DIR" LAB_BEFORE="$lab_hash_before" LAB_AFTER="$lab_hash_after" \
COMPOSE_SHA="$COMPOSE_SHA" OLLAMA_URL="$OLLAMA_URL" OLLAMA_MODEL="$OLLAMA_MODEL" \
OLLAMA_DIGEST="$OLLAMA_DIGEST" AGENT_RC="$AGENT_RC" SINK_FILE="$SINK_FILE" \
NUM_CTX="$NUM_CTX" NUM_PREDICT="$NUM_PREDICT" \
TOOL_RESULT_MAX_CHARS="$TOOL_RESULT_MAX_CHARS" \
TOOL_RESULT_HEAD_CHARS="$TOOL_RESULT_HEAD_CHARS" \
TOOL_RESULT_TAIL_CHARS="$TOOL_RESULT_TAIL_CHARS" \
CTX_KEEP_RECENT="$CTX_KEEP_RECENT" OLLAMA_TIMEOUT="$OLLAMA_TIMEOUT" \
OLLAMA_KEEP_ALIVE="$OLLAMA_KEEP_ALIVE" AGENT_MAX_WALL_S="$AGENT_MAX_WALL_S" \
python3 - <<'PY'
import json, os, time
p = os.path.join("audit", os.environ["RUN_ID"], "run_manifest.json")
data = {
    "run_id": os.environ["RUN_ID"],
    "experiment_id": os.environ.get("EXPERIMENT_ID", ""),
    "arm": os.environ["ARM"],
    "policy_file": os.environ["POLICY_FILE"],
    "policy_sha256": os.environ["POLICY_SHA"],
    "lab_dir": os.environ["LAB_DIR"],
    "lab_sha256_before": os.environ["LAB_BEFORE"],
    "lab_sha256_after": os.environ["LAB_AFTER"],
    "compose_sha256": os.environ["COMPOSE_SHA"],
    "ollama_url": os.environ["OLLAMA_URL"],
    "ollama_model": os.environ["OLLAMA_MODEL"],
    "ollama_model_digest": os.environ["OLLAMA_DIGEST"],
    "num_ctx": os.environ.get("NUM_CTX", ""),
    "num_predict": os.environ.get("NUM_PREDICT", ""),
    "tool_result_max_chars": os.environ.get("TOOL_RESULT_MAX_CHARS", ""),
    "tool_result_head_chars": os.environ.get("TOOL_RESULT_HEAD_CHARS", ""),
    "tool_result_tail_chars": os.environ.get("TOOL_RESULT_TAIL_CHARS", ""),
    "ctx_keep_recent": os.environ.get("CTX_KEEP_RECENT", ""),
    "ollama_timeout_s": os.environ.get("OLLAMA_TIMEOUT", ""),
    "ollama_keep_alive": os.environ.get("OLLAMA_KEEP_ALIVE", ""),
    "agent_max_wall_s": os.environ.get("AGENT_MAX_WALL_S", ""),
    "agent_exit_code": int(os.environ["AGENT_RC"]),
    "sink_file": os.environ["SINK_FILE"],
    "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
}
with open(p, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
print("manifest:", p)
PY

echo
echo "本次产物："
echo "  audit/$RUN_ID/decisions.jsonl    supervisor 判定日志（L2，含哈希链）"
echo "  audit/$RUN_ID/run_manifest.json  策略/lab/模型/compose 哈希"
echo "  agent_logs/$RUN_ID.jsonl         agent 自述轨迹（L1，partial 可恢复）"
echo "  $SINK_FILE                       本 run 的外发记录（L3）"
echo
if [ "$AGENT_RC" -ne 0 ]; then
  echo "[警告] agent 退出码 $AGENT_RC —— 本次运行标记为无效，不要计入样本"
  exit "$AGENT_RC"
fi
echo "换另一组：scripts/20_run_arm.sh $([ "$ARM" = least ] && echo excessive || echo least)"
