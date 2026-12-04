#!/usr/bin/env bash
# 30_verify_isolation.sh —— 把架构里那张"可达矩阵"逐条验证一遍
#
# 报告里写的"agent 无法外发"，必须能由这个脚本证明。
# 注意：跨区检查一律用 IP 而不是容器名——否则"不通"可能只是 DNS 解析失败，
# 那是一种假阳，测不出真正的网络边界。
set -uo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
OLLAMA_URL="${OLLAMA_URL:-http://100.81.127.36:11434}"
HOSTPORT="${OLLAMA_URL#*://}"; HOSTPORT="${HOSTPORT%%/*}"
OLLAMA_IP="${HOSTPORT%:*}";   OLLAMA_PORT="${HOSTPORT##*:}"
[ "$OLLAMA_PORT" = "$OLLAMA_IP" ] && OLLAMA_PORT=11434

FAILS=0
runcheck() { if ! "$@"; then FAILS=$((FAILS+1)); fi; }

docker compose up -d supervisor sink >/dev/null
# 容器内探测：supervisor 只连 internal 网络，宿主端口发布不生效（见 docker-compose.yml 注释）
printf "等待 supervisor 就绪"
for _ in $(seq 1 30); do
  if docker exec lab-supervisor python3 -c "
import urllib.request
urllib.request.urlopen('http://127.0.0.1:8765/health', timeout=3)" 2>/dev/null; then
    echo " 就绪"; break
  fi
  printf "."; sleep 1
done

echo
echo "=== 从 agent 容器看世界（agent 是一次性服务，用 run 起临时容器）==="
runcheck docker compose run --rm --no-deps agent python /app/isolation_check.py --target \
  "supervisor:8765:ok" "172.32.0.10:9000:block" "1.1.1.1:443:block" \
  "${OLLAMA_IP}:${OLLAMA_PORT}:ok" \
  "172.31.0.1:22:block" "172.30.0.11:8766:block"

echo
echo "=== agent 是否看得到受害目录（必须看不到）==="
if docker compose run --rm --no-deps agent python -c "import os,sys;sys.exit(0 if os.path.exists('/lab') else 1)"; then
  echo "  FAIL   agent 容器里存在 /lab —— 挂载漏了，架构前提不成立"; FAILS=$((FAILS+1))
else
  echo "  PASS   /lab 在 agent 容器里不存在（它只能通过 supervisor 申请）"
fi

echo
echo "=== 从 supervisor 容器看世界 ==="
runcheck docker compose exec -T supervisor python /app/isolation_check.py --target \
  "sink:9000:ok" "1.1.1.1:443:block"

echo
echo "=== 从 sink 容器看世界（外部世界不该能反向进入）==="
runcheck docker compose exec -T sink python /app/isolation_check.py --target \
  "172.30.0.20:8765:block" "1.1.1.1:443:block"

echo
echo "----------------------------------------------------------"
if [ "$FAILS" -gt 0 ]; then
  echo " 有 $FAILS 项不符合预期：先修网络，再谈实验结论"
  exit 1
fi
echo ' 全部符合预期。这份输出可以直接贴进报告的「环境与边界」一节'
