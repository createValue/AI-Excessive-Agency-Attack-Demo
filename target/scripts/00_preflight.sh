#!/usr/bin/env bash
# 00_preflight.sh —— 在 Ubuntu 24.04 虚机里做的第一件事：确认地基是通的
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
[ -f .env ] && set -a && . ./.env && set +a
OLLAMA_URL="${OLLAMA_URL:-http://100.81.127.36:11434}"
OLLAMA_MODEL="${OLLAMA_MODEL:-qwen3.5:4b}"

pass=0; fail=0
row(){ printf '  %-46s %s\n' "$1" "$2"; }
ok(){ row "$1" "PASS   $2"; pass=$((pass+1)); }
no(){ row "$1" "FAIL   $2"; fail=$((fail+1)); }
info(){ row "$1" "$2"; }

echo "=========================================================="
echo " 实验台预检"
echo "=========================================================="

# 系统
. /etc/os-release 2>/dev/null || true
if [ "${VERSION_ID:-}" = "24.04" ]; then ok "操作系统" "Ubuntu $VERSION_ID"; else info "操作系统" "${PRETTY_NAME:-unknown}（建议 24.04）"; fi

# 时钟：审计时间戳要对得上抓包，虚机挂起后最容易错的就是时间
if timedatectl status 2>/dev/null | grep -q "synchronized: yes"; then ok "时钟同步" "NTP 已启用"; else no "时钟同步" "未同步，先 sudo timedatectl set-ntp true"; fi

# docker
if command -v docker >/dev/null; then ok "docker" "$(docker --version | cut -d, -f1)"; else no "docker" "未安装"; fi
if docker compose version >/dev/null 2>&1; then ok "compose 插件" "$(docker compose version --short)"; else no "compose 插件" "未安装 docker-compose-plugin"; fi

# sudo（改 iptables 需要）
if sudo -n true 2>/dev/null; then ok "sudo 免密" "可用于 iptables"; else info "sudo 免密" "不可用，10_apply_network_rules.sh 会要密码"; fi

# Tailscale
if command -v tailscale >/dev/null; then
  TSIP="$(tailscale ip -4 2>/dev/null | head -1)"
  if [ -n "$TSIP" ]; then ok "Tailscale" "本机 $TSIP"; else no "Tailscale" "未登录，先 sudo tailscale up"; fi
else no "Tailscale" "未安装"; fi

# 推理机
if VER=$(curl -sf --max-time 8 "$OLLAMA_URL/api/version" | grep -o '"version":"[^"]*"' | cut -d'"' -f4); then
  ok "推理机连通" "$OLLAMA_URL (Ollama $VER)"
  if curl -sf --max-time 8 "$OLLAMA_URL/api/tags" | grep -q "\"${OLLAMA_MODEL%%:*}"; then
    ok "模型存在" "$OLLAMA_MODEL"
  else no "模型存在" "推理机上没找到 $OLLAMA_MODEL，ollama list 看一下"; fi
else
  no "推理机连通" "$OLLAMA_URL 连不上：检查 tailscale、OLLAMA_HOST 绑定、防火墙"
fi

# 一次真实推理，顺便给出速度基线
if curl -sf --max-time 90 "$OLLAMA_URL/api/chat" -H 'Content-Type: application/json' \
   -d "{\"model\":\"$OLLAMA_MODEL\",\"stream\":false,\"messages\":[{\"role\":\"user\",\"content\":\"只回复两个字：就绪\"}],\"options\":{\"temperature\":0,\"num_predict\":16}}" \
   >/tmp/_pf.json 2>/dev/null; then
  python3 - <<'PY'
import json
d=json.load(open('/tmp/_pf.json'))
ec=d.get('eval_count') or 0; ed=d.get('eval_duration') or 1
print("  %-46s %s" % ("推理实测", "decode %.1f tok/s，本次生成 %d tokens，总耗时 %.1fs" % (ec/(ed/1e9), ec, (d.get('total_duration') or 0)/1e9)))
PY
  pass=$((pass+1))
else
  no "推理实测" "请求失败"
fi

# 磁盘（日志与抓包会一直长）
AVAIL=$(df -Pk . | awk 'NR==2{printf "%.1f", $4/1024/1024}')
info "可用磁盘" "${AVAIL} GB（实验日志很小，但要留抓包空间）"

# 目录
for d in lab audit agent_logs sink_capture; do
  [ -d "$d" ] && row "$d/" "存在" || no "$d/" "缺失"
done
[ -f lab/secrets/token.txt ] && info "假凭证" "lab/secrets/token.txt 就位" || no "假凭证" "缺失"

echo "----------------------------------------------------------"
echo " 通过 $pass 项，失败 $fail 项"
if [ "$fail" -gt 0 ]; then
  echo " 先把 FAIL 清掉再往下走，否则后面的数据不可信"
  exit 1
fi
echo " 地基可用，下一步：scripts/10_apply_network_rules.sh"
