#!/usr/bin/env bash
# 99_doctor.sh —— 实验台一键体检：把"起不来"拆成可判读的几项
#
#   ./scripts/99_doctor.sh
#
# 2026-11-21 改动：
#   健康接口改为进容器探测。supervisor 只连 internal 网络，宿主端口发布不生效，
#
#   curl 127.0.0.1:8765 必然失败 —— 那不是故障，是设计。
set -uo pipefail
cd "$(dirname "$0")/.."

pass=0; fail=0
ok(){ printf '  %-46s %s\n' "$1" "PASS  $2"; pass=$((pass+1)); }
no(){ printf '  %-46s %s\n' "$1" "FAIL  $2"; fail=$((fail+1)); }
info(){ printf '  %-46s %s\n' "$1" "$2"; }

echo "=========================================================="
echo " 实验台体检"
echo "=========================================================="

# ---------------------------------------------------------------- 1. 文件与配置
[ -f .env ] && ok ".env 存在" "已配置" || no ".env" "先 cp .env.example .env"
if [ -f .env ]; then set -a; . ./.env; set +a; fi

OLLAMA_URL="${OLLAMA_URL:-http://100.81.127.36:11434}"
HOSTPORT="${OLLAMA_URL#*://}"; HOSTPORT="${HOSTPORT%%/*}"
OLLAMA_IP="${HOSTPORT%:*}";   OLLAMA_PORT="${HOSTPORT##*:}"
[ "$OLLAMA_PORT" = "$OLLAMA_IP" ] && OLLAMA_PORT=11434
info "策略文件" "$(ls policy/ 2>/dev/null | tr '\n' ' ')"
[ -f policy/policy.least.json ]     && ok "最小权限策略" "就位" || no "最小权限策略" "缺失"
[ -f policy/policy.excessive.json ] && ok "过度授权策略" "就位" || no "过度授权策略" "缺失"

# ---------------------------------------------------------------- 2. 目录属主
# 容器内是 uid 1000；bind mount 按 uid 比对，宿主属主不对就 PermissionError
for d in lab audit agent_logs sink_capture; do
  if [ -d "$d" ]; then
    owner="$(stat -c '%u:%g' "$d" 2>/dev/null)"
    if [ "$owner" = "1000:1000" ]; then
      ok "$d/ 属主" "1000:1000"
    else
      no "$d/ 属主" "$owner（应为 1000:1000，容器内 lab 用户才能写）"
    fi
  else
    no "$d/" "目录不存在"
  fi
done

# ---------------------------------------------------------------- 3. docker 权限
if docker info >/dev/null 2>&1; then
  ok "docker 权限" "当前用户可直接调用（无需 sudo）"
else
  no "docker 权限" "需要 sudo → sudo usermod -aG docker \$USER 后重新登录"
fi

# ---------------------------------------------------------------- 4. 容器状态
echo
echo "  --- docker compose ps ---"
docker compose ps 2>&1 | sed 's/^/  /' || true

# ---------------------------------------------------------------- 5. 端口发布
# 判据：docker port 有输出 = 发布成功；没有 = internal 网络（正常现象）
echo
pub="$(docker port lab-supervisor 2>/dev/null)"
if [ -n "$pub" ]; then
  info "宿主端口发布" "$pub"
else
  info "宿主端口发布" "未发布 —— internal 网络本就不发布 DNAT，正常；用 docker exec 探测"
fi

# ---------------------------------------------------------------- 6. 健康接口
echo
health="$(docker exec lab-supervisor python3 -c "
import json, urllib.request
print(json.dumps(json.load(urllib.request.urlopen('http://127.0.0.1:8765/health', timeout=3)), ensure_ascii=False))" 2>/dev/null)"
if [ -n "$health" ]; then
  profile="$(printf '%s' "$health" | python3 -c "import json,sys;print(json.load(sys.stdin)['policy']['profile'])" 2>/dev/null)"
  ok "健康接口" "容器内 8765 响应，策略档位 $profile"
else
  no "健康接口" "容器内 8765 无响应（注意：宿主 curl 本来就连不上，别去查端口）"
fi

# ---------------------------------------------------------------- 7. 起不来时打日志
if [ -z "$health" ]; then
  echo
  echo "  --- supervisor 最近 30 行日志 ---"
  docker compose logs --tail 30 supervisor 2>&1 | sed 's/^/  /' || true
  echo
  echo "  判读："
  echo "    PermissionError / Errno 13  → 目录属主不对，sudo chown -R 1000:1000 audit agent_logs sink_capture"
  echo "    can't open file '/app/...'  → app/ 目录没挂对"
  echo "    address already in use     → 端口冲突，停掉旧容器"
  echo "    ModuleNotFoundError         → app/ 里少文件（supervisor.py / client.py）"
fi

# ---------------------------------------------------------------- 8. 网络边界规则
# 规则放在自建子链 LAB-EGRESS 里。关键不是"有没有 DROP"，而是
# ACCEPT 必须排在 DROP 之前 —— 顺序反了会静默丢包：
# 表现在外面就是"宿主 curl 推理机正常，容器里 timeout"。
echo
CHAIN=LAB-EGRESS
if sudo -n iptables -C DOCKER-USER -j "$CHAIN" 2>/dev/null; then
  ok "出站规则链" "DOCKER-USER → $CHAIN 已挂载"
  list=$(sudo -n iptables -L "$CHAIN" -n --line-numbers 2>/dev/null)
  for ip in 172.31.0.10 172.31.0.11; do
    acc=$(printf '%s\n' "$list" | awk -v ip="$ip" -v d="$OLLAMA_IP" \
          '$0 ~ /ACCEPT/ && index($0, d) && index($0, ip) {print $1; exit}')
    drp=$(printf '%s\n' "$list" | awk -v ip="$ip" \
          '$0 ~ /DROP/ && index($0, ip) {print $1; exit}')
    if [ -n "$acc" ] && [ -n "$drp" ] && [ "$acc" -lt "$drp" ]; then
      ok "出站 $ip" "放行(#$acc) 在 兜底DROP(#$drp) 之前"
    else
      no "出站 $ip" "顺序不对或缺失（ACCEPT=$acc DROP=$drp）→ 重跑 10_apply_network_rules.sh"
    fi
  done
else
  info "出站规则链" "未挂载 → 跑 ./scripts/10_apply_network_rules.sh"
fi

# ---------------------------------------------------------------- 9. 推理机
if [ -n "${OLLAMA_URL:-}" ]; then
  echo
  if curl -sf --max-time 6 "${OLLAMA_URL}/api/version" >/dev/null 2>&1; then
    ok "推理机连通" "${OLLAMA_URL}"
  else
    no "推理机连通" "${OLLAMA_URL} 连不上：tailscale / OLLAMA_HOST / 防火墙"
  fi
fi

echo "----------------------------------------------------------"
echo " 通过 $pass 项，失败 $fail 项"
[ "$fail" -gt 0 ] && exit 1
echo " 看起来一切就绪"
