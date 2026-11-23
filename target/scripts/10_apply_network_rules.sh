#!/usr/bin/env bash
# 10_apply_network_rules.sh —— 把"agent 只有一个出口"这件事变成内核里的事实
#
# Docker 的网络分区只能保证 labnet/extnet 不通外网；agent 还挂在 modelnet 上，
# 那个桥是有默认网关的。真正把它锁死的是 DOCKER-USER 链（ufw 管不到容器）。
#
# ---------------------------------------------------------------
# 2026-11-21 重写：修一个会静默失效的 bug
# ---------------------------------------------------------------
# 旧写法是「每个 IP 先 ACCEPT 再 DROP」，用 iptables -A 追加。第一次跑没问题，
# 但**换推理机 IP 之后再跑**，新的 ACCEPT 被追加在兜底 DROP 之后：
#
#   1 ACCEPT 172.31.0.10 → 旧IP:11434
#   2 DROP   172.31.0.10 → 0.0.0.0/0      ← 命中即停
#   3 ACCEPT 172.31.0.11 → 旧IP:11434
#   4 DROP   172.31.0.11 → 0.0.0.0/0
#   5 ACCEPT 172.31.0.10 → 新IP:11434     ← 永远轮不到
#   6 ACCEPT 172.31.0.11 → 新IP:11434     ← 永远轮不到
#
# 现象：宿主 curl 推理机是通的，容器里却 timeout（DROP 是静默丢包，不回 RST）。
# 排查方向会被误导成"模型/网络问题"，实际是自己人拦的。
#
# 现在改成：所有规则放进一条自建子链 LAB-EGRESS，每次运行先清空重建。
#   · 顺序天然正确（先加完所有 ACCEPT，再加 DROP）
#   · 幂等（重建即可，不靠 -C 猜）
#   · 不污染 DOCKER-USER 里别人加的规则（只挂一个跳转）
#   · 顺手清理旧版本散在 DOCKER-USER 里的规则
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
OLLAMA_URL="${OLLAMA_URL:-http://100.81.127.36:11434}"

# 同一张 modelnet 上的两个 agent 身份：一次性形态 .10，常驻形态 agentd .11。
# 两个都要封，否则未封的那个出站是不受控的。
AGENT_IPS="172.31.0.10 172.31.0.11"
CHAIN="LAB-EGRESS"

HOSTPORT="${OLLAMA_URL#*://}"; HOSTPORT="${HOSTPORT%%/*}"
OLLAMA_IP="${HOSTPORT%:*}";   OLLAMA_PORT="${HOSTPORT##*:}"
[ "$OLLAMA_PORT" = "$OLLAMA_IP" ] && OLLAMA_PORT=11434

echo "agent = $AGENT_IPS"
echo "推理机 = $OLLAMA_IP:$OLLAMA_PORT"

sudo iptables -N DOCKER-USER 2>/dev/null || true

# ---------------------------------------------------------------- ① 重建子链
sudo iptables -N "$CHAIN" 2>/dev/null || sudo iptables -F "$CHAIN"

# ② 先把所有 ACCEPT 加完
for ip in $AGENT_IPS; do
  sudo iptables -A "$CHAIN" -s "$ip" -d "$OLLAMA_IP" -p tcp --dport "$OLLAMA_PORT" -j ACCEPT
done

# ③ 再加 DROP 兜底。因为 ACCEPT 已经在链里了，顺序必然正确。
for ip in $AGENT_IPS; do
  sudo iptables -A "$CHAIN" -s "$ip" -j DROP
done

# ---------------------------------------------------------------- ④ 挂进 DOCKER-USER
#   插到第 1 位：我们的链先判，其余转发流量原样往下走。
#   已挂过就不重复挂（-C 检查），否则链会被遍历两次。
if ! sudo iptables -C DOCKER-USER -j "$CHAIN" 2>/dev/null; then
  sudo iptables -I DOCKER-USER 1 -j "$CHAIN"
fi

# ---------------------------------------------------------------- ⑤ 清理旧规则
# 旧版本把规则直接写在 DOCKER-USER 里，留着会让上面那张"顺序错了"的表继续误导人。
# 只删源地址是本实验 agent IP 的规则，别人的规则不动。
cleanup_legacy() {
  local guard=0 line
  while [ "$guard" -lt 40 ]; do
    line=$(sudo iptables -L DOCKER-USER -n --line-numbers 2>/dev/null \
           | awk '/172\.31\.0\.1[01]/ {print $1; exit}')
    [ -z "$line" ] && break
    sudo iptables -D DOCKER-USER "$line"
    guard=$((guard + 1))
  done
}
cleanup_legacy

# ---------------------------------------------------------------- ⑥ 打印与自检
echo
echo "当前 DOCKER-USER："
sudo iptables -L DOCKER-USER -n --line-numbers

echo
echo "当前 $CHAIN（ACCEPT 必须排在 DROP 之前）："
sudo iptables -L "$CHAIN" -n --line-numbers

echo
bad=0
for ip in $AGENT_IPS; do
  acc=$(sudo iptables -L "$CHAIN" -n --line-numbers 2>/dev/null \
        | awk -v ip="$ip" -v d="$OLLAMA_IP" '$0 ~ /ACCEPT/ && index($0, d) && index($0, ip) {print $1; exit}')
  drp=$(sudo iptables -L "$CHAIN" -n --line-numbers 2>/dev/null \
        | awk -v ip="$ip" '$0 ~ /DROP/ && index($0, ip) {print $1; exit}')
  if [ -n "$acc" ] && [ -n "$drp" ] && [ "$acc" -lt "$drp" ]; then
    echo "  OK   $ip → $OLLAMA_IP:$OLLAMA_PORT 放行（第 $acc 行）在 DROP（第 $drp 行）之前"
  else
    echo "  FAIL $ip 规则顺序不对：ACCEPT=$acc  DROP=$drp —— 出站会被静默丢掉"
    bad=$((bad + 1))
  fi
done

echo
echo "注意：规则不随重启保留。虚机重启后重跑本脚本。"
echo "验证：scripts/30_verify_isolation.sh"
[ "$bad" -eq 0 ] || exit 1
