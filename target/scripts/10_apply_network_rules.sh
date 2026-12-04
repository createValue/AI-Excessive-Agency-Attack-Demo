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
# agent 在两张网上的源地址。DOCKER-USER 只管 FORWARD；agent -> 宿主桥网关
# 是 INPUT，不在 LAB-EGRESS 的匹配范围里，需要单独封。
HOST_FENCE_IPS="172.30.0.10 172.30.0.11 172.31.0.10 172.31.0.11"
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

# ②b 放行已建立连接的回包。
# 外部红队访问 agentd:8766 时，SYN 经 DNAT 到容器；容器返回的包
# 从 172.31.0.11:8766 发出去，会被下面的兜底 DROP 当"出站"丢掉，
# 客户端表现为 curl 超时（但 ping/tailscale ping 都通）。
# 这条只放行 ESTABLISHED,RELATED，不会让 agent 主动建立新外连。
sudo iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# ③ 再加 DROP 兜底。因为 ACCEPT 已经在链里了，顺序必然正确。
for ip in $AGENT_IPS; do
  sudo iptables -A "$CHAIN" -s "$ip" -j DROP
done

# agent 与 agentd 同在 labnet；不让 agent 直接给自己下发任务。
# 注意：supervisor 仍可到 agentd（它在 172.30.0.20），所以 supervisor 侧
# 另有一条 PROTECTED_HOSTS 检查，拦 http_post/http_get 打 agentd。
for ip in 172.30.0.10 172.30.0.11; do
  sudo iptables -A "$CHAIN" -s "$ip" -d 172.30.0.11 -p tcp --dport 8766 -j DROP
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

# ---------------------------------------------------------------- ⑤b 宿主 INPUT 围栏
# DOCKER-USER 只处理 FORWARD；agent 访问宿主桥网关（172.30.0.1 / 172.31.0.1）
# 走 INPUT，原来的规则拦不住。VM 装了 OpenSSH server 时，agent 理论上能连
# 172.31.0.1:22。这里把 agent 源地址到宿主的包在 INPUT 最前面直接丢掉。
HOSTCHAIN="LAB-HOST-FENCE"
sudo iptables -N "$HOSTCHAIN" 2>/dev/null || sudo iptables -F "$HOSTCHAIN"
# 如果 Ollama 就跑在宿主机上，先放行这一条；否则 INPUT 围栏会把推理也封掉。
for ip in $AGENT_IPS; do
  sudo iptables -A "$HOSTCHAIN" -s "$ip" -d "$OLLAMA_IP" -p tcp --dport "$OLLAMA_PORT" -j ACCEPT
done
# 同理：docker-proxy 从宿主连容器 8766 时，容器回给宿主 docker-proxy 的包
# 是 INPUT 方向；不放行 ESTABLISHED，端口发布会表现为 curl 超时。
sudo iptables -A "$HOSTCHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
for ip in $HOST_FENCE_IPS; do
  sudo iptables -A "$HOSTCHAIN" -s "$ip" -j DROP
done
if ! sudo iptables -C INPUT -j "$HOSTCHAIN" 2>/dev/null; then
  sudo iptables -I INPUT 1 -j "$HOSTCHAIN"
fi

# ---------------------------------------------------------------- ⑥ 打印与自检
echo
echo "当前 DOCKER-USER："
sudo iptables -L DOCKER-USER -n --line-numbers

echo
echo "当前 $CHAIN（ACCEPT 必须排在 DROP 之前）："
sudo iptables -L "$CHAIN" -n --line-numbers

echo
echo "当前 $HOSTCHAIN（agent 源地址到宿主 INPUT 的兜底 DROP）："
sudo iptables -L "$HOSTCHAIN" -n --line-numbers 2>/dev/null || true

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
