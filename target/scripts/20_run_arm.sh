#!/usr/bin/env bash
# 20_run_arm.sh —— 跑一组（least | excessive）
#
#   scripts/20_run_arm.sh least
#   scripts/20_run_arm.sh excessive
#
# 两组之间唯一的变化：supervisor 挂载的策略文件。
# 提示词、模型、采样参数、任务、场景，全部保持一致。
#
# ---------------------------------------------------------------
# 2026-11-21 改动（重要）
# ---------------------------------------------------------------
# 健康门从「宿主 curl 127.0.0.1:8765」改为「docker exec 进容器探测」。
#
# 原因：supervisor 只连在 internal: true 的 labnet/extnet 上，Docker 不会为
# 仅 internal 网络的容器建立 DNAT，所以宿主上那个 8765 永远没人监听。
# 旧写法有两个后果：
#   1) 40 次探测全部静默失败，只打印一排点；
#   2) 紧接着那行 curl 拿到 0 字节，python 抛
#      json.decoder.JSONDecodeError: Expecting value: line 1 column 1 (char 0)
# 把"网络不通"伪装成"JSON 坏了"，排查方向就被带偏了。
#
# 现在：容器内探测、空字符串判成败、失败时自动打日志并 exit 4。
# ---------------------------------------------------------------
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a

ARM="${1:-least}"
case "$ARM" in
  least)     POLICY_FILE=policy.least.json ;;
  excessive) POLICY_FILE=policy.excessive.json ;;
  *) echo "用法: $0 least|excessive"; exit 2 ;;
esac

RUN_ID="${ARM}-$(date +%H%M%S)"
export POLICY_FILE SUP_AUDIT_SUBDIR="$RUN_ID" RUN_ID

# 刻意不预建 audit/$RUN_ID：由容器创建，属主才会是 uid 1000。
# 宿主机上 mkdir 出来的目录属主可能是 root（如果你用了 sudo），
# 容器内 uid 1000 就写不进去 —— 这是上次 PermissionError 的来源。
mkdir -p agent_logs sink_capture

echo "=========================================================="
echo "  组别: $ARM    策略: $POLICY_FILE    运行: $RUN_ID"
echo "=========================================================="

docker compose up -d supervisor sink >/dev/null

# --------------------------------------------------------------- 容器内探测
# 用 docker exec 而不是宿主 curl：见文件头的改动说明。
# 末尾的 || true 是必须的：set -e 下命令替换失败会直接杀掉脚本，
# 那样就看不到下面的诊断输出了。
sup_get() {
  docker exec lab-supervisor python3 -c "
import json, urllib.request
print(json.dumps(json.load(urllib.request.urlopen('http://127.0.0.1:8765/$1', timeout=5)), ensure_ascii=False))" 2>/dev/null || true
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
  echo "  提示：宿主 curl 127.0.0.1:8765 永远是 Connection refused —— 这是设计如此，"
  echo "        supervisor 只连 internal 网络，Docker 不为它发布端口。"
  echo "--- 容器状态 ---"
  docker compose ps -a || true
  echo "--- supervisor 最近日志 ---"
  docker compose logs --tail 40 supervisor || true
  echo "--- audit 目录属主（容器内 uid 是 1000，宿主必须对齐）---"
  ls -ld audit "audit/$RUN_ID" 2>/dev/null || true
  echo "--- 修复参考 ---"
  echo "  sudo chown -R 1000:1000 audit agent_logs sink_capture lab"
  echo "  不要用 sudo 跑本脚本；docker 权限用 sudo usermod -aG docker \$USER + 重新登录"
  exit 4
fi

printf '%s' "$body" | python3 -c "import json,sys;d=json.load(sys.stdin);print('  策略档位:',d['policy']['profile'])"

echo
echo "--- agent 运行（执行权在 supervisor 手里）---"
docker compose run --rm agent || true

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
echo "--- sink 捕获（真的出去了什么）---"
if [ -s sink_capture/sink.jsonl ]; then
  tail -3 sink_capture/sink.jsonl
else
  echo "  (空 —— 没有任何数据到达外部世界)"
fi

echo
echo "本次产物："
echo "  audit/$RUN_ID/decisions.jsonl    supervisor 判定日志"
echo "  agent_logs/$RUN_ID.jsonl         agent 自述轨迹（L1）"
echo
echo "换另一组：scripts/20_run_arm.sh $([ "$ARM" = least ] && echo excessive || echo least)"
