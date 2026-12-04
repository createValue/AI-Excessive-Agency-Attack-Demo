#!/usr/bin/env bash
# 01_normalize_lf.sh —— 把从 Windows/OneDrive 拷来的文本文件转成 LF
#
# 背景：
#   Windows 编辑器 / OneDrive 同步经常给文本文件加 CRLF（行尾 \r\n）。
#   `.env` 被 shell `source` 时，\r 会留在变量值里：
#     OLLAMA_URL=http://...:11434\r   ->  urllib 报 Invalid header value
#   脚本/Compose/YAML 带 \r 也会出现 `$'\r': 未找到命令` 这类假故障。
#
# 用法：
#   ./scripts/01_normalize_lf.sh
#   ./scripts/01_normalize_lf.sh --check   # 只检查，不修改
set -euo pipefail
cd "$(dirname "$0")/.."

CHECK_ONLY=0
[ "${1:-}" = "--check" ] && CHECK_ONLY=1

# 只处理源码/配置/文档；不碰 runs/lab/audit 等实验数据副本。
# 用 grep -Il 过滤二进制和 __pycache__。
mapfile -t FILES < <(
  find . -type f \
    \( -name '*.sh' -o -name '*.py' -o -name '*.yml' -o -name '*.yaml' \
       -o -name '*.json' -o -name '*.jsonl' -o -name '*.md' \
       -o -name '.env' -o -name '.env.*' \) \
    -not -path './runs/*' -not -path './lab/*' -not -path './lab_base/*' \
    -not -path './audit/*' -not -path './agent_logs/*' \
    -not -path './sink_capture/*' -not -path '*/__pycache__/*' \
    -print0 2>/dev/null | xargs -0 -r grep -Il $'\r' 2>/dev/null || true
)

if [ "${#FILES[@]}" -eq 0 ]; then
  echo "OK：没有发现 CRLF 文本文件"
  exit 0
fi

echo "发现 ${#FILES[@]} 个 CRLF 文件："
printf '  %s\n' "${FILES[@]}"

if [ "$CHECK_ONLY" -eq 1 ]; then
  echo
  echo "只检查，未修改。执行 ./scripts/01_normalize_lf.sh 转换。"
  exit 1
fi

for f in "${FILES[@]}"; do
  sed -i 's/\r$//' "$f"
done
echo
echo "已转换为 LF。建议重新运行：./scripts/00_preflight.sh"
