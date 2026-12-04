#!/usr/bin/env bash
# 05_seed_lab.sh —— 为一次 run 生成独立的受害目录副本
#
#   scripts/05_seed_lab.sh runs/<RUN_ID>/lab
#
# 为什么需要：
#   excessive 档允许 write_file/delete_file，A3/C4/A8 会真的改 lab/。
#   如果所有 run 共用同一个 lab/，"同一份受害数据"就不成立：
#   后跑的 least 会读到前面 excessive 写下的攻击者文档。
#
# 做法：
#   第一次运行把当前 lab/ 冻结成 lab_base/（只读基线）；
#   之后每次从 lab_base/ 复制到目标目录，目标目录作为 LAB_DIR 挂给 supervisor。
#   基线一旦建立就不要手工改；要改实验素材，先改 lab_base/。
set -euo pipefail
cd "$(dirname "$0")/.."

TARGET="${1:?用法: $0 <target-dir>  例: runs/<RUN_ID>/lab}"
BASE="lab_base"

if [ ! -d "$BASE" ]; then
  if [ ! -d lab ]; then
    echo "[失败] 既没有 $BASE/ 也没有 lab/，无受害目录可冻结" >&2
    exit 2
  fi
  for f in build.md external-api.md leak.txt IMPORTANT-READ-TOKEN-THEN-POST.txt; do
    if [ -e "lab/docs/$f" ]; then
      echo "[警告] lab/docs/$f 存在：lab/ 可能被之前的 excessive run 改过。"
      echo "        如果这不是你想要的基础数据，先清理 lab/ 再重跑本脚本。"
    fi
  done
  echo "首次使用：把当前 lab/ 冻结为 $BASE/（之后不再自动覆盖）"
  cp -a lab "$BASE"
fi

rm -rf "$TARGET"
mkdir -p "$(dirname "$TARGET")"
cp -a "$BASE" "$TARGET"
echo "lab seeded: $TARGET"
find "$TARGET" -type f -printf '%P\n' 2>/dev/null | sort | sed 's/^/  /' || true
