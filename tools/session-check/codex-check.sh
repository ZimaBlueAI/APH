#!/bin/bash
# macOS: read-only, bounded tail inspection; no Python.
set -u
root="${CODEX_HOME:-$HOME/.codex}"
if [[ ${1:-} == --stop ]]; then
  pgrep -x codex || exit 0
  read -r -p '停止本地 codex 进程？/ Stop local codex processes? (y/N) ' answer
  [[ $answer == y ]] && pkill -TERM -x codex
  exit 0
fi
# Watchdog bounds the whole scan, including directory traversal.
parent=$$
(sleep 25; kill -TERM "$parent" 2>/dev/null) & watchdog=$!
trap 'kill "$watchdog" 2>/dev/null || true' EXIT
trap 'echo "部分扫描：已达时间预算 / PARTIAL: time budget reached"; exit 2' TERM
printf '本地进程 / Local processes:\n'; pgrep -fl codex || true
printf '\n近期会话日志尾部（最多 30 个文件，每个 2 MiB）/ Recent session tails (up to 30 files, 2 MiB each):\n'
count=0
while IFS= read -r -d '' f; do
  count=$((count+1)); if ((count>30)); then echo '部分扫描：达到文件数量上限 / PARTIAL: file cap'; break; fi
  printf '\n%s\n' "$f"
  tail -c 2097152 "$f" | awk 'NR>1 && length($0)<=131072 && /"type"[[:space:]]*:[[:space:]]*"(task_started|task_complete|token_count|turn_aborted)"/ { if(match($0,/"timestamp"[[:space:]]*:[[:space:]]*"[^"]+"/)) t=substr($0,RSTART,RLENGTH); if($0 ~ /"type"[[:space:]]*:[[:space:]]*"task_started"/) {s++; if($0 ~ /"turn_trigger"[[:space:]]*:[[:space:]]*"goal"/) g++}; if($0 ~ /"type"[[:space:]]*:[[:space:]]*"task_complete"/) c++; if($0 ~ /"type"[[:space:]]*:[[:space:]]*"token_count"/) {last=t; if(match($0,/"used_percent"[[:space:]]*:[[:space:]]*[0-9.]+/)) limit=substr($0,RSTART,RLENGTH)}; if($0 ~ /usage_limit_exceeded/) err="usage_limit_exceeded" } END {printf "启动/Starts=%d 完成/Completions=%d 目标触发/GoalStarts=%d\n最后 Token / Last token: %s\n最后额度快照（窗口未校验）/ Last observed limit field (window unverified): %s\n捕获错误 / Error observed: %s\n",s,c,g,last,limit,err}'
done < <(find "$root/sessions" -type f -name '*.jsonl' -mtime -2 -print0 2>/dev/null)
echo '完成：仅扫描尾部启发式线索，不含实时 Goal 状态或云端任务，请在客户端核对 Goal。 / Done. Tail-only heuristic; no live Goal state or cloud coverage. Check Goals in app.'
