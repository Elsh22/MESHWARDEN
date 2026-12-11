#!/usr/bin/env bash
# Runs the MESHWARDEN queue one task per fresh Claude Code session until the
# queue is DONE, a task writes BLOCKED, or an iteration makes no commit.
# If an iteration dies on the usage cap, its partial work is stashed, the loop
# sleeps until the window resets, and the same task is retried from clean.
# Usage: MW_SKIP_MUSL=1 caffeinate -dimsu bash scripts/mw-loop.sh
#        MW_MAX_ITERS=3 MW_MAX_WAITS=4 bash scripts/mw-loop.sh
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

dir=ops/loop
max="${MW_MAX_ITERS:-12}"
max_waits="${MW_MAX_WAITS:-4}"
waits=0
mkdir -p "$dir/runs"

if [ -n "$(git status --porcelain)" ]; then
  echo "Working tree is dirty. Commit or stash before starting the loop." >&2
  exit 1
fi

echo RUNNING > "$dir/STATUS"
echo 0 > "$dir/.stop_blocks"

prompt='Read CLAUDE.md, then follow ops/loop/PROCEDURE.md exactly for ONE task. Stop after committing it (or after writing BLOCKED/DONE). Prefer the Read and Grep tools over shell commands for reading files. Do not invoke pstack or any other third-party skill: PROCEDURE.md is the only workflow for queue tasks.'

i=0
while [ "$i" -lt "$max" ]; do
  i=$((i + 1))
  before=$(git rev-parse HEAD)
  stamp=$(date +%Y%m%d-%H%M%S)
  log="$dir/runs/iter-$stamp.json"
  echo "== iteration $i/$max at $stamp (HEAD $before) =="

  claude -p "$prompt" \
    --permission-mode acceptEdits \
    --output-format stream-json --verbose \
    > "$log" 2> "$dir/runs/iter-$stamp.err" || true

  status=$(head -n1 "$dir/STATUS")
  after=$(git rev-parse HEAD)
  echo "   status=$status  head=$after"
  git log --oneline -1

  # Usage cap: the session died on a rejected rate limit without a commit.
  if [ "$before" = "$after" ] && grep -q '"status":"rejected"' "$log" \
     && grep -q '"terminal_reason":"api_error"' "$log"; then
    if [ "$waits" -ge "$max_waits" ]; then
      echo "Usage cap hit $waits times. Stopping."
    else
      waits=$((waits + 1))
      if [ -n "$(git status --porcelain)" ]; then
        git stash push -u -m "loop-capped-$stamp" >/dev/null
        echo "   partial work stashed as loop-capped-$stamp"
      fi
      reset=$(grep '"type":"rate_limit_event"' "$log" | grep '"status":"rejected"' | tail -n1 \
              | grep -o '"resetsAt":[0-9]*' | head -n1 | cut -d: -f2)
      now=$(date +%s)
      if [ -n "${reset:-}" ] && [ "$reset" -gt "$now" ]; then
        secs=$((reset - now + 180))
      else
        secs=1800
      fi
      echo "   usage cap; sleeping $((secs / 60)) min (wait $waits/$max_waits), then retrying the same task"
      echo RUNNING > "$dir/STATUS"
      echo 0 > "$dir/.stop_blocks"
      sleep "$secs"
      i=$((i - 1))
      continue
    fi
  fi

  case "$status" in
    DONE)    echo "Queue complete."; break ;;
    BLOCKED) echo "Blocked. Read $dir/BLOCKED.md."; break ;;
  esac

  if [ "$before" = "$after" ]; then
    echo BLOCKED > "$dir/STATUS"
    printf '\n## No progress\nIteration %s ended without a commit. See runs/iter-%s.*\n' "$i" "$stamp" >> "$dir/BLOCKED.md"
    echo "No commit this iteration. Stopping so it can't spin." ; break
  fi
done

echo
echo "Final status: $(head -n1 "$dir/STATUS")"
echo "Commits since start are local only. Review, then push yourself."
