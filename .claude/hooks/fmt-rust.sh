#!/usr/bin/env bash
# PostToolUse (Edit|Write|MultiEdit): rustfmt the edited .rs file so no model
# turn is ever spent on formatting. Cursor runs this too: it reads Claude Code
# hooks from .claude/settings.json. Never blocks; the gate's fmt check is the
# enforcement, this only removes the busywork.
set -u
input=$(cat)
path=$(jq -r '.tool_input.file_path // .file_path // empty' <<<"$input" 2>/dev/null)
case "$path" in
  *.rs) [ -f "$path" ] && rustfmt --edition 2024 "$path" >/dev/null 2>&1 ;;
esac
exit 0
