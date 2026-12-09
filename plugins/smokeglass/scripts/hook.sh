#!/bin/sh
# Runs `smokeglass hook` in folders set up with `smokeglass init`, and does nothing anywhere else.
# In a folder that is set up, a missing `smokeglass` blocks (exit code 2) instead of letting data pass.

is_set_up() {
  dir=$1
  while [ -n "$dir" ]; do
    [ -f "$dir/.smokeglass.json" ] && return 0
    [ "$dir" = / ] && return 1
    dir=$(dirname "$dir")
    [ "$dir" = . ] && return 1
  done
  return 1
}

is_set_up "${CLAUDE_PROJECT_DIR:-$PWD}" || is_set_up "$PWD" || exit 0

if ! command -v smokeglass >/dev/null 2>&1; then
  echo "This folder is protected by SmokeGlass (.smokeglass.json), but the smokeglass command is not installed. See https://github.com/SiliconState/SmokeGlass#install" >&2
  exit 2
fi
exec smokeglass hook
