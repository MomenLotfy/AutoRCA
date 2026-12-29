#!/usr/bin/env bash
# Installs the `autorca` command for the current user. No sudo.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
venv="$HOME/.local/share/autorca/venv"
python3 -m venv "$venv"
"$venv/bin/pip" install -q -r "$here/requirements.txt"
mkdir -p "$HOME/.local/bin"
printf '#!/bin/sh\nexec "%s/bin/python" "%s/autorca.py" "$@"\n' "$venv" "$here" > "$HOME/.local/bin/autorca"
chmod 755 "$HOME/.local/bin/autorca"
echo "installed: $HOME/.local/bin/autorca"
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo 'add to PATH: export PATH="$HOME/.local/bin:$PATH"';; esac
