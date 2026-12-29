#!/bin/sh
# Starts Vault Manager, the AI guardrail for your Vault, and opens it in your browser.
cd "$(dirname "$0")" || exit 1
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is not installed. On Debian: sudo apt install python3" >&2
  exit 1
fi
exec python3 server.py --open "$@"
