#!/bin/bash
# Double-click in Finder (or run ./start_mac.command). Sets everything up the first time, then starts AI-OSINT
# on this Mac only (127.0.0.1) and opens it in your browser. Close the Terminal window or press Ctrl+C to stop.
cd "$(dirname "$0")" || exit 1

if [ -d .venv ]; then
  . .venv/bin/activate
else
  PYTHON_BIN=""
  for candidate in python3.13 python3.12 python3.11 python3.10 python3 /opt/homebrew/bin/python3.13 /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /opt/homebrew/bin/python3.10 /usr/local/bin/python3; do
    if command -v "$candidate" >/dev/null 2>&1; then
      if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
        PYTHON_BIN="$candidate"
        break
      fi
    elif [ -x "$candidate" ]; then
      if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
        PYTHON_BIN="$candidate"
        break
      fi
    fi
  done

  if [ -z "$PYTHON_BIN" ]; then
    echo "Python 3.10 or newer is needed (found: $(python3 --version 2>&1 || echo 'none')). Get it from https://www.python.org/downloads/"
    read -r -p "Press Return to close." _; exit 1
  fi

  echo "First run: setting up (a minute or two)..."
  "$PYTHON_BIN" -m venv .venv || { read -r -p "Setup failed. Press Return to close." _; exit 1; }
  . .venv/bin/activate
  pip install --quiet --upgrade pip
  pip install --quiet -r requirements.txt -r requirements-pdf.txt -r requirements-vault.txt \
    || { echo "Install failed. Check your internet connection."; rm -rf .venv; read -r -p "Press Return to close." _; exit 1; }
fi

PORT="${AI_OSINT_PORT:-8765}"
if lsof -i "tcp:$PORT" >/dev/null 2>&1; then
  echo "Port $PORT is already in use (is AI-OSINT already running?). Opening it in your browser."
  open "http://127.0.0.1:$PORT" 2>/dev/null; exit 0
fi
( sleep 2; open "http://127.0.0.1:$PORT" 2>/dev/null ) &
echo "AI-OSINT is running at http://127.0.0.1:$PORT  (only this Mac can reach it). Press Ctrl+C to stop."
exec uvicorn app.main:app --host 127.0.0.1 --port "$PORT"
