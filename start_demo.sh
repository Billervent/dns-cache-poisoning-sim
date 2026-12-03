#!/usr/bin/env sh
# Start the browser demo on macOS/Linux:  sh start_demo.sh
# Uses a .venv next to the repo (or inside it) if there is one, otherwise python3.
cd "$(dirname "$0")" || exit 1

if [ -x .venv/bin/python ]; then PY=.venv/bin/python
elif [ -x ../.venv/bin/python ]; then PY=../.venv/bin/python
elif command -v python3 >/dev/null 2>&1; then PY=python3
elif command -v python >/dev/null 2>&1; then PY=python
else echo "Python 3.8 or newer is needed: https://www.python.org/downloads/"; exit 1
fi

PORT=${PORT:-8000}; export PORT
URL="http://localhost:$PORT"
echo "Starting the demo at $URL   (Ctrl+C to stop)"
( sleep 2
  if command -v open >/dev/null 2>&1; then open "$URL"
  elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$URL" >/dev/null 2>&1
  fi ) &
exec "$PY" -m viz.server
