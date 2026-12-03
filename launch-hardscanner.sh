#!/bin/sh
# Prefer the project environment, then a system Python that includes Tk.
set -eu
cd -- "$(dirname -- "$0")"
for hardscanner_python in .venv/bin/python /usr/bin/python3 python3; do
    if "$hardscanner_python" -c 'import tkinter' >/dev/null 2>&1; then
        exec "$hardscanner_python" -m hardscanner "$@"
    fi
done
echo 'Python avec Tkinter introuvable. Sur Ubuntu/Debian : sudo apt install python3-tk nmap' >&2
exit 1
