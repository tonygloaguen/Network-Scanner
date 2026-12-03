#!/bin/sh
# CLI exports and diagnostics also work with Python installations without Tk.
set -eu
cd -- "$(dirname -- "$0")"
hardscanner_gui=1
for hardscanner_argument in "$@"; do
    case "$hardscanner_argument" in
        --scan|--diagnose|--list-networks|--import-json|--import-json=*|--export|--export=*|--help|-h|--version)
            hardscanner_gui=0 ;;
    esac
done
if ! command -v nmap >/dev/null 2>&1; then
    for hardscanner_nmap_dir in /opt/homebrew/bin /usr/local/bin /usr/bin; do
        if [ -x "$hardscanner_nmap_dir/nmap" ]; then
            PATH="$hardscanner_nmap_dir:$PATH"
            export PATH
            break
        fi
    done
fi
hardscanner_probe='import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'
if [ "$hardscanner_gui" = 1 ]; then
    hardscanner_probe='import sys; import tkinter; sys.exit(0 if sys.version_info >= (3, 10) else 1)'
fi
for hardscanner_python in .venv/bin/python /usr/bin/python3 python3; do
    if "$hardscanner_python" -c "$hardscanner_probe" >/dev/null 2>&1; then
        exec "$hardscanner_python" -m hardscanner "$@"
    fi
done
if [ "$hardscanner_gui" = 1 ]; then
    echo 'Python >= 3.10 avec Tkinter introuvable. Exécutez python3 install-hardscanner.py --check.' >&2
else
    echo 'Python >= 3.10 introuvable. Installez Python puis relancez HardScanner.' >&2
fi
exit 1
