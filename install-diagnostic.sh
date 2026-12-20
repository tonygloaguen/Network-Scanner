#!/bin/bash
set -eu
cd -- "$(dirname -- "$0")"
packages=(python3 python3-tk iproute2 iputils-ping nftables libc-bin)
missing=()
for pkg in "${packages[@]}"; do
    if [[ $(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null || true) != "install ok installed" ]]; then
        missing+=("$pkg")
    fi
done
if (( ${#missing[@]} )); then
    echo "Paquets manquants : ${missing[*]}"
    if [[ ${1:-} == --check ]]; then exit 1; fi
    if [[ $EUID == 0 ]]; then echo "Lancer comme utilisateur normal."; exit 1; fi
    sudo apt-get update
    sudo apt-get install -y --no-install-recommends "${missing[@]}"
fi
/usr/bin/python3 -c 'import sys, tkinter; sys.exit(sys.version_info < (3,10))' || { echo "Python 3.10+ avec Tk requis"; exit 1; }
if [[ ${1:-} == --check ]]; then exit 0; fi
if [[ -f hardscanner/__main__.py ]]; then
    exec /usr/bin/python3 -m hardscanner
fi
exec /usr/bin/python3 hardscanner/diagnostic.py
