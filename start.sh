#!/usr/bin/env bash
# Start the network map and open it in the browser.
# Usage: ./start.sh [CAPTURE_FILE] [--sample] [--no-capture] [--no-lookup] [--no-browser] [--port NUMBER]
set -euo pipefail

here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)

if ! command -v python3 >/dev/null; then
    tool=$(command -v dnf || command -v yum) || {
        echo "Install python3 with your package manager, then run this again." >&2
        exit 1
    }
    read -rp "This needs python3. Install now? [y/N] " answer || exit 1
    [[ $answer == [yY]* ]] || exit 1
    if [[ $(id -u) -eq 0 ]]; then "$tool" install -y python3; else sudo "$tool" install -y python3; fi
fi

exec python3 "$here/network_map.py" "$@"
