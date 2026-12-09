#!/usr/bin/env bash
# CyberProfile installer for Linux Mint / Ubuntu / Debian.
# Usage: ./install.sh [--no-apt] [--desktop] [--dev]
#   --no-apt   skip system packages (you must provide python3-venv, nmap and the Qt libraries yourself)
#   --desktop  create an application-menu entry for the current user
#   --dev      also install test/packaging tools (pytest, pyinstaller, ruff)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
USE_APT=1
DESKTOP=0
DEV=0
for arg in "$@"; do
  case "$arg" in
    --no-apt) USE_APT=0 ;;
    --desktop) DESKTOP=1 ;;
    --dev) DEV=1 ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

say() { printf '\033[1;35m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mError:\033[0m %s\n' "$*" >&2; exit 1; }

command -v python3 >/dev/null || die "python3 not found. Install it with: sudo apt install python3"
python3 - <<'PY' || die "Python 3.12 or newer is required (Linux Mint 22 ships 3.12)."
import sys
sys.exit(0 if sys.version_info >= (3, 12) else 1)
PY

if [[ $USE_APT -eq 1 ]]; then
  if command -v apt-get >/dev/null; then
    say "Installing system packages (sudo required)"
    sudo apt-get update
    sudo apt-get install -y python3-venv python3-pip nmap \
      libegl1 libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-image0 \
      libxcb-keysyms1 libxcb-render-util0 libxcb-shape0 libxcb-xinerama0 libdbus-1-3
  else
    echo "apt-get not found; skipping system packages." >&2
  fi
fi

say "Creating virtual environment in $ROOT/.venv"
python3 -m venv "$ROOT/.venv"
# shellcheck disable=SC1091
source "$ROOT/.venv/bin/activate"
python -m pip install --upgrade pip
if [[ $DEV -eq 1 ]]; then
  python -m pip install -r "$ROOT/requirements-dev.txt"
else
  python -m pip install -r "$ROOT/requirements.txt"
fi

say "Verifying imports"
PYTHONPATH="$ROOT/src" python - <<'PY'
import PySide6, sqlalchemy, requests, dns.resolver, reportlab, matplotlib  # noqa: F401
import cyberprofile
print("CyberProfile", cyberprofile.__version__, "- all dependencies import correctly")
PY

if ! command -v nmap >/dev/null; then
  echo "Note: nmap is not installed; the Network Scanner page will be disabled (sudo apt install nmap)."
fi

if [[ $DESKTOP -eq 1 ]]; then
  say "Creating application-menu entry"
  APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
  mkdir -p "$APPS"
  cat > "$APPS/cyberprofile.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=CyberProfile
Comment=Authorized cybersecurity assessment toolkit
Exec=$ROOT/run.sh
Icon=$ROOT/assets/icon.svg
Terminal=false
Categories=Network;Security;
EOF
fi

say "Done. Start the application with: $ROOT/run.sh"
