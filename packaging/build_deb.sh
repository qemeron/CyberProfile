#!/usr/bin/env bash
# Build a .deb from the PyInstaller output (optional).
# Prerequisite: pyinstaller packaging/cyberprofile.spec --noconfirm   (creates dist/CyberProfile/)
# Usage: packaging/build_deb.sh [version]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-1.0.0}"
BUNDLE="$ROOT/dist/CyberProfile"
PKG="$ROOT/build/deb/cyberprofile_${VERSION}_amd64"

[[ -d "$BUNDLE" ]] || { echo "Missing $BUNDLE - run PyInstaller first." >&2; exit 1; }
command -v dpkg-deb >/dev/null || { echo "dpkg-deb not found (sudo apt install dpkg-dev)." >&2; exit 1; }

rm -rf "$PKG"
mkdir -p "$PKG/DEBIAN" "$PKG/opt/cyberprofile" "$PKG/usr/bin" \
         "$PKG/usr/share/applications" "$PKG/usr/share/icons/hicolor/scalable/apps"

cp -a "$BUNDLE/." "$PKG/opt/cyberprofile/"
cp "$ROOT/assets/icon.svg" "$PKG/usr/share/icons/hicolor/scalable/apps/cyberprofile.svg"
cp "$ROOT/packaging/cyberprofile.desktop" "$PKG/usr/share/applications/cyberprofile.desktop"

cat > "$PKG/usr/bin/cyberprofile" <<'EOF'
#!/bin/sh
exec /opt/cyberprofile/CyberProfile "$@"
EOF
chmod 755 "$PKG/usr/bin/cyberprofile"

cat > "$PKG/DEBIAN/control" <<EOF
Package: cyberprofile
Version: $VERSION
Section: net
Priority: optional
Architecture: amd64
Depends: libc6, libegl1, libxkbcommon-x11-0, libxcb-cursor0, libxcb-icccm4, libxcb-image0, libxcb-keysyms1, libxcb-render-util0, libxcb-shape0, libxcb-xinerama0
Recommends: nmap
Maintainer: CyberProfile Maintainers <noreply@example.invalid>
Description: Cybersecurity toolkit for authorized assessments
 OSINT, email security, network scanning (Nmap), web security checks,
 CVE intelligence and PDF reporting. Use only on systems you are
 authorized to test.
EOF

dpkg-deb --build --root-owner-group "$PKG" "$ROOT/dist/cyberprofile_${VERSION}_amd64.deb"
echo "Built dist/cyberprofile_${VERSION}_amd64.deb"
