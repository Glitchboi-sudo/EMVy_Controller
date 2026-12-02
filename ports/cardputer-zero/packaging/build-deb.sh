#!/bin/bash
# build-deb.sh — arma el .deb de EMVy Controller para el Cardputer Zero (arm64).
# Pensado para correr EN el dispositivo (dpkg-deb nativo, arquitectura correcta).
# Plan de dependencias: Debian Depends (python3 + python3-serial) + el paquete
# propio `emvy` vendorizado bajo /usr/lib/emvy-zero/site (código nuestro, sin
# cierre de terceros: la ruta BomberCat sólo usa pyserial, que trae Debian 13).
#
# Variables (con valores por defecto para el layout de ~/emvy-zero en el Zero):
#   VERSION   versión del paquete           (0.1.0)
#   ARCH      arquitectura dpkg             (arm64)
#   SRC_EMVY  fuente del paquete emvy       (~/emvy-zero/emvy)
#   UI_BIN    binario LVGL ya compilado     (~/emvy-zero/ui/build/emvy-zero-ui)
#   SUP       supervisor emvyd.py           (~/emvy-zero/supervisor/emvyd.py)
#   PKGDIR    dir de estos assets           (el dir de este script)
#   OUT       .deb de salida                (./emvy-zero_<ver>_<arch>.deb)
set -euo pipefail
umask 022

VERSION="${VERSION:-0.1.0}"
ARCH="${ARCH:-arm64}"
PKGDIR="${PKGDIR:-$(cd "$(dirname "$0")" && pwd)}"
SRC_EMVY="${SRC_EMVY:-$HOME/emvy-zero/emvy}"
UI_BIN="${UI_BIN:-$HOME/emvy-zero/ui/build/emvy-zero-ui}"
SUP="${SUP:-$HOME/emvy-zero/supervisor/emvyd.py}"
OUT="${OUT:-$PWD/emvy-zero_${VERSION}_${ARCH}.deb}"

for f in "$UI_BIN" "$SUP" "$PKGDIR/emvy-zero.desktop" "$PKGDIR/emvy-zero.launch.sh" \
         "$PKGDIR/emvy-zero.png" "$PKGDIR/control.in"; do
    [ -e "$f" ] || { echo "FALTA: $f" >&2; exit 1; }
done
[ -d "$SRC_EMVY" ] || { echo "FALTA dir emvy: $SRC_EMVY" >&2; exit 1; }

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
ROOT="$STAGE/emvy-zero"

mkdir -p "$ROOT/DEBIAN" \
         "$ROOT/usr/bin" \
         "$ROOT/usr/lib/emvy-zero/site" \
         "$ROOT/usr/lib/emvy-zero/supervisor" \
         "$ROOT/usr/share/APPLaunch/applications" \
         "$ROOT/usr/share/APPLaunch/bin" \
         "$ROOT/usr/share/APPLaunch/share/images" \
         "$ROOT/usr/share/doc/emvy-zero"

# --- binario UI (arm64, LVGL estático) ---
install -m 0755 "$UI_BIN" "$ROOT/usr/bin/emvy-zero-ui"
strip "$ROOT/usr/bin/emvy-zero-ui" 2>/dev/null || true

# --- lanzador APPLaunch + .desktop + icono ---
install -m 0755 "$PKGDIR/emvy-zero.launch.sh" "$ROOT/usr/share/APPLaunch/bin/emvy-zero"
install -m 0644 "$PKGDIR/emvy-zero.desktop" "$ROOT/usr/share/APPLaunch/applications/emvy-zero.desktop"
install -m 0644 "$PKGDIR/emvy-zero.png" "$ROOT/usr/share/APPLaunch/share/images/emvy-zero.png"

# --- supervisor ---
install -m 0644 "$SUP" "$ROOT/usr/lib/emvy-zero/supervisor/emvyd.py"

# --- paquete emvy vendorizado (sin __pycache__, tests ni MCP) ---
# El Zero no expone el servidor MCP (es para clientes de escritorio/agentes): se
# excluye de la imagen para no cargar la dependencia opcional ni superficie extra.
cp -a "$SRC_EMVY" "$ROOT/usr/lib/emvy-zero/site/emvy"
find "$ROOT/usr/lib/emvy-zero/site" -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
rm -f "$ROOT/usr/lib/emvy-zero/site/emvy/integrations/mcp_server.py"
chmod -R go-w "$ROOT/usr/lib/emvy-zero/site"

# --- bytecode (arranque frío más rápido; archivos de solo-lectura) ---
python3 -m compileall -q --invalidation-mode unchecked-hash \
    "$ROOT/usr/lib/emvy-zero/site" "$ROOT/usr/lib/emvy-zero/supervisor" || true

# --- doc/licencia ---
if [ -f "$PKGDIR/../../../LICENSE" ]; then
    install -m 0644 "$PKGDIR/../../../LICENSE" "$ROOT/usr/share/doc/emvy-zero/LICENSE" 2>/dev/null || true
fi
cat > "$ROOT/usr/share/doc/emvy-zero/README.Debian" <<EOF
EMVy Controller (port Cardputer Zero) $VERSION
UI LVGL (/usr/bin/emvy-zero-ui) + supervisor emvyd
(/usr/lib/emvy-zero/supervisor/emvyd.py) sobre el paquete emvy vendorizado en
/usr/lib/emvy-zero/site. Lanzador: /usr/share/APPLaunch/bin/emvy-zero.
Sólo para pruebas de seguridad autorizadas (tarjetas propias/laboratorio).
EOF

# --- control ---
sed -e "s/@VERSION@/$VERSION/" -e "s/@ARCH@/$ARCH/" "$PKGDIR/control.in" > "$ROOT/DEBIAN/control"

# --- construir (dpkg-deb real: entradas de directorio correctas) ---
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT"
echo "OK -> $OUT"
dpkg-deb --info "$OUT" | sed -n '1,20p'
echo "--- contents ---"
dpkg-deb --contents "$OUT"
