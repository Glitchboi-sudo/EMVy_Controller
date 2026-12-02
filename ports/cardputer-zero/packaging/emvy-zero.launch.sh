#!/bin/sh
# Lanzador de EMVy Controller para APPLaunch (Cardputer Zero).
# Arranca el supervisor emvyd (dueño del puerto serie del BomberCat) como el
# usuario, luego entrega la pantalla/teclado a la UI LVGL. Al salir la UI, para
# el supervisor. APPLaunch invoca este script (Terminal=false → fb0 + teclado).
set -eu

SITE=/usr/lib/emvy-zero/site
SUP=/usr/lib/emvy-zero/supervisor/emvyd.py
UI=/usr/bin/emvy-zero-ui

# El socket del supervisor vive bajo XDG_RUNTIME_DIR (APPLaunch lo fija en la
# sesión gráfica); emvyd y la UI resuelven la misma ruta. No corras como root
# (emvyd lo rechaza); APPLaunch ya ejecuta como el usuario.
export PYTHONPATH="$SITE"

# Supervisor en segundo plano (python vendorizado, -s ignora el site del usuario).
/usr/bin/python3 -s "$SUP" >"${TMPDIR:-/tmp}/emvy-zero-emvyd.log" 2>&1 &
EMVYD=$!

# Al terminar (salga como salga la UI), baja el supervisor.
trap 'kill "$EMVYD" 2>/dev/null || true' EXIT INT TERM

# UI en primer plano: toma fb0 + teclado. Cuando vuelve, el trap limpia emvyd.
"$UI"
