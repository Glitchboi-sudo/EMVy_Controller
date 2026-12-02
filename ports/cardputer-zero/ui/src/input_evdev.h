// input_evdev — indev keypad LVGL leyendo el teclado del Cardputer Zero por evdev.
// El driver tca8418c del kernel ya resuelve la capa Fn (Fn+F/X→Arriba/Abajo,
// Fn+Z/C→Izq/Der), así que desde userspace llegan keycodes estándar
// (KEY_UP=103, KEY_DOWN=108, KEY_ENTER=28, KEY_ESC=1, KEY_TAB=15…). Mapeamos:
//   Arriba→PREV, Abajo→NEXT (navegación de grupo/lista), Enter→ENTER,
//   Izq/Der→LEFT/RIGHT, Tab→(Shift?PREV:NEXT). ESC NO se envía a LVGL: invoca el
//   callback "atrás" de la app (volver de pantalla). Dispositivo: $EMVY_KBD_DEV o
//   /dev/input/cardputer-zero-internal (override para inyección de prueba por uinput).
#pragma once

#include "lvgl.h"
#include <functional>

namespace input {

// Crea el indev keypad y lo asocia al display. Devuelve nullptr si no abre el
// dispositivo (la UI sigue usable sin teclado, p.ej. solo-socket).
lv_indev_t* create_keypad(lv_display_t* display);

// Callback global de "atrás" (tecla ESC). La app lo usa para hacer pop de pantalla.
void set_back_cb(std::function<void()> cb);

}  // namespace input
