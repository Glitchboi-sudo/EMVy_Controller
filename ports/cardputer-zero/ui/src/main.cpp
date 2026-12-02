// emvy-zero-ui — punto de entrada: inicializa LVGL sobre fbdev /dev/fb0, el
// teclado por evdev y la App (gestor de pantallas). El bucle principal drena el
// socket del supervisor y corre el scheduler de LVGL. Ver ui.cpp para las pantallas.
#include "lvgl.h"
#include "src/drivers/display/fb/lv_linux_fbdev.h"
#include "ui.h"
#include "input_evdev.h"

#include <csignal>
#include <cstdint>
#include <ctime>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int) { g_stop = 1; }

static uint32_t tick_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint32_t>(ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000ULL);
}

int main() {
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    lv_init();
    lv_tick_set_cb(tick_ms);

    lv_display_t* disp = lv_linux_fbdev_create();
    lv_linux_fbdev_set_file(disp, "/dev/fb0");

    lv_indev_t* kbd = input::create_keypad(disp);

    App app;
    app.start(kbd);

    while (!g_stop) {
        app.tick();                 // drena el socket NDJSON del supervisor
        lv_timer_handler();         // dibujo + navegación del grupo (teclado)
        usleep(5000);
    }
    return 0;
}
