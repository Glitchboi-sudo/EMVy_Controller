#include "input_evdev.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <utility>

#include <fcntl.h>
#include <unistd.h>
#include <linux/input.h>

namespace input {
namespace {

std::function<void()> g_back_cb;

struct Keypad {
    int fd = -1;
    bool shift = false;
    uint32_t last_key = 0;
    lv_indev_state_t last_state = LV_INDEV_STATE_RELEASED;
    std::deque<std::pair<uint32_t, bool>> q;   // (key LVGL, pressed)
};

// code evdev → tecla LVGL (0 = ignorar). ESC se trata aparte (back).
uint32_t translate(uint16_t code, bool shift) {
    switch (code) {
        case KEY_UP:        return LV_KEY_PREV;   // arriba = foco anterior
        case KEY_DOWN:      return LV_KEY_NEXT;   // abajo  = foco siguiente
        case KEY_LEFT:      return LV_KEY_LEFT;
        case KEY_RIGHT:     return LV_KEY_RIGHT;
        case KEY_ENTER:
        case KEY_KPENTER:   return LV_KEY_ENTER;
        case KEY_TAB:       return shift ? LV_KEY_PREV : LV_KEY_NEXT;
        case KEY_BACKSPACE: return LV_KEY_BACKSPACE;
        case KEY_HOME:      return LV_KEY_HOME;
        case KEY_END:       return LV_KEY_END;
        default:            return 0;
    }
}

void drain(Keypad* kp) {
    if (kp->fd < 0) return;
    struct input_event ev;
    // Lote acotado para no monopolizar el frame LVGL.
    for (int budget = 0; budget < 64; ++budget) {
        ssize_t n = ::read(kp->fd, &ev, sizeof(ev));
        if (n != (ssize_t)sizeof(ev)) break;      // EAGAIN / parcial → fin del lote
        if (ev.type != EV_KEY) continue;
        if (ev.code == KEY_LEFTSHIFT || ev.code == KEY_RIGHTSHIFT) {
            kp->shift = (ev.value != 0);
            continue;
        }
        if (ev.value == 2) continue;               // repeat del kernel: LVGL lleva el suyo
        bool pressed = (ev.value == 1);
        if (ev.code == KEY_ESC) {                   // ESC = atrás (solo en el flanco de pulsar)
            if (pressed && g_back_cb) g_back_cb();
            continue;
        }
        uint32_t k = translate(ev.code, kp->shift);
        if (k) kp->q.emplace_back(k, pressed);
    }
}

void read_cb(lv_indev_t* indev, lv_indev_data_t* data) {
    Keypad* kp = static_cast<Keypad*>(lv_indev_get_user_data(indev));
    if (!kp) { data->state = LV_INDEV_STATE_RELEASED; data->continue_reading = false; return; }
    if (kp->q.empty()) drain(kp);
    if (!kp->q.empty()) {
        auto edge = kp->q.front();
        kp->q.pop_front();
        kp->last_key = edge.first;
        kp->last_state = edge.second ? LV_INDEV_STATE_PRESSED : LV_INDEV_STATE_RELEASED;
    }
    data->key = kp->last_key;
    data->state = kp->last_state;
    data->continue_reading = !kp->q.empty();       // drena todos los flancos en un frame
}

}  // namespace

lv_indev_t* create_keypad(lv_display_t* display) {
    const char* path = std::getenv("EMVY_KBD_DEV");
    if (!path || !*path) path = "/dev/input/cardputer-zero-internal";
    int fd = ::open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return nullptr;

    Keypad* kp = new Keypad();
    kp->fd = fd;

    lv_indev_t* indev = lv_indev_create();
    lv_indev_set_type(indev, LV_INDEV_TYPE_KEYPAD);
    lv_indev_set_read_cb(indev, read_cb);
    lv_indev_set_user_data(indev, kp);
    lv_indev_set_display(indev, display);
    return indev;
}

void set_back_cb(std::function<void()> cb) { g_back_cb = std::move(cb); }

}  // namespace input
