#include "ui.h"
#include "input_evdev.h"

#include <cstdint>
#include <cstdio>
#include <cstring>

// Paleta EMVy (compartida con GUI/TUI).
#define COL_BG      0x0F172A
#define COL_PANEL   0x1B2336
#define COL_ACCENT  0x22C55E
#define COL_TEXT    0xF8FAFC
#define COL_MUTED   0x94A3B8
#define COL_AMBER   0xF59E0B
#define COL_RED     0xEF4444

namespace {
App* g_app = nullptr;

// Transliteración a ASCII para el display: las fuentes Montserrat integradas no
// traen glifos acentuados (saldrían como □). Convierte las secuencias UTF-8 más
// comunes del español/símbolos a ASCII; deja intactos los glifos LV_SYMBOL (0xEF…)
// y el punto medio "·" (0xC2 0xB7). Los datos del backend se conservan tal cual;
// esto es sólo presentación en la pantalla de 320×170.
std::string ascii(const std::string& s) {
    static const struct { const char* u; const char* a; } map[] = {
        {"\xC3\xA1", "a"}, {"\xC3\xA9", "e"}, {"\xC3\xAD", "i"}, {"\xC3\xB3", "o"},
        {"\xC3\xBA", "u"}, {"\xC3\xBC", "u"}, {"\xC3\xB1", "n"},
        {"\xC3\x81", "A"}, {"\xC3\x89", "E"}, {"\xC3\x8D", "I"}, {"\xC3\x93", "O"},
        {"\xC3\x9A", "U"}, {"\xC3\x91", "N"},
        {"\xC2\xBF", "?"}, {"\xC2\xA1", "!"}, {"\xC2\xB7", "-"},  // "·" no está en Montserrat-10
        {"\xE2\x80\xA6", "..."}, {"\xE2\x80\x93", "-"}, {"\xE2\x80\x94", "-"},
        {"\xE2\x97\x8F", "*"}, {"\xE2\x9C\x93", "+"}, {"\xE2\x9C\x97", "x"}, {"\xE2\x9A\xA0", "!"},
    };
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        bool hit = false;
        for (const auto& m : map) {
            size_t ln = strlen(m.u);
            if (s.compare(i, ln, m.u) == 0) { out += m.a; i += ln; hit = true; break; }
        }
        if (!hit) { out.push_back(s[i]); ++i; }
    }
    return out;
}

// Empaqueta/desempaqueta (acción<<16 | índice) en el user_data del botón.
void* pack(int action, int index) {
    return (void*)(intptr_t)(((action & 0xFFFF) << 16) | (index & 0xFFFF));
}
void unpack(void* p, int& action, int& index) {
    intptr_t v = (intptr_t)p;
    action = (int)((v >> 16) & 0xFFFF);
    index = (int)(v & 0xFFFF);
}
}  // namespace

// --------------------------------------------------------------------------- //
// scaffold
// --------------------------------------------------------------------------- //
lv_obj_t* App::make_screen() {
    lv_obj_t* scr = lv_obj_create(nullptr);
    lv_obj_set_style_bg_color(scr, lv_color_hex(COL_BG), 0);
    lv_obj_set_style_bg_opa(scr, LV_OPA_COVER, 0);
    lv_obj_set_style_pad_all(scr, 0, 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_set_scrollbar_mode(scr, LV_SCROLLBAR_MODE_OFF);

    // barra inferior (hint / detalle) — una línea con scroll para textos largos.
    bottom_ = lv_label_create(scr);
    lv_label_set_long_mode(bottom_, LV_LABEL_LONG_SCROLL_CIRCULAR);
    lv_obj_set_width(bottom_, 312);
    lv_obj_set_style_text_color(bottom_, lv_color_hex(COL_MUTED), 0);
    lv_obj_set_style_text_font(bottom_, &lv_font_montserrat_10, 0);
    lv_obj_align(bottom_, LV_ALIGN_BOTTOM_LEFT, 4, -2);
    lv_label_set_text(bottom_, "");
    return scr;
}

void App::title(lv_obj_t* scr, const char* txt) {
    lv_obj_t* t = lv_label_create(scr);
    lv_label_set_text(t, ascii(txt).c_str());
    lv_obj_set_style_text_color(t, lv_color_hex(COL_ACCENT), 0);
    lv_obj_set_style_text_font(t, &lv_font_montserrat_16, 0);
    lv_obj_align(t, LV_ALIGN_TOP_MID, 0, 2);
}

lv_obj_t* App::make_list(lv_obj_t* scr) {
    lv_obj_t* list = lv_list_create(scr);
    lv_obj_set_pos(list, 2, 22);
    lv_obj_set_size(list, 316, 128);
    lv_obj_set_style_bg_color(list, lv_color_hex(COL_PANEL), 0);
    lv_obj_set_style_border_width(list, 0, 0);
    lv_obj_set_style_pad_all(list, 2, 0);
    lv_obj_set_style_radius(list, 6, 0);
    lv_obj_set_style_text_font(list, &lv_font_montserrat_12, 0);
    lv_obj_set_scrollbar_mode(list, LV_SCROLLBAR_MODE_AUTO);
    return list;
}

lv_obj_t* App::add_item(lv_obj_t* list, lv_group_t* grp, const char* txt, int action, int index) {
    lv_obj_t* btn = lv_list_add_button(list, nullptr, ascii(txt).c_str());
    lv_obj_set_style_bg_color(btn, lv_color_hex(COL_PANEL), 0);
    lv_obj_set_style_text_color(btn, lv_color_hex(COL_TEXT), 0);
    lv_obj_set_style_bg_color(btn, lv_color_hex(COL_ACCENT), LV_STATE_FOCUSED);
    lv_obj_set_style_text_color(btn, lv_color_hex(COL_BG), LV_STATE_FOCUSED);
    lv_obj_set_style_pad_ver(btn, 4, 0);
    lv_obj_set_user_data(btn, pack(action, index));
    lv_obj_add_event_cb(btn, item_cb, LV_EVENT_CLICKED, nullptr);
    if (grp) lv_group_add_obj(grp, btn);
    return btn;
}

void App::set_bottom(const std::string& txt) {
    if (bottom_) lv_label_set_text(bottom_, ascii(txt).c_str());
}

// --------------------------------------------------------------------------- //
// pila de pantallas
// --------------------------------------------------------------------------- //
void App::push(int id, lv_obj_t* scr, lv_group_t* grp) {
    Frame f{scr, grp, id, bottom_, list_, emu_log_};
    stack_.push_back(f);
    lv_screen_load(scr);
    if (indev_) lv_indev_set_group(indev_, grp);
}

void App::back() {
    if (stack_.size() <= 1) return;               // Inicio no se cierra
    Frame f = stack_.back();
    if (f.id == SCR_EMU_LOG) {                     // al salir de emulación, detenerla
        sup_.send_intent(emu_kind_ == "ndef" ? "{\"intent\":\"emu.ndef.stop\"}"
                                              : "{\"intent\":\"emu.emv.stop\"}");
    }
    stack_.pop_back();
    lv_group_t* grp = f.grp;
    lv_obj_delete(f.scr);
    if (grp) lv_group_delete(grp);
    Frame& t = stack_.back();
    bottom_ = t.bottom;
    list_ = t.list;
    emu_log_ = t.log;
    lv_screen_load(t.scr);
    if (indev_) lv_indev_set_group(indev_, t.grp);
}

// --------------------------------------------------------------------------- //
// pantallas
// --------------------------------------------------------------------------- //
void App::open_home() {
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    title(scr, "EMVy  \xC2\xB7  Zero");

    // estado del BomberCat (persistente; Inicio es el fondo de la pila)
    home_status_ = lv_label_create(scr);
    lv_label_set_long_mode(home_status_, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(home_status_, 312);
    lv_obj_set_style_text_color(home_status_, lv_color_hex(COL_MUTED), 0);
    lv_obj_set_style_text_font(home_status_, &lv_font_montserrat_10, 0);
    lv_obj_align(home_status_, LV_ALIGN_TOP_LEFT, 4, 22);
    lv_label_set_text(home_status_, "Conectando a emvyd...");

    lv_obj_t* list = lv_list_create(scr);
    lv_obj_set_pos(list, 2, 44);
    lv_obj_set_size(list, 316, 106);
    lv_obj_set_style_bg_color(list, lv_color_hex(COL_PANEL), 0);
    lv_obj_set_style_border_width(list, 0, 0);
    lv_obj_set_style_pad_all(list, 2, 0);
    lv_obj_set_style_radius(list, 6, 0);
    lv_obj_set_style_text_font(list, &lv_font_montserrat_12, 0);
    add_item(list, grp, LV_SYMBOL_SD_CARD "  Capturar / Explorar", ACT_OPEN_EXPLORE, 0);
    add_item(list, grp, LV_SYMBOL_COPY "  Dump crudo (ISO 7816)", ACT_DUMP_RAW, 0);
    add_item(list, grp, LV_SYMBOL_PLAY "  Emular (EMV / NDEF)", ACT_OPEN_EMU, 0);
    add_item(list, grp, LV_SYMBOL_EDIT "  Escritura / Personalizar", ACT_OPEN_WRITE, 0);
    add_item(list, grp, LV_SYMBOL_SHUFFLE "  Mutaciones (ATRIUM)", ACT_OPEN_MUT, 0);
    add_item(list, grp, LV_SYMBOL_EYE_OPEN "  Intel de tarjeta", ACT_OPEN_INTEL, 0);
    add_item(list, grp, LV_SYMBOL_LOOP "  Criptograma / replay", ACT_CRYPTO, 0);
    add_item(list, grp, LV_SYMBOL_SETTINGS "  Perfil de terminal", ACT_OPEN_PROFILE, 0);
    add_item(list, grp, LV_SYMBOL_SAVE "  Capturas pcap (TX)", ACT_OPEN_PCAP, 0);
    add_item(list, grp, LV_SYMBOL_WARNING "  Fuzzing de terminal", ACT_OPEN_FUZZ, 0);
    add_item(list, grp, LV_SYMBOL_REFRESH "  Reiniciar BomberCat", ACT_DEV_REBOOT, 0);

    list_ = nullptr;
    push(SCR_HOME, scr, grp);
    set_bottom("Fn+F/X: mover \xC2\xB7 Enter: abrir");
}

void App::open_explore(bool raw) {
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    title(scr, raw ? "Dump crudo (ISO 7816)" : "Capturar / Explorar");
    list_ = make_list(scr);
    tlv_rows_.clear();
    push(SCR_EXPLORE, scr, grp);
    set_bottom("Capturando por BomberCat\xE2\x80\xA6");
    sup_.send_intent(raw ? "{\"intent\":\"card.capture\",\"raw\":true}"
                         : "{\"intent\":\"card.capture\",\"mode\":\"auto\"}");
}

void App::open_emu_menu() {
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    title(scr, "Emular");
    lv_obj_t* list = make_list(scr);
    add_item(list, grp, LV_SYMBOL_PLAY "  EMV: Visa de prueba", ACT_EMU_EMV, 0);
    add_item(list, grp, LV_SYMBOL_SD_CARD "  EMV: tarjeta en RAM", ACT_EMU_CARDS, 0);
    add_item(list, grp, LV_SYMBOL_DOWNLOAD "  Escanear tarjeta -> RAM", ACT_SCAN_RAM, 0);
    add_item(list, grp, LV_SYMBOL_PLAY "  EMV: desde RAM BomberCat", ACT_EMU_RAM, 0);
    add_item(list, grp, LV_SYMBOL_PLAY "  NDEF: tag de prueba", ACT_EMU_NDEF, 0);
    list_ = nullptr;
    push(SCR_EMU_MENU, scr, grp);
    set_bottom("Presenta una tarjeta/tag al lector o POS");
}

void App::open_emu_log(const std::string& kind, const std::string& start_intent) {
    emu_kind_ = kind;
    emu_buf_.clear();
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    title(scr, kind == "ndef" ? "Emular NDEF" : "Emular EMV");

    lv_obj_t* box = lv_obj_create(scr);
    lv_obj_set_pos(box, 2, 22);
    lv_obj_set_size(box, 316, 128);
    lv_obj_set_style_bg_color(box, lv_color_hex(COL_PANEL), 0);
    lv_obj_set_style_border_width(box, 0, 0);
    lv_obj_set_style_pad_all(box, 4, 0);
    lv_obj_set_style_radius(box, 6, 0);

    emu_log_ = lv_label_create(box);
    lv_label_set_long_mode(emu_log_, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(emu_log_, 300);
    lv_obj_set_style_text_color(emu_log_, lv_color_hex(COL_TEXT), 0);
    lv_obj_set_style_text_font(emu_log_, &lv_font_montserrat_12, 0);
    lv_label_set_text(emu_log_, "Iniciando...");

    list_ = nullptr;
    push(SCR_EMU_LOG, scr, grp);
    set_bottom("Esc: detener y volver");
    sup_.send_intent(start_intent);
}

void App::open_fuzz_menu() {
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    title(scr, "Fuzzing");
    lv_obj_t* list = make_list(scr);
    add_item(list, grp, LV_SYMBOL_LIST "  Banda magn\xC3\xA9tica", ACT_FUZZ_CAT, 0);
    add_item(list, grp, LV_SYMBOL_LIST "  Registro EMV", ACT_FUZZ_CAT, 1);
    add_item(list, grp, LV_SYMBOL_LIST "  NDEF (tag NFC)", ACT_FUZZ_CAT, 2);
    list_ = nullptr;
    push(SCR_FUZZ_MENU, scr, grp);
    set_bottom("Plantillas para probar lectores/POS");
}

void App::open_fuzz_list(int cat) {
    fuzz_cat_ = cat;
    fuzz_items_.clear();
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    const char* names[] = {"Fuzz: Banda", "Fuzz: EMV", "Fuzz: NDEF"};
    title(scr, names[cat < 0 || cat > 2 ? 0 : cat]);
    list_ = make_list(scr);
    push(SCR_FUZZ_LIST, scr, grp);
    set_bottom("Cargando plantillas\xE2\x80\xA6");
    const char* intents[] = {"{\"intent\":\"fuzz.track.list\"}",
                             "{\"intent\":\"fuzz.emv.list\"}",
                             "{\"intent\":\"fuzz.ndef.list\"}"};
    sup_.send_intent(intents[cat < 0 || cat > 2 ? 0 : cat]);
}

void App::open_cards() {
    cards_items_.clear();
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    title(scr, "Tarjetas en RAM");
    list_ = make_list(scr);
    emu_log_ = nullptr;
    push(SCR_CARDS, scr, grp);
    set_bottom("Cargando...");
    sup_.send_intent("{\"intent\":\"cards.list\"}");
}

// Pantalla genérica de texto desplazable (análisis, mutaciones, fingerprint,
// vista previa / resultado de escritura). Envía start_intent y los events con
// `lines[]` la rellenan (set_text_from_lines / on_fingerprint / write.result).
void App::open_text(const char* ttl, const std::string& start_intent, const char* hint) {
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    title(scr, ttl);

    lv_obj_t* box = lv_obj_create(scr);
    lv_obj_set_pos(box, 2, 22);
    lv_obj_set_size(box, 316, 128);
    lv_obj_set_style_bg_color(box, lv_color_hex(COL_PANEL), 0);
    lv_obj_set_style_border_width(box, 0, 0);
    lv_obj_set_style_pad_all(box, 4, 0);
    lv_obj_set_style_radius(box, 6, 0);

    emu_log_ = lv_label_create(box);   // reutiliza el label de scroll
    lv_label_set_long_mode(emu_log_, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(emu_log_, 300);
    lv_obj_set_style_text_color(emu_log_, lv_color_hex(COL_TEXT), 0);
    lv_obj_set_style_text_font(emu_log_, &lv_font_montserrat_12, 0);
    lv_label_set_text(emu_log_, "...");

    list_ = nullptr;
    push(SCR_TEXT, scr, grp);
    set_bottom(hint);
    if (!start_intent.empty()) sup_.send_intent(start_intent);
}

void App::open_write_menu() {
    write_items_.clear();
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    title(scr, "Escritura / Personalizar");
    list_ = make_list(scr);
    push(SCR_WRITE_MENU, scr, grp);
    set_bottom("Elige un preset de tarjeta de prueba");
    sup_.send_intent("{\"intent\":\"write.presets\"}");
}

void App::open_write_confirm(int presetIndex) {
    write_sel_ = presetIndex;
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    std::string lbl = (presetIndex >= 0 && presetIndex < (int)write_items_.size())
                      ? write_items_[presetIndex].get_str("label", "preset") : "preset";
    title(scr, ("Perso: " + lbl).c_str());
    lv_obj_t* list = make_list(scr);
    add_item(list, grp, LV_SYMBOL_EYE_OPEN "  Vista previa del registro", ACT_WRITE_PREVIEW, 0);
    add_item(list, grp, LV_SYMBOL_EDIT "  Escribir en la tarjeta", ACT_WRITE_DO, 0);
    list_ = nullptr;
    push(SCR_WRITE_CONFIRM, scr, grp);
    set_bottom("UPDATE RECORD sfi=1 rec=1 (tarjeta reescribible)");
}

void App::open_mut_menu() {
    mut_items_.clear();
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    title(scr, "Mutaciones (ATRIUM)");
    list_ = make_list(scr);
    push(SCR_MUT_MENU, scr, grp);
    set_bottom("Playbooks COMBO sobre la captura - Enter: preview");
    sup_.send_intent("{\"intent\":\"mut.list\"}");
}

void App::open_profile_menu() {
    profile_items_.clear();
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    title(scr, "Perfil de terminal");
    list_ = make_list(scr);
    push(SCR_PROFILE_MENU, scr, grp);
    set_bottom("Aplica un preset (afecta GPO en captura)");
    sup_.send_intent("{\"intent\":\"profiles.list\"}");
}

void App::open_pcap_menu() {
    lv_obj_t* scr = make_screen();
    lv_group_t* grp = lv_group_create();
    title(scr, "Capturas pcap");
    lv_obj_t* list = make_list(scr);
    add_item(list, grp, LV_SYMBOL_EYE_OPEN "  Estado / ruta del .pcap", ACT_PCAP_STATUS, 0);
    add_item(list, grp, LV_SYMBOL_FILE "  Nuevo archivo .pcap", ACT_PCAP_NEW, 0);
    list_ = nullptr;
    push(SCR_PCAP_MENU, scr, grp);
    set_bottom("Graba TODA transaccion (APDU+emu) a Wireshark");
}

// --------------------------------------------------------------------------- //
// eventos del socket
// --------------------------------------------------------------------------- //
void App::on_device(const JsonValue& v) {
    if (!home_status_) return;
    std::string txt;
    if (!v.get_bool("present", false)) {
        txt = "BomberCat: NO detectado (/dev/ttyACM*)";
    } else {
        std::string fw = v.get_str("fw", "?");
        std::string role = v.get_str("role", "?");
        std::string st = v.get_str("state", "?");
        txt = "BomberCat " + fw + " \xC2\xB7 " + role + " \xC2\xB7 " + st;
    }
    lv_label_set_text(home_status_, ascii(txt).c_str());
}

void App::on_card(const JsonValue& v) {
    if (top_id() != SCR_EXPLORE || !list_) return;
    tlv_rows_.clear();
    lv_obj_clean(list_);
    lv_group_t* grp = stack_.back().grp;

    // acción destacada: analizar seguridad de la captura
    add_item(list_, grp, LV_SYMBOL_EYE_OPEN "  Analizar seguridad", ACT_ANALYZE, 0);

    const JsonValue* flags = v.find("flags");
    if (flags && flags->type == JsonValue::Arr && !flags->arr.empty()) {
        for (const auto& f : flags->arr)
            lv_list_add_text(list_, ascii(std::string(LV_SYMBOL_WARNING " ") + f.str).c_str());
    }

    const JsonValue* apps = v.find("apps");
    int nodes = 0;
    if (apps && apps->type == JsonValue::Arr) {
        for (const auto& app : apps->arr) {
            std::string hdr = app.get_str("scheme", "");
            std::string aid = app.get_str("aid", "");
            std::string label = app.get_str("label", "");
            std::string head = (hdr.empty() ? "APP" : hdr);
            if (!label.empty()) head += " \xC2\xB7 " + label;
            if (!aid.empty()) head += "  [" + aid + "]";
            lv_list_add_text(list_, ascii(head).c_str());
            const JsonValue* ch = app.find("children");
            if (ch && ch->type == JsonValue::Arr) {
                for (const auto& node : ch->arr) {
                    std::string tag = node.get_str("tag", "");
                    std::string name = node.get_str("name", "");
                    std::string row = (tag.empty() ? "" : tag + " ") + (name.empty() ? "(sin nombre)" : name);
                    FlatTlv ft;
                    ft.label = row;
                    ft.hex = node.get_str("hex", "");
                    ft.ascii = node.get_str("ascii", "");
                    ft.fmt = node.get_str("fmt", "");
                    add_item(list_, grp, (" " + row).c_str(), ACT_TLV, (int)tlv_rows_.size());
                    tlv_rows_.push_back(ft);
                    ++nodes;
                }
            }
        }
    }
    if (nodes == 0 && (!apps || apps->arr.empty()))
        lv_list_add_text(list_, "Captura vacia");
    char buf[72];
    snprintf(buf, sizeof(buf), "%d nodo(s) \xC2\xB7 guardada en RAM (%d) \xC2\xB7 Enter: ver",
             nodes, (int)v.get_int("saved", 0));
    set_bottom(buf);
}

void App::on_emu(const JsonValue& v) {
    if (top_id() != SCR_EMU_LOG && top_id() != SCR_FUZZ_LIST) return;
    std::string line = v.get_str("line", "");
    if (line.empty()) return;
    if (top_id() == SCR_FUZZ_LIST) { set_bottom(line); return; }
    if (!emu_log_) return;
    emu_buf_ += line;
    emu_buf_ += "\n";
    if (emu_buf_.size() > 3000) emu_buf_.erase(0, emu_buf_.size() - 3000);
    lv_label_set_text(emu_log_, ascii(emu_buf_).c_str());
    lv_obj_t* box = lv_obj_get_parent(emu_log_);
    if (box) lv_obj_scroll_to_y(box, 100000, LV_ANIM_OFF);
}

void App::on_fuzz_list(const JsonValue& v) {
    if (top_id() != SCR_FUZZ_LIST || !list_) return;
    const JsonValue* items = v.find("items");
    fuzz_items_.clear();
    lv_obj_clean(list_);
    lv_group_t* grp = stack_.back().grp;
    if (items && items->type == JsonValue::Arr) {
        for (const auto& it : items->arr) {
            std::string ttl = it.get_str("title", it.get_str("id", "?"));
            add_item(list_, grp, ttl.c_str(), ACT_FUZZ_ITEM, (int)fuzz_items_.size());
            fuzz_items_.push_back(it);
        }
    }
    char buf[48];
    snprintf(buf, sizeof(buf), "%d plantilla(s) \xC2\xB7 Enter: disparar", (int)fuzz_items_.size());
    set_bottom(buf);
}

void App::on_cards(const JsonValue& v) {
    if (top_id() != SCR_CARDS || !list_) return;
    const JsonValue* items = v.find("items");
    cards_items_.clear();
    lv_obj_clean(list_);
    lv_group_t* grp = stack_.back().grp;
    if (items && items->type == JsonValue::Arr) {
        for (const auto& it : items->arr) {
            std::string lbl = it.get_str("label", "tarjeta");
            add_item(list_, grp, (LV_SYMBOL_SD_CARD " " + lbl).c_str(), ACT_EMU_CARD,
                     (int)cards_items_.size());
            cards_items_.push_back(it);
        }
    }
    if (cards_items_.empty()) {
        lv_list_add_text(list_, "Sin tarjetas. Captura una en Explorar.");
        set_bottom("Captura una tarjeta primero (Explorar)");
    } else {
        char buf[48];
        snprintf(buf, sizeof(buf), "%d tarjeta(s) - Enter: emular", (int)cards_items_.size());
        set_bottom(buf);
    }
}

void App::set_text(const std::string& txt) {
    if (top_id() != SCR_TEXT || !emu_log_) return;
    lv_label_set_text(emu_log_, ascii(txt).c_str());
}

void App::set_text_from_lines(const JsonValue& v) {
    const JsonValue* lines = v.find("lines");
    std::string txt;
    if (lines && lines->type == JsonValue::Arr)
        for (const auto& l : lines->arr) { txt += l.str; txt += "\n"; }
    set_text(txt.empty() ? "(sin datos)" : txt);
}

void App::on_fingerprint(const JsonValue& v) {
    std::string txt = "Hash: " + v.get_str("hash", "?") + "\n";
    const JsonValue* lines = v.find("lines");
    if (lines && lines->type == JsonValue::Arr)
        for (const auto& l : lines->arr) { txt += l.str; txt += "\n"; }
    const JsonValue* recs = v.find("recommendations");
    if (recs && recs->type == JsonValue::Arr && !recs->arr.empty()) {
        txt += "\nRecomendaciones:\n";
        for (const auto& r : recs->arr) {
            txt += "- " + r.get_str("attack_id", "") + " " + r.get_str("title", "");
            if (r.get_bool("requires_relay", false)) txt += " [relay]";
            txt += "\n";
        }
    }
    set_text(txt);
}

void App::on_write_list(const JsonValue& v) {
    if (top_id() != SCR_WRITE_MENU || !list_) return;
    const JsonValue* items = v.find("items");
    write_items_.clear();
    lv_obj_clean(list_);
    lv_group_t* grp = stack_.back().grp;
    if (items && items->type == JsonValue::Arr)
        for (const auto& it : items->arr) {
            add_item(list_, grp, (LV_SYMBOL_EDIT " " + it.get_str("label", "preset")).c_str(),
                     ACT_WRITE_PRESET, (int)write_items_.size());
            write_items_.push_back(it);
        }
    set_bottom("Enter: preset -> vista previa / escribir");
}

void App::on_mut_list(const JsonValue& v) {
    if (top_id() != SCR_MUT_MENU || !list_) return;
    const JsonValue* items = v.find("items");
    mut_items_.clear();
    lv_obj_clean(list_);
    lv_group_t* grp = stack_.back().grp;
    if (items && items->type == JsonValue::Arr)
        for (const auto& it : items->arr) {
            std::string t = it.get_str("id", "") + " " + it.get_str("title", "");
            add_item(list_, grp, (LV_SYMBOL_SHUFFLE " " + t).c_str(),
                     ACT_MUT_ITEM, (int)mut_items_.size());
            mut_items_.push_back(it);
        }
    char buf[48];
    snprintf(buf, sizeof(buf), "%d playbook(s) - Enter: preview", (int)mut_items_.size());
    set_bottom(buf);
}

void App::on_profiles(const JsonValue& v) {
    if (top_id() != SCR_PROFILE_MENU || !list_) return;
    const JsonValue* items = v.find("items");
    profile_items_.clear();
    lv_obj_clean(list_);
    lv_group_t* grp = stack_.back().grp;
    std::string cur = v.get_str("current", "");
    if (items && items->type == JsonValue::Arr)
        for (const auto& it : items->arr) {
            std::string id = it.get_str("id", "");
            std::string mark = (id == cur) ? "* " : "  ";
            add_item(list_, grp, (LV_SYMBOL_SETTINGS " " + mark + it.get_str("title", id)).c_str(),
                     ACT_PROFILE_ITEM, (int)profile_items_.size());
            profile_items_.push_back(it);
        }
    set_bottom("Enter: aplicar perfil");
}

void App::on_line(const std::string& line) {
    JsonValue v = json_parse(line);
    if (v.type != JsonValue::Obj) return;
    std::string ev = v.get_str("event", "");
    if (ev == "hello") {
        const JsonValue* d = v.find("device");
        if (d) on_device(*d);
    } else if (ev == "device") {
        on_device(v);
    } else if (ev == "card") {
        on_card(v);
    } else if (ev == "emu") {
        on_emu(v);
    } else if (ev == "emu.done") {
        if (top_id() == SCR_EMU_LOG) {
            emu_buf_ += "* fin: " + v.get_str("reason", "") + "\n";
            if (emu_log_) lv_label_set_text(emu_log_, ascii(emu_buf_).c_str());
        }
    } else if (ev == "fuzz.list") {
        on_fuzz_list(v);
    } else if (ev == "cards") {
        on_cards(v);
    } else if (ev == "analysis" || ev == "mut.preview" || ev == "write.preview"
               || ev == "cryptogram" || ev == "pcap") {
        set_text_from_lines(v);
    } else if (ev == "profiles") {
        on_profiles(v);
    } else if (ev == "fingerprint") {
        on_fingerprint(v);
    } else if (ev == "write.list") {
        on_write_list(v);
    } else if (ev == "mut.list") {
        on_mut_list(v);
    } else if (ev == "write.result") {
        std::string t = (v.get_bool("ok", false) ? "OK " : "ERROR ") + v.get_str("text", "");
        std::string d = v.get_str("detail", "");
        if (!d.empty()) t += "\n" + d;
        if (top_id() == SCR_TEXT) set_text(t); else set_bottom(t);
    } else if (ev == "fuzz.result") {
        std::string t = v.get_str("text", "");
        std::string d = v.get_str("detail", "");
        set_bottom((v.get_bool("ok", false) ? "\xE2\x9C\x93 " : "\xE2\x9C\x97 ") + t + (d.empty() ? "" : " \xC2\xB7 " + d));
    } else if (ev == "progress" || ev == "notice") {
        set_bottom(v.get_str("text", ""));
    } else if (ev == "scan") {
        set_bottom("scan: " + v.get_str("result", ""));
    } else if (ev == "error") {
        set_bottom("\xE2\x9A\xA0 " + v.get_str("text", ""));
    }
}

// --------------------------------------------------------------------------- //
// acciones de menú
// --------------------------------------------------------------------------- //
void App::item_cb(lv_event_t* e) {
    if (!g_app) return;
    lv_obj_t* btn = static_cast<lv_obj_t*>(lv_event_get_target(e));
    int action = 0, index = 0;
    unpack(lv_obj_get_user_data(btn), action, index);
    g_app->on_item(action, index);
}

void App::on_item(int action, int index) {
    switch (action) {
        case ACT_OPEN_EXPLORE: open_explore(); break;
        case ACT_DUMP_RAW:     open_explore(true); break;
        case ACT_OPEN_EMU:     open_emu_menu(); break;
        case ACT_OPEN_WRITE:   open_write_menu(); break;
        case ACT_OPEN_MUT:     open_mut_menu(); break;
        case ACT_OPEN_INTEL:
            open_text("Intel de tarjeta", "{\"intent\":\"card.fingerprint\"}",
                      "Hash + recomendaciones - Esc: volver"); break;
        case ACT_CRYPTO:
            open_text("Criptograma / replay", "{\"intent\":\"card.cryptogram\"}",
                      "ATC/ARQC/UN reuso entre capturas - Esc: volver"); break;
        case ACT_OPEN_PROFILE: open_profile_menu(); break;
        case ACT_OPEN_PCAP: open_pcap_menu(); break;
        case ACT_PCAP_STATUS:
            open_text("Capturas pcap", "{\"intent\":\"pcap.status\"}",
                      "Copia el archivo por SSH/USB - Esc: volver"); break;
        case ACT_PCAP_NEW:
            sup_.send_intent("{\"intent\":\"pcap.new\"}");
            set_bottom("Nuevo archivo .pcap iniciado"); break;
        case ACT_PROFILE_ITEM: {
            if (index < 0 || index >= (int)profile_items_.size()) break;
            std::string id = profile_items_[index].get_str("id", "");
            sup_.send_intent("{\"intent\":\"profile.apply\",\"id\":\"" + id + "\"}");
            break;
        }
        case ACT_OPEN_FUZZ:    open_fuzz_menu(); break;
        case ACT_DEV_REBOOT:
            sup_.send_intent("{\"intent\":\"device.reboot\"}");
            set_bottom("Reiniciando BomberCat\xE2\x80\xA6 (reconecta)");
            break;
        case ACT_EMU_EMV:
            open_emu_log("emv", "{\"intent\":\"emu.emv.start\",\"source\":\"test\"}"); break;
        case ACT_EMU_RAM:
            open_emu_log("emv", "{\"intent\":\"emu.emv.start\",\"source\":\"ram\"}"); break;
        case ACT_EMU_NDEF:
            open_emu_log("ndef", "{\"intent\":\"emu.ndef.start\",\"template\":\"valid\"}"); break;
        case ACT_EMU_CARDS: open_cards(); break;
        case ACT_SCAN_RAM:
            sup_.send_intent("{\"intent\":\"card.scan_ram\"}");
            set_bottom("Escaneando tarjeta a la RAM del BomberCat...");
            break;
        case ACT_ANALYZE:
            open_text("Analisis de seguridad", "{\"intent\":\"card.analyze\"}",
                      "AIP / CVM / ODA + hallazgos - Esc: volver"); break;
        case ACT_WRITE_PRESET: open_write_confirm(index); break;
        case ACT_WRITE_PREVIEW: {
            std::string id = (write_sel_ < (int)write_items_.size())
                             ? write_items_[write_sel_].get_str("id", "") : "";
            open_text("Vista previa", "{\"intent\":\"write.preview\",\"id\":\"" + id + "\"}",
                      "Registro personalizado - Esc: volver");
            break;
        }
        case ACT_WRITE_DO: {
            std::string id = (write_sel_ < (int)write_items_.size())
                             ? write_items_[write_sel_].get_str("id", "") : "";
            open_text("Escribir en tarjeta",
                      "{\"intent\":\"write.personalize\",\"id\":\"" + id + "\"}",
                      "UPDATE RECORD - Esc: volver");
            break;
        }
        case ACT_MUT_ITEM: {
            if (index < 0 || index >= (int)mut_items_.size()) break;
            std::string id = mut_items_[index].get_str("id", "");
            open_text(id.c_str(), "{\"intent\":\"mut.preview\",\"id\":\"" + id + "\"}",
                      "Diff del playbook - Esc: volver");
            break;
        }
        case ACT_EMU_CARD: {
            char buf[96];
            snprintf(buf, sizeof(buf),
                     "{\"intent\":\"emu.emv.start\",\"source\":\"card\",\"index\":%d}", index);
            open_emu_log("emv", buf);
            break;
        }
        case ACT_FUZZ_CAT: open_fuzz_list(index); break;
        case ACT_FUZZ_ITEM: {
            if (index < 0 || index >= (int)fuzz_items_.size()) break;
            std::string id = fuzz_items_[index].get_str("id", "");
            char buf[256];
            if (fuzz_cat_ == 0) {
                snprintf(buf, sizeof(buf), "{\"intent\":\"fuzz.track.send\",\"id\":\"%s\"}", id.c_str());
                sup_.send_intent(buf);
                set_bottom("magspoof: " + id + "\xE2\x80\xA6");
            } else if (fuzz_cat_ == 1) {
                snprintf(buf, sizeof(buf),
                         "{\"intent\":\"fuzz.emv.write\",\"id\":\"%s\",\"sfi\":1,\"record\":1}", id.c_str());
                sup_.send_intent(buf);
                set_bottom("UPDATE RECORD: " + id + "\xE2\x80\xA6");
            } else {
                snprintf(buf, sizeof(buf), "{\"intent\":\"fuzz.ndef.emit\",\"id\":\"%s\"}", id.c_str());
                sup_.send_intent(buf);
                set_bottom("emulando NDEF: " + id + "\xE2\x80\xA6 (Esc en Emular para parar)");
            }
            break;
        }
        case ACT_TLV: {
            if (index < 0 || index >= (int)tlv_rows_.size()) break;
            const FlatTlv& ft = tlv_rows_[index];
            std::string d = "hex " + ft.hex;
            if (!ft.ascii.empty()) d += "  \xC2\xB7  \"" + ft.ascii + "\"";
            if (!ft.fmt.empty()) d += "  \xC2\xB7  " + ft.fmt;
            set_bottom(d);
            break;
        }
        default: break;
    }
}

// --------------------------------------------------------------------------- //
// ciclo de vida
// --------------------------------------------------------------------------- //
void App::start(lv_indev_t* indev) {
    g_app = this;
    indev_ = indev;
    input::set_back_cb([]() { if (g_app) g_app->back(); });
    open_home();
    sup_.send_intent("{\"intent\":\"device.status\"}");
}

void App::tick() {
    sup_.poll([this](const std::string& line) { on_line(line); });
}
