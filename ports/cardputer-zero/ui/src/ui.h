// ui — App del port Cardputer Zero: gestor de pantallas LVGL sobre el supervisor.
// Pantallas: Inicio (estado BomberCat + menú) → Capturar/Explorar (árbol TLV),
// Emular (EMV/NDEF con log en vivo), Fuzzing (plantillas banda/EMV/NDEF). La UI
// no guarda estado de hardware: manda intents y refleja los events de emvyd.
#pragma once

#include "lvgl.h"
#include "supervisor_client.h"
#include "json.hpp"

#include <string>
#include <vector>

class App {
public:
    void start(lv_indev_t* indev);     // construye Inicio y pide estado
    void tick();                       // drena el socket (llamar en el bucle LVGL)
    void back();                       // ESC: cierra la pantalla superior

private:
    enum ScreenId { SCR_HOME, SCR_EXPLORE, SCR_EMU_MENU, SCR_EMU_LOG,
                    SCR_FUZZ_MENU, SCR_FUZZ_LIST, SCR_CARDS, SCR_TEXT,
                    SCR_WRITE_MENU, SCR_WRITE_CONFIRM, SCR_MUT_MENU, SCR_PROFILE_MENU,
                    SCR_PCAP_MENU };

    // Acciones empaquetadas en user_data de cada botón (acción<<16 | índice).
    enum Action {
        ACT_OPEN_EXPLORE, ACT_OPEN_EMU, ACT_OPEN_FUZZ, ACT_DEV_REBOOT,
        ACT_DUMP_RAW, ACT_OPEN_WRITE, ACT_OPEN_MUT, ACT_OPEN_INTEL,
        ACT_CRYPTO, ACT_OPEN_PROFILE, ACT_PROFILE_ITEM,
        ACT_OPEN_PCAP, ACT_PCAP_STATUS, ACT_PCAP_NEW,
        ACT_EMU_EMV, ACT_EMU_NDEF, ACT_EMU_RAM, ACT_SCAN_RAM, ACT_EMU_CARDS,
        ACT_EMU_CARD,      // index en cards_items_ (emular tarjeta guardada)
        ACT_ANALYZE,       // analizar la última captura
        ACT_WRITE_PRESET,  // index en write_items_ → pantalla confirmar
        ACT_WRITE_PREVIEW, // vista previa del registro personalizado
        ACT_WRITE_DO,      // escribir el registro en la tarjeta
        ACT_MUT_ITEM,      // index en mut_items_ (preview de playbook)
        ACT_FUZZ_CAT,      // index: 0 track, 1 emv, 2 ndef
        ACT_FUZZ_ITEM,     // index en fuzz_items_
        ACT_TLV            // index en tlv_rows_
    };

    struct Frame { lv_obj_t* scr; lv_group_t* grp; int id;
                   lv_obj_t* bottom; lv_obj_t* list; lv_obj_t* log; };
    struct FlatTlv { std::string label, hex, ascii, fmt; };

    // --- construcción de pantallas ---
    void open_home();
    void open_explore(bool raw = false);
    void open_emu_menu();
    void open_emu_log(const std::string& kind, const std::string& start_intent);  // kind: "emv"|"ndef"
    void open_fuzz_menu();
    void open_fuzz_list(int cat);                 // 0 track, 1 emv, 2 ndef
    void open_cards();                            // tarjetas guardadas en RAM
    void open_text(const char* title, const std::string& start_intent, const char* hint);
    void open_write_menu();                       // presets de personalización
    void open_write_confirm(int presetIndex);     // vista previa / escribir
    void open_mut_menu();                          // playbooks COMBO (mutaciones)
    void open_profile_menu();                      // perfiles de terminal preconfigurados
    void open_pcap_menu();                          // grabación .pcap de transacciones

    // --- pila ---
    void push(int id, lv_obj_t* scr, lv_group_t* grp);
    int top_id() const { return stack_.empty() ? -1 : stack_.back().id; }

    // --- scaffold y helpers ---
    lv_obj_t* make_screen();
    lv_obj_t* make_list(lv_obj_t* scr);           // lista a pantalla completa bajo el título
    void title(lv_obj_t* scr, const char* txt);
    lv_obj_t* add_item(lv_obj_t* list, lv_group_t* grp, const char* txt, int action, int index);
    void set_bottom(const std::string& txt);

    // --- eventos del socket ---
    void on_line(const std::string& line);
    void on_device(const JsonValue& v);
    void on_card(const JsonValue& v);
    void on_emu(const JsonValue& v);
    void on_fuzz_list(const JsonValue& v);
    void on_cards(const JsonValue& v);
    void on_write_list(const JsonValue& v);
    void on_mut_list(const JsonValue& v);
    void on_profiles(const JsonValue& v);
    void on_fingerprint(const JsonValue& v);
    void set_text(const std::string& txt);        // llena la pantalla SCR_TEXT
    void set_text_from_lines(const JsonValue& v);  // junta v.lines[] y las muestra

    // --- callbacks estáticos de LVGL ---
    static void item_cb(lv_event_t* e);
    void on_item(int action, int index);

    SupervisorClient sup_;
    lv_indev_t* indev_ = nullptr;
    std::vector<Frame> stack_;

    // punteros de actualización en vivo (válidos solo cuando su pantalla es top_)
    lv_obj_t* home_status_ = nullptr;  // persiste (Inicio es el fondo de la pila)
    lv_obj_t* bottom_ = nullptr;       // barra inferior de la pantalla superior
    lv_obj_t* emu_log_ = nullptr;      // label del log de emulación
    lv_obj_t* list_ = nullptr;         // lista de contenido (Explorar / Fuzz) a rellenar async
    std::string emu_buf_;
    std::string emu_kind_;             // "emv" | "ndef" para el stop al salir

    std::vector<FlatTlv> tlv_rows_;    // nodos TLV planos (Explorar)
    int fuzz_cat_ = 0;                 // categoría activa de fuzz
    std::vector<JsonValue> fuzz_items_;// items de la lista de fuzz vigente
    std::vector<JsonValue> cards_items_;// tarjetas guardadas en RAM (del event cards)
    std::vector<JsonValue> write_items_;// presets de personalización (write.list)
    std::vector<JsonValue> mut_items_;  // playbooks COMBO (mut.list)
    int write_sel_ = 0;                 // preset seleccionado para confirmar/escribir
    std::vector<JsonValue> profile_items_;// perfiles de terminal (profiles.list)
};
