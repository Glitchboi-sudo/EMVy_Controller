// json.hpp — parser JSON mínimo (header-only) para los events del supervisor.
// Suficiente para el protocolo emvy-zero: objetos/arrays/strings/números/bool/null,
// escapes comunes y \uXXXX (BMP→UTF-8). Sin dependencias; compila rápido en el Zero.
// No pretende ser un parser general robusto: entrada = líneas NDJSON de emvyd (confiables).
#pragma once

#include <string>
#include <vector>
#include <utility>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cctype>

struct JsonValue {
    enum Type { Null, Bool, Num, Str, Arr, Obj };
    Type type = Null;
    bool b = false;
    double num = 0;
    std::string str;
    std::vector<JsonValue> arr;
    std::vector<std::pair<std::string, JsonValue>> obj;

    bool is_null() const { return type == Null; }
    const JsonValue* find(const std::string& k) const {
        if (type != Obj) return nullptr;
        for (const auto& kv : obj)
            if (kv.first == k) return &kv.second;
        return nullptr;
    }
    std::string get_str(const std::string& k, const std::string& def = "") const {
        const JsonValue* v = find(k);
        if (!v) return def;
        if (v->type == Str) return v->str;
        if (v->type == Bool) return v->b ? "true" : "false";
        if (v->type == Num) {
            char buf[32];
            if (v->num == (long long)v->num) snprintf(buf, sizeof(buf), "%lld", (long long)v->num);
            else snprintf(buf, sizeof(buf), "%g", v->num);
            return buf;
        }
        return def;
    }
    bool get_bool(const std::string& k, bool def = false) const {
        const JsonValue* v = find(k);
        if (!v) return def;
        if (v->type == Bool) return v->b;
        if (v->type == Str) return v->str == "true" || v->str == "1";
        if (v->type == Num) return v->num != 0;
        return def;
    }
    long long get_int(const std::string& k, long long def = 0) const {
        const JsonValue* v = find(k);
        if (v && v->type == Num) return (long long)v->num;
        if (v && v->type == Str) return strtoll(v->str.c_str(), nullptr, 10);
        return def;
    }
};

namespace jsondetail {

inline void skip_ws(const std::string& s, size_t& i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) ++i;
}

inline void append_utf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) out.push_back((char)cp);
    else if (cp < 0x800) {
        out.push_back((char)(0xC0 | (cp >> 6)));
        out.push_back((char)(0x80 | (cp & 0x3F)));
    } else {
        out.push_back((char)(0xE0 | (cp >> 12)));
        out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back((char)(0x80 | (cp & 0x3F)));
    }
}

inline bool parse_value(const std::string& s, size_t& i, JsonValue& out);

inline bool parse_string(const std::string& s, size_t& i, std::string& out) {
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    while (i < s.size()) {
        char c = s[i++];
        if (c == '"') return true;
        if (c == '\\') {
            if (i >= s.size()) return false;
            char e = s[i++];
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'n': out.push_back('\n'); break;
                case 't': out.push_back('\t'); break;
                case 'r': out.push_back('\r'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'u': {
                    if (i + 4 > s.size()) return false;
                    uint32_t cp = (uint32_t)strtol(s.substr(i, 4).c_str(), nullptr, 16);
                    i += 4;
                    append_utf8(out, cp);
                    break;
                }
                default: out.push_back(e); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

inline bool parse_value(const std::string& s, size_t& i, JsonValue& out) {
    skip_ws(s, i);
    if (i >= s.size()) return false;
    char c = s[i];
    if (c == '"') {
        out.type = JsonValue::Str;
        return parse_string(s, i, out.str);
    }
    if (c == '{') {
        out.type = JsonValue::Obj;
        ++i;
        skip_ws(s, i);
        if (i < s.size() && s[i] == '}') { ++i; return true; }
        while (i < s.size()) {
            skip_ws(s, i);
            std::string key;
            if (!parse_string(s, i, key)) return false;
            skip_ws(s, i);
            if (i >= s.size() || s[i] != ':') return false;
            ++i;
            JsonValue v;
            if (!parse_value(s, i, v)) return false;
            out.obj.emplace_back(std::move(key), std::move(v));
            skip_ws(s, i);
            if (i < s.size() && s[i] == ',') { ++i; continue; }
            if (i < s.size() && s[i] == '}') { ++i; return true; }
            return false;
        }
        return false;
    }
    if (c == '[') {
        out.type = JsonValue::Arr;
        ++i;
        skip_ws(s, i);
        if (i < s.size() && s[i] == ']') { ++i; return true; }
        while (i < s.size()) {
            JsonValue v;
            if (!parse_value(s, i, v)) return false;
            out.arr.push_back(std::move(v));
            skip_ws(s, i);
            if (i < s.size() && s[i] == ',') { ++i; continue; }
            if (i < s.size() && s[i] == ']') { ++i; return true; }
            return false;
        }
        return false;
    }
    if (c == 't' && s.compare(i, 4, "true") == 0) { out.type = JsonValue::Bool; out.b = true; i += 4; return true; }
    if (c == 'f' && s.compare(i, 5, "false") == 0) { out.type = JsonValue::Bool; out.b = false; i += 5; return true; }
    if (c == 'n' && s.compare(i, 4, "null") == 0) { out.type = JsonValue::Null; i += 4; return true; }
    // número
    size_t start = i;
    if (s[i] == '-' || s[i] == '+') ++i;
    while (i < s.size() && (isdigit((unsigned char)s[i]) || s[i] == '.' || s[i] == 'e' || s[i] == 'E' ||
                            s[i] == '+' || s[i] == '-')) ++i;
    if (i == start) return false;
    out.type = JsonValue::Num;
    out.num = strtod(s.substr(start, i - start).c_str(), nullptr);
    return true;
}

}  // namespace jsondetail

// Parsea una línea JSON. Devuelve Null si falla (type==Null).
inline JsonValue json_parse(const std::string& s) {
    size_t i = 0;
    JsonValue v;
    if (!jsondetail::parse_value(s, i, v)) return JsonValue{};
    return v;
}
