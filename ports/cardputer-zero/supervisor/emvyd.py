#!/usr/bin/env python3
"""emvyd — supervisor del port Cardputer Zero.

Único dueño de /dev/ttyACM0 (BomberCat). Expone un socket Unix NDJSON (ver
`protocol.md`) con intents de captura/exploración, emulación EMV/NDEF y fuzzing,
reutilizando el núcleo `emvy` intacto. Corre como el usuario, nunca root.

La UI LVGL (`emvy-zero-ui`) es un cliente; también lo es `emvyctl_sock.py` (CLI
de prueba). Solo una operación de puerto a la vez (lock); mientras una emulación
está viva, las operaciones de puerto responden `error` "puerto ocupado".
"""
from __future__ import annotations

import json
import os
import queue
import signal
import socket
import struct
import sys
import threading

from emvy.readers import bombercat
from emvy.session.capture import capture_card, find_flags
from emvy.session.model import tlvs_from_dump, CardDump
from emvy.core import cardfuzz
from emvy.core.hexutil import to_hex
from emvy.core.pcap import PcapTap
from emvy.project import env, profiles

try:
    from emvy.core.hexutil import ascii_printable
except Exception:  # pragma: no cover
    def ascii_printable(b: bytes) -> str:
        return "".join(chr(x) if 32 <= x < 127 else "." for x in (b or b""))

try:
    from emvy.core.tlv import interpret_value
except Exception:  # pragma: no cover
    def interpret_value(tag, value):
        return ""

PROTO = "emvy-zero"
VERSION = "1"
MAX_LINE = 64 * 1024
MAX_CLIENTS = 4
MAX_OUT_Q = 512
# Tope host de una sesión de emulación (segundos). El firmware también
# auto-para (EMU_MAX_MS ≈ 180s); acotar aquí evita que una sesión huérfana
# (cliente que se fue sin STOP) siga sondeando el serie indefinidamente en el
# Zero (512 MB). La UI re-dispara start para extender.
EMU_TIMEOUT = 180.0

# Presets de personalización (tarjetas de prueba; sin entrada de texto en el Zero).
WRITE_PRESETS = [
    {"id": "visa", "label": "Visa de prueba", "pan": "4111111111111111",
     "expiry": "2812", "name": "TEST/VISA", "service_code": "201"},
    {"id": "mc", "label": "Mastercard de prueba", "pan": "5555555555554444",
     "expiry": "2812", "name": "TEST/MC", "service_code": "201"},
    {"id": "amex", "label": "Amex de prueba", "pan": "378282246310005",
     "expiry": "2812", "name": "TEST/AMEX", "service_code": "201"},
]


def sock_dir() -> str:
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    return os.path.join(xdg, "emvy-zero") if xdg else f"/tmp/emvy-zero-{os.getuid()}"


SOCK_PATH = os.path.join(sock_dir(), "supervisor.sock")


# --------------------------------------------------------------------------- #
# serialización de árbol TLV (para el event `card`)
# --------------------------------------------------------------------------- #
def _ascii(b: bytes) -> str:
    try:
        return ascii_printable(b) if b else ""
    except Exception:
        return ""


def _tlv_node(t) -> dict:
    val = t.value or b""
    node = {
        "tag": t.tag,
        "name": getattr(t, "name", "") or "",
        "hex": to_hex(val),
        "ascii": _ascii(val),
        "fmt": "",
        "children": [_tlv_node(c) for c in t.children],
    }
    if not t.children:
        try:
            node["fmt"] = interpret_value(t.tag, val) or ""
        except Exception:
            node["fmt"] = ""
    return node


def tree_from_dump(dump) -> list:
    out = []
    for app in dump.applications:
        _, tlvs = tlvs_from_dump(dump, app.get("aid"))
        children = [_tlv_node(t) for t in (tlvs or [])]
        if not children:  # apps crudas / NDEF: registros y get_data como hojas
            for r in app.get("records", []):
                children.append({
                    "tag": "", "name": f"SFI{r.get('sfi')}/REC{r.get('record', r.get('number', ''))}",
                    "hex": r.get("hex", ""), "ascii": "", "fmt": "", "children": [],
                })
            for k, v in (app.get("get_data") or {}).items():
                children.append({"tag": "", "name": str(k), "hex": str(v),
                                 "ascii": "", "fmt": "", "children": []})
        out.append({"aid": app.get("aid", ""), "scheme": app.get("scheme", ""),
                    "label": app.get("label", ""), "children": children})
    return out


def _classify_emu(line: str) -> str:
    u = line.upper()
    if "EMU:RX" in u:
        return "rx"
    if "EMU:TX" in u:
        return "tx"
    if "EMU:CARD" in u:
        return "card"
    if "GENERATE-AC" in u or "9F26" in u:
        return "ac"
    if "EMU:START" in u:
        return "start"
    if "EMU:DONE" in u:
        return "done"
    return "info"


def _overrides(p: dict, keys) -> dict:
    return {k: p[k] for k in keys if p.get(k)}


def _card_label(dump, apps) -> str:
    """Etiqueta corta para una tarjeta guardada en RAM: esquema + PAN enmascarado."""
    scheme = (apps[0]["scheme"] if apps else "") or "EMV"
    pan = ""
    try:
        from emvy.payments.emvcard import EmvCard
        pan = EmvCard.from_dump(dump).pan or ""
    except Exception:
        pan = ""
    masked = (pan[:6] + "…" + pan[-4:]) if len(pan) >= 10 else pan
    return f"{scheme} {masked}".strip()


# --------------------------------------------------------------------------- #
# cliente (cola de salida acotada + hilo escritor)
# --------------------------------------------------------------------------- #
class Client:
    def __init__(self, conn: socket.socket):
        self.conn = conn
        self.out: queue.Queue = queue.Queue(maxsize=MAX_OUT_Q)
        self.alive = True
        threading.Thread(target=self._writer, daemon=True).start()

    def send(self, obj: dict) -> None:
        if not self.alive:
            return
        try:
            self.out.put_nowait((json.dumps(obj, separators=(",", ":")) + "\n").encode())
        except queue.Full:
            self.close()

    def _writer(self) -> None:
        while self.alive:
            try:
                data = self.out.get(timeout=0.5)
            except queue.Empty:
                continue
            if data is None:
                break
            try:
                self.conn.sendall(data)
            except OSError:
                self.close()
                break

    def close(self) -> None:
        if not self.alive:
            return
        self.alive = False
        try:
            self.out.put_nowait(None)
        except Exception:
            pass
        try:
            self.conn.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# supervisor
# --------------------------------------------------------------------------- #
class Supervisor:
    def __init__(self):
        self.clients: set[Client] = set()
        self.clock = threading.Lock()
        self.port_lock = threading.Lock()        # dueño del puerto: una op a la vez
        self.emu_stop: threading.Event | None = None
        self.mag_stop: threading.Event | None = None   # magspoof continuo cancelable
        self._stop = threading.Event()
        self._last_capture = None
        self._cards: list[dict] = []              # tarjetas guardadas en RAM (dump + label)
        self._variables = env.default_variables()  # perfil de terminal editable (presets)
        self._tprofile = env.to_terminal_profile(self._variables)
        self._profile_id = "default"
        self._pcap: PcapTap | None = None         # grabación .pcap de TODAS las transacciones
        self._load_persisted()                    # recupera capturas de disco
        # el pcap se crea perezosamente en la 1ª transacción (evita archivos vacíos)

    # -- grabación pcap (todas las transacciones → Wireshark) --
    def _data_base(self) -> str:
        base = os.environ.get("XDG_DATA_HOME") or os.path.join(
            os.path.expanduser("~"), ".local", "share")
        return os.path.join(base, "emvy-zero")

    def _pcap_dir(self) -> str:
        d = os.path.join(self._data_base(), "pcaps")
        os.makedirs(d, exist_ok=True)
        return d

    def _new_pcap(self) -> str:
        import time
        if self._pcap is not None:
            try:
                self._pcap.close()
            except Exception:
                pass
        path = os.path.join(self._pcap_dir(), f"session-{int(time.time())}.pcap")
        try:
            self._pcap = PcapTap(path)
        except Exception:
            self._pcap = None
        return path

    def _ensure_pcap(self) -> None:
        if self._pcap is None:
            self._new_pcap()

    def _wrap_pcap(self, send):
        """Envuelve un Transceiver para que cada APDU quede en el pcap de sesión."""
        self._ensure_pcap()
        return self._pcap.wrap(send) if self._pcap is not None else send

    # -- persistencia de capturas (disco) --
    def _captures_dir(self) -> str:
        base = os.environ.get("XDG_DATA_HOME") or os.path.join(
            os.path.expanduser("~"), ".local", "share")
        d = os.path.join(base, "emvy-zero", "captures")
        os.makedirs(d, exist_ok=True)
        return d

    def _persist(self, dump, label: str) -> None:
        import re
        import time
        try:
            safe = re.sub(r"[^A-Za-z0-9_-]+", "_", label).strip("_") or "card"
            path = os.path.join(self._captures_dir(), f"{safe}-{int(time.time())}.json")
            with open(path, "w") as f:
                f.write(dump.to_json())
        except Exception:
            pass

    def _load_persisted(self) -> None:
        try:
            d = self._captures_dir()
            files = sorted(os.listdir(d))[-8:]
            for fn in files:
                if not fn.endswith(".json"):
                    continue
                try:
                    dump = CardDump.from_json(open(os.path.join(d, fn)).read())
                    apps = tree_from_dump(dump)
                    self._cards.append({"label": _card_label(dump, apps), "dump": dump})
                except Exception:
                    continue
        except Exception:
            pass

    # -- dispositivo --
    def _device(self):
        devs = bombercat.list_devices()
        if not devs:
            raise RuntimeError("BomberCat no detectado (/dev/ttyACM*)")
        return devs[0]

    def device_status(self) -> dict:
        try:
            d = self._device()
        except Exception as e:
            return {"event": "device", "present": False, "ok": False, "text": str(e)}
        port = d.id.split(":", 1)[-1]
        if self.emu_stop is not None:  # emulación tiene el serie: no lo sondees
            return {"event": "device", "present": True, "port": port,
                    "state": "emulating", "ok": True}
        try:
            info = bombercat.device_info(d, timeout=5)
            out = {"event": "device", "present": True, "port": port}
            for k in ("fw_name", "fw", "role", "state", "ok"):
                out[k] = info.get(k)
            return out
        except Exception as e:
            return {"event": "device", "present": True, "port": port, "ok": False, "text": str(e)}

    # -- broadcast --
    def broadcast(self, obj: dict) -> None:
        with self.clock:
            cs = list(self.clients)
        for c in cs:
            c.send(obj)

    def _busy(self, intent: str) -> dict:
        return {"event": "error", "text": "puerto ocupado (emulación/op activa)", "intent": intent}

    # -- captura --
    def capture(self, mode: str = "auto", raw: bool = False) -> None:
        if not self.port_lock.acquire(blocking=False):
            self.broadcast(self._busy("card.capture"))
            return

        def run():
            try:
                d = self._device()
                self.broadcast({"event": "progress", "text": "Abriendo BomberCat (passthrough)…"})
                reader = bombercat.open(d, mode="passthrough")
                try:
                    dump = capture_card(
                        self._wrap_pcap(reader.transceive), reader="bombercat",
                        mode=("nfc" if raw else mode), raw=raw, profile=self._tprofile,
                        brute=False, sweep=False, get_data=False,
                        progress=lambda m: self.broadcast({"event": "progress", "text": m}),
                    )
                finally:
                    if reader.close:
                        reader.close()
                self._last_capture = dump
                apps = tree_from_dump(dump)
                flags = [h.match for h in find_flags(dump)]
                n = sum(len(a["children"]) for a in apps)
                if apps:  # guardar en RAM (lista acotada) + persistir a disco
                    label = _card_label(dump, apps)
                    self._cards.append({"label": label, "dump": dump})
                    self._cards = self._cards[-8:]
                    self._persist(dump, label)
                else:
                    self.broadcast({"event": "notice",
                                    "text": "Captura vacía (¿se perdió el campo NFC a media lectura?)"})
                self.broadcast({"event": "card", "apps": apps, "flags": flags,
                                "capture_id": "last", "saved": len(self._cards)})
                self.broadcast({"event": "progress", "text": f"Listo: {len(apps)} app(s), {n} nodos TLV."})
            except Exception as e:
                self.broadcast({"event": "error", "text": f"captura: {e}", "intent": "card.capture"})
            finally:
                self.port_lock.release()

        threading.Thread(target=run, daemon=True).start()

    # -- emulación --
    def start_emu(self, kind: str, **kw) -> None:
        if not self.port_lock.acquire(blocking=False):
            self.broadcast(self._busy(f"emu.{kind}.start"))
            return
        stop = threading.Event()
        self.emu_stop = stop

        def on_line(line: str):
            s = line.lstrip()
            if s.startswith("EMU:RX") or s.startswith("EMU:TX"):  # APDU de emulación → pcap
                self._ensure_pcap()
                if self._pcap is not None:
                    self._pcap.record_wire_line(line)
            self.broadcast({"event": "emu", "kind": _classify_emu(line), "line": line.rstrip()})

        def run():
            reason = "stopped"
            try:
                d = self._device()
                self.broadcast({"event": "emu", "kind": "start", "line": f"EMU:{kind} iniciando"})
                if kind == "emv":
                    bombercat.emv_emulate(d, card=kw.get("card"),
                                          from_ram=kw.get("from_ram", False),
                                          cid=kw.get("cid", "40"), timeout=EMU_TIMEOUT,
                                          on_line=on_line, stop=stop.is_set)
                else:
                    bombercat.ndef_emulate(d, kw["hex"], timeout=EMU_TIMEOUT,
                                           on_line=on_line, stop=stop.is_set)
            except Exception as e:
                reason = f"error: {e}"
                self.broadcast({"event": "error", "text": f"emu: {e}", "intent": f"emu.{kind}.start"})
            finally:
                self.emu_stop = None
                self.port_lock.release()
                self.broadcast({"event": "emu.done", "reason": reason})

        threading.Thread(target=run, daemon=True).start()

    def stop_emu(self) -> dict:
        if self.emu_stop:
            self.emu_stop.set()
            return {"event": "notice", "text": "deteniendo emulación…"}
        return {"event": "notice", "text": "no hay emulación activa"}

    def scan_ram(self) -> None:
        if not self.port_lock.acquire(blocking=False):
            self.broadcast(self._busy("card.scan_ram"))
            return

        def run():
            try:
                d = self._device()
                res = bombercat.card_scan_to_ram(
                    d, on_line=lambda l: self.broadcast({"event": "emu", "kind": "info", "line": l.rstrip()}))
                self.broadcast({"event": "scan", "result": res})
            except Exception as e:
                self.broadcast({"event": "error", "text": str(e), "intent": "card.scan_ram"})
            finally:
                self.port_lock.release()

        threading.Thread(target=run, daemon=True).start()

    # -- tarjetas en RAM / análisis --
    def cards_list(self) -> dict:
        items = [{"index": i, "label": c["label"]} for i, c in enumerate(self._cards)]
        return {"event": "cards", "items": items}

    def emulate_card(self, index: int) -> None:
        if index < 0 or index >= len(self._cards):
            self.broadcast({"event": "error", "text": "tarjeta no encontrada en RAM",
                            "intent": "emu.emv.start"})
            return
        from emvy.payments.emvcard import EmvCard
        card = EmvCard.from_dump(self._cards[index]["dump"])
        self.start_emu("emv", card=card)

    def analyze_card(self, index: int | None = None) -> dict:
        dump = (self._cards[index]["dump"] if index is not None and 0 <= index < len(self._cards)
                else self._last_capture)
        if dump is None or not getattr(dump, "applications", None):
            return {"event": "error", "text": "no hay captura para analizar", "intent": "card.analyze"}
        from emvy.core.analyze import assess
        app = dump.applications[0]
        _, tlvs = tlvs_from_dump(dump, app.get("aid"))
        if not tlvs:
            return {"event": "error", "text": "sin TLV para analizar", "intent": "card.analyze"}
        rep = assess(tlvs)
        return {"event": "analysis", "lines": rep.summary().split("\n"),
                "findings": list(rep.findings)}

    # -- escritura / personalización --
    def write_presets(self) -> dict:
        return {"event": "write.list",
                "items": [{"id": p["id"], "label": p["label"]} for p in WRITE_PRESETS]}

    def _preset(self, pid: str) -> dict | None:
        return next((p for p in WRITE_PRESETS if p["id"] == pid), None)

    def write_preview(self, p: dict) -> dict:
        pr = self._preset(p.get("id", "")) or {}
        pan = p.get("pan") or pr.get("pan", "4111111111111111")
        name = p.get("name") or pr.get("name", "TEST/CARD")
        expiry = p.get("expiry") or pr.get("expiry", "2812")
        svc = p.get("service_code") or pr.get("service_code", "201")
        rec = cardfuzz.personalize_record(pan=pan, name=name, expiry=expiry, service_code=svc)
        lines = [f"PAN       : {pan}", f"Caducidad : {expiry[:2]}/{expiry[2:]}",
                 f"Titular   : {name}", f"Cód.serv. : {svc}", f"Registro  : {to_hex(rec)}"]
        return {"event": "write.preview", "hex": to_hex(rec), "lines": lines}

    def write_personalize(self, p: dict):
        from emvy.core.cardwrite import update_record, write_status, write_hint
        pr = self._preset(p.get("id", "")) or {}
        pan = p.get("pan") or pr.get("pan", "4111111111111111")
        name = p.get("name") or pr.get("name", "TEST/CARD")
        expiry = p.get("expiry") or pr.get("expiry", "2812")
        svc = p.get("service_code") or pr.get("service_code", "201")
        sfi = int(p.get("sfi", 1)); rec = int(p.get("record", 1))
        data = cardfuzz.personalize_record(pan=pan, name=name, expiry=expiry, service_code=svc)
        if not self.port_lock.acquire(blocking=False):
            return self._busy("write.personalize")

        def run():
            try:
                d = self._device()
                reader = bombercat.open(d, mode="passthrough")
                try:
                    resp = update_record(self._wrap_pcap(reader.transceive), sfi, rec, data)
                finally:
                    if reader.close:
                        reader.close()
                sw = (resp.sw1 << 8) | resp.sw2
                hint = write_hint(sw)
                self.broadcast({"event": "write.result", "ok": bool(resp.ok),
                                "text": f"UPDATE RECORD sfi={sfi} rec={rec}",
                                "detail": f"{sw:04X} — {write_status(sw)}" + (f" · {hint}" if hint else "")})
            except Exception as e:
                self.broadcast({"event": "write.result", "ok": False, "text": str(e)})
            finally:
                self.port_lock.release()

        threading.Thread(target=run, daemon=True).start()
        return None

    # -- mutaciones (ATRIUM) --
    def mut_list(self) -> dict:
        from emvy.core.playbooks import playbooks
        return {"event": "mut.list",
                "items": [{"id": pb["id"], "title": pb["title"], "description": pb["description"]}
                          for pb in playbooks()]}

    def mut_preview(self, p: dict) -> dict:
        from emvy.core.playbooks import get_playbook
        from emvy.core import mutations as mut
        pb = get_playbook(p.get("id", ""))
        if not pb:
            return {"event": "error", "text": "playbook no encontrado", "intent": "mut.preview"}
        idx = p.get("index")
        dump = (self._cards[idx]["dump"] if idx is not None and 0 <= idx < len(self._cards)
                else self._last_capture)
        if dump is None:
            return {"event": "error", "text": "no hay captura para mutar", "intent": "mut.preview"}
        cfg = mut.MutationConfig.from_dict(pb["config"])
        lines = [f"{pb['id']} — {pb['title']}"] + list(mut.preview_dump(dump, cfg))
        lines += list(mut.planned_injections(cfg))
        return {"event": "mut.preview", "lines": lines}

    # -- intel / fingerprint --
    def fingerprint_card(self, p: dict) -> dict:
        from emvy.core.fingerprint import profile_from_dump, summary_lines
        from emvy.core.intel import recommend
        idx = p.get("index")
        dump = (self._cards[idx]["dump"] if idx is not None and 0 <= idx < len(self._cards)
                else self._last_capture)
        if dump is None:
            return {"event": "error", "text": "no hay captura para perfilar", "intent": "card.fingerprint"}
        prof = profile_from_dump(dump)
        if prof is None:
            return {"event": "error", "text": "sin app EMV para perfilar", "intent": "card.fingerprint"}
        recs = recommend(prof, outcomes=[])
        return {"event": "fingerprint", "hash": prof.hash, "lines": summary_lines(prof),
                "recommendations": [{"attack_id": r.attack_id, "title": r.title,
                                     "reason": r.reason, "requires_relay": r.requires_relay}
                                    for r in recs]}

    def cryptogram_report(self) -> dict:
        from emvy.payments.emvcard import EmvCard
        from emvy.payments.cryptogram import analyze as crypto_analyze
        if not self._cards:
            return {"event": "error", "text": "no hay capturas en RAM", "intent": "card.cryptogram"}
        cards = [EmvCard.from_dump(c["dump"]) for c in self._cards]
        rep = crypto_analyze(cards)
        return {"event": "cryptogram", "lines": rep.summary().split("\n"),
                "replay_risk": bool(rep.replay_risk)}

    # -- perfil de terminal (variables) --
    def profiles_list(self) -> dict:
        items = [{"id": p.id, "title": p.title, "description": p.description}
                 for p in profiles.list_profiles()]
        return {"event": "profiles", "items": items, "current": self._profile_id}

    def profile_apply(self, p: dict) -> dict:
        pid = p.get("id", "")
        try:
            self._variables = profiles.apply_profile(env.default_variables(), pid)
            self._tprofile = env.to_terminal_profile(self._variables)
            self._profile_id = pid
        except Exception as e:
            return {"event": "error", "text": str(e), "intent": "profile.apply"}
        pr = profiles.get(pid)
        tags = " ".join(f"{t}={v.hex().upper()}" for t, v in self._tprofile.items())
        return {"event": "notice", "text": f"Perfil '{pr.title if pr else pid}' aplicado · {tags}"}

    # -- pcap (grabación de transacciones) --
    def pcap_status(self) -> dict:
        p = self._pcap
        fname = os.path.basename(str(p.path)) if p else "(aún sin transacciones)"
        return {"event": "pcap",
                "path": str(p.path) if p else "",
                "exchanges": p.exchanges if p else 0,
                "dir": self._pcap_dir(),
                "error": (p.error if p else None),
                "lines": [
                    "Graba TODAS las transacciones (APDU + emulación)",
                    f"Archivo: {fname}",
                    f"Intercambios: {p.exchanges if p else 0}",
                    f"Carpeta: {self._pcap_dir()}",
                    "Formato: pcap DLT_ISO_14443 (abre en Wireshark)",
                    "Cópialo por SSH/USB para verlo en el PC.",
                ]}

    def pcap_new(self) -> dict:
        path = self._new_pcap()
        return {"event": "notice", "text": f"Nuevo pcap: {os.path.basename(path)}"}

    # -- fuzzing --
    def fuzz_list(self, kind: str) -> dict:
        if kind == "track":
            items = [{"id": t.id, "title": t.title, "description": t.description,
                      "preview": (t.track2 or t.track1 or "")} for t in cardfuzz.track_templates()]
        elif kind == "emv":
            items = [{"id": t.id, "title": t.title, "description": t.description,
                      "preview": to_hex(t.to_record())} for t in cardfuzz.emv_templates()]
        else:
            items = [{"id": t.id, "title": t.title, "description": t.description,
                      "preview": t.to_hex()} for t in cardfuzz.ndef_templates()]
        return {"event": "fuzz.list", "kind": kind, "items": items}

    def fuzz_track_send(self, p: dict):
        tmpls = cardfuzz.track_templates(**_overrides(p, ("pan", "name", "expiry", "service_code")))
        t = cardfuzz.get_track_template(tmpls, p.get("id", ""))
        if not t:
            return {"event": "error", "text": "plantilla no encontrada", "intent": "fuzz.track.send"}
        if not self.port_lock.acquire(blocking=False):
            return self._busy("fuzz.track.send")
        # Modo continuo: reemite el swipe en bucle hasta `fuzz.track.stop`, para
        # dar tiempo a acercar la tarjeta al lector (igual que GUI/CLI).
        continuous = bool(p.get("continuous"))
        repeat = 0 if continuous else int(p.get("repeat", 1))
        interval = float(p.get("interval", 0.6))
        stop_ev = threading.Event()
        self.mag_stop = stop_ev

        def run():
            try:
                d = self._device()
                if continuous:
                    self.broadcast({"event": "fuzz.result", "ok": True,
                                    "text": f"magspoof continuo: {t.id} (Detener para parar)"})
                bombercat.magspoof_emit(
                    d, track1=t.track1, track2=t.track2,
                    repeat=repeat, interval=interval, stop=stop_ev.is_set,
                    on_emit=lambda i, r: self.broadcast(
                        {"event": "fuzz.progress", "text": f"swipe {i}: {r}"}))
                if not continuous:
                    self.broadcast({"event": "fuzz.result", "ok": True,
                                    "text": f"magspoof enviado: {t.id}"})
                else:
                    self.broadcast({"event": "fuzz.result", "ok": True,
                                    "text": f"magspoof detenido: {t.id}"})
            except Exception as e:
                self.broadcast({"event": "fuzz.result", "ok": False, "text": str(e)})
            finally:
                self.mag_stop = None
                self.port_lock.release()

        threading.Thread(target=run, daemon=True).start()
        return None

    def fuzz_track_stop(self) -> dict:
        if self.mag_stop:
            self.mag_stop.set()
            return {"event": "notice", "text": "deteniendo magspoof…"}
        return {"event": "notice", "text": "no hay magspoof activo"}

    def fuzz_ndef_emit(self, p: dict):
        tmpls = cardfuzz.ndef_templates(**_overrides(p, ("url", "text")))
        t = cardfuzz.get_ndef_template(tmpls, p.get("id", ""))
        if not t:
            return {"event": "error", "text": "plantilla no encontrada", "intent": "fuzz.ndef.emit"}
        self.start_emu("ndef", hex=t.to_hex())
        return None

    def fuzz_emv_write(self, p: dict):
        from emvy.core.cardwrite import update_record, write_status
        tmpls = cardfuzz.emv_templates(**_overrides(p, ("pan", "name", "expiry")))
        t = cardfuzz.get_emv_template(tmpls, p.get("id", ""))
        if not t:
            return {"event": "error", "text": "plantilla no encontrada", "intent": "fuzz.emv.write"}
        sfi = int(p.get("sfi", 1))
        rec = int(p.get("record", p.get("rec", 1)))
        if not self.port_lock.acquire(blocking=False):
            return self._busy("fuzz.emv.write")

        def run():
            try:
                d = self._device()
                reader = bombercat.open(d, mode="passthrough")
                try:
                    resp = update_record(self._wrap_pcap(reader.transceive), sfi, rec, t.to_record())
                finally:
                    if reader.close:
                        reader.close()
                sw = (resp.sw1 << 8) | resp.sw2
                self.broadcast({"event": "fuzz.result", "ok": bool(resp.ok),
                                "text": f"UPDATE RECORD sfi={sfi} rec={rec}",
                                "detail": f"{sw:04X} — {write_status(sw)}"})
            except Exception as e:
                self.broadcast({"event": "fuzz.result", "ok": False, "text": str(e)})
            finally:
                self.port_lock.release()

        threading.Thread(target=run, daemon=True).start()
        return None

    # -- dispatch --
    def dispatch(self, c: Client, msg: dict):
        it = msg.get("intent")
        if it == "device.status":
            return self.device_status()
        if it == "device.reboot":
            try:
                bombercat.reboot(self._device())
            except Exception as e:
                return {"event": "error", "text": str(e), "intent": it}
            return self.device_status()
        if it == "card.capture":
            self.capture(msg.get("mode", "auto"), raw=bool(msg.get("raw")))
            return None
        if it == "card.scan_ram":
            self.scan_ram()
            return None
        if it == "cards.list":
            return self.cards_list()
        if it == "card.analyze":
            idx = msg.get("index")
            return self.analyze_card(int(idx) if idx is not None else None)
        if it == "card.fingerprint":
            return self.fingerprint_card(msg)
        if it == "card.cryptogram":
            return self.cryptogram_report()
        if it == "profiles.list":
            return self.profiles_list()
        if it == "profile.apply":
            return self.profile_apply(msg)
        if it == "pcap.status":
            return self.pcap_status()
        if it == "pcap.new":
            return self.pcap_new()
        if it == "write.presets":
            return self.write_presets()
        if it == "write.preview":
            return self.write_preview(msg)
        if it == "write.personalize":
            return self.write_personalize(msg)
        if it == "mut.list":
            return self.mut_list()
        if it == "mut.preview":
            return self.mut_preview(msg)
        if it == "emu.emv.start":
            source = msg.get("source", "test")
            if source == "card":
                self.emulate_card(int(msg.get("index", -1)))
            else:
                self.start_emu("emv", from_ram=(source == "ram"), cid=msg.get("cid", "40"))
            return None
        if it in ("emu.emv.stop", "emu.ndef.stop"):
            return self.stop_emu()
        if it == "emu.ndef.start":
            hexs = msg.get("hex")
            if not hexs and msg.get("template"):
                t = cardfuzz.get_ndef_template(cardfuzz.ndef_templates(), msg["template"])
                hexs = t.to_hex() if t else None
            if not hexs:
                return {"event": "error", "text": "hex o template requerido", "intent": it}
            self.start_emu("ndef", hex=hexs)
            return None
        if it == "fuzz.track.list":
            return self.fuzz_list("track")
        if it == "fuzz.emv.list":
            return self.fuzz_list("emv")
        if it == "fuzz.ndef.list":
            return self.fuzz_list("ndef")
        if it == "fuzz.track.send":
            return self.fuzz_track_send(msg)
        if it == "fuzz.track.stop":
            return self.fuzz_track_stop()
        if it == "fuzz.ndef.emit":
            return self.fuzz_ndef_emit(msg)
        if it == "fuzz.emv.write":
            return self.fuzz_emv_write(msg)
        return {"event": "error", "text": f"intent desconocido: {it}", "intent": it}

    # -- servidor --
    def _client_loop(self, c: Client) -> None:
        c.send({"event": "hello", "proto": PROTO, "version": VERSION, "device": self.device_status()})
        buf = b""
        try:
            while c.alive and not self._stop.is_set():
                try:
                    data = c.conn.recv(4096)
                except OSError:
                    break
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if len(line) > MAX_LINE:
                        c.close()
                        return
                    self._handle_line(c, line)
                if len(buf) > MAX_LINE:
                    c.close()
                    return
        finally:
            with self.clock:
                self.clients.discard(c)
            c.close()

    def _handle_line(self, c: Client, raw: bytes) -> None:
        line = raw.strip()
        if not line:
            return
        try:
            msg = json.loads(line)
        except Exception:
            c.send({"event": "error", "text": "JSON inválido"})
            return
        if not isinstance(msg, dict) or "intent" not in msg:
            c.send({"event": "error", "text": "intent requerido"})
            return
        try:
            resp = self.dispatch(c, msg)
        except Exception as e:
            c.send({"event": "error", "text": f"{type(e).__name__}: {e}", "intent": msg.get("intent")})
            return
        if resp is not None:
            if msg.get("id") is not None:
                resp["id"] = msg["id"]
            c.send(resp)

    def serve(self) -> None:
        d = sock_dir()
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o700)
        try:
            os.unlink(SOCK_PATH)
        except FileNotFoundError:
            pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(SOCK_PATH)
        os.chmod(SOCK_PATH, 0o600)
        srv.listen(MAX_CLIENTS)
        srv.settimeout(0.5)
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    if _peer_uid(conn) != os.getuid():
                        conn.close()
                        continue
                except Exception:
                    conn.close()
                    continue
                with self.clock:
                    if len(self.clients) >= MAX_CLIENTS:
                        conn.close()
                        continue
                    c = Client(conn)
                    self.clients.add(c)
                threading.Thread(target=self._client_loop, args=(c,), daemon=True).start()
        finally:
            if self.emu_stop:
                self.emu_stop.set()
            if self._pcap is not None:
                try:
                    self._pcap.close()
                except Exception:
                    pass
            with self.clock:
                cs = list(self.clients)
            for c in cs:
                c.close()
            try:
                os.unlink(SOCK_PATH)
            except OSError:
                pass


def _peer_uid(conn: socket.socket) -> int:
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    return uid


def main() -> None:
    os.umask(0o077)
    if os.geteuid() == 0:
        print("emvyd no debe correr como root", file=sys.stderr)
        sys.exit(1)
    sup = Supervisor()
    for s in (signal.SIGINT, signal.SIGTERM):
        signal.signal(s, lambda *_a: sup._stop.set())
    print(f"emvyd escuchando en {SOCK_PATH}", file=sys.stderr)
    sup.serve()


if __name__ == "__main__":
    main()
