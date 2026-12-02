# Protocolo del supervisor `emvyd` (port Cardputer Zero)

La UI LVGL (`emvy-zero-ui`, C++) y el supervisor (`emvyd`, Python) hablan por un
**socket Unix** con **un objeto JSON compacto por línea** (`\n`-terminado, UTF-8).

- **Socket:** `$XDG_RUNTIME_DIR/emvy-zero/supervisor.sock` (fallback
  `/tmp/emvy-zero-<uid>/supervisor.sock`). `AF_UNIX`/`SOCK_STREAM`, archivo `0600`,
  dir `0700`, ambos lados verifican `SO_PEERCRED.uid == getuid()` (confianza misma-UID).
- **Framing:** una línea = un objeto JSON. `MAX_LINE = 64 KiB`. Líneas inválidas/
  sobredimensionadas → se corta la conexión.
- **Dirección:** el cliente manda **intents** (`{"intent": "...", ...}`), el
  supervisor manda **events** (`{"event": "...", ...}`). Un intent puede llevar
  `"id"`; el event de respuesta lo refleja. Los events asíncronos (progreso,
  stream de emulación) se **difunden** a todos los clientes sin `id`.
- **Dueño del recurso:** `emvyd` es el único dueño de `/dev/ttyACM0` (BomberCat).
  Solo una operación de puerto a la vez; mientras una emulación está viva, las
  operaciones de puerto (captura, fuzz-write) responden `error` "puerto ocupado".

## Intents

### Dispositivo
| intent | params | efecto |
|---|---|---|
| `device.status` | — | responde `device` con el estado del BomberCat |
| `device.reboot` | — | `REBOOT` del MCU; responde `device` |

### Capturar / Explorar
| intent | params | efecto |
|---|---|---|
| `card.capture` | `mode?` = `auto`\|`emv`\|`nfc` | captura lean por BomberCat; `progress*` → `card` (árbol TLV) |

El árbol TLV viene en el event `card`; la UI lo explora localmente (no hay
intent de "explorar": el estado vive en el cliente mientras la vista exista).

### Emular (perfilar/fuzzear terminales)
| intent | params | efecto |
|---|---|---|
| `emu.emv.start` | `source?` = `test`\|`ram`\|`card`, `index?`, `cid?` | emula tarjeta EMV; `card`+`index` inyecta una tarjeta guardada en RAM; stream de `emu` |
| `emu.emv.stop` | — | detiene la emulación EMV |
| `emu.ndef.start` | `hex?` \| `template?` | emula tag NDEF (hex crudo o plantilla); stream `emu` |
| `emu.ndef.stop` | — | detiene la emulación NDEF |
| `card.scan_ram` | — | `CARDSCAN` → guarda tarjeta en RAM del firmware; responde `scan` |

### Tarjetas en RAM / análisis / intel
| intent | params | efecto |
|---|---|---|
| `cards.list` | — | responde `cards` (tarjetas guardadas en RAM del supervisor; cada captura se guarda sola, máx 8) |
| `card.analyze` | `index?` | análisis de seguridad (AIP/CVM/ODA + hallazgos) de la captura `index` o la última; responde `analysis` |
| `card.fingerprint` | `index?` | huella estable (hash SHA-256) + recomendaciones de ataque; responde `fingerprint` |
| `card.cryptogram` | — | análisis ATC/ARQC/UN de reuso/replay sobre las capturas en RAM; responde `cryptogram` |
| `card.capture` | `mode?`, `raw?` | `raw:true` → dump crudo ISO 7816 (NDEF Type 4 + AIDs, sin barrido EMV). Las capturas se **persisten** en `$XDG_DATA_HOME/emvy-zero/captures/` y se recargan al arrancar |

### Perfil de terminal (variables)
| intent | params | efecto |
|---|---|---|
| `profiles.list` | — | responde `profiles` (presets kiosk/atendido/contacto/ATM + `current`) |
| `profile.apply` | `id` | aplica el perfil (alimenta el GPO de la captura); responde `notice` con los tags resultantes |

### Captura pcap (todas las transacciones)
El supervisor graba **todo** el tráfico de tarjeta a un `.pcap` DLT_ISO_14443 (abre en
Wireshark) en `$XDG_DATA_HOME/emvy-zero/pcaps/session-<epoch>.pcap`: APDUs de captura/
escritura/fuzz (vía `core.pcap.PcapTap.wrap`) y los APDUs de emulación `EMU:RX`/`EMU:TX`
(vía `record_wire_line`). El pcap se crea **perezosamente** en la 1ª transacción.
| intent | params | efecto |
|---|---|---|
| `pcap.status` | — | responde `pcap` (ruta, nº de intercambios, carpeta) |
| `pcap.new` | — | rota a un nuevo archivo .pcap; responde `notice` |

### Escritura / personalización (tarjeta reescribible)
| intent | params | efecto |
|---|---|---|
| `write.presets` | — | responde `write.list` (presets Visa/MC/Amex de prueba) |
| `write.preview` | `id` \| `pan`,`name`,`expiry`,`service_code` | responde `write.preview` (registro `70` + hex, sin tocar la tarjeta) |
| `write.personalize` | `id`\|campos, `sfi?`,`record?` | UPDATE RECORD del registro personalizado; responde `write.result` |

### Mutaciones (ATRIUM)
| intent | params | efecto |
|---|---|---|
| `mut.list` | — | responde `mut.list` (playbooks COMBO-A…E) |
| `mut.preview` | `id`, `index?` | diff offline del playbook sobre la captura `index`/última; responde `mut.preview` |

### Fuzzing
| intent | params | efecto |
|---|---|---|
| `fuzz.track.list` | — | responde `fuzz.list` (plantillas de banda) |
| `fuzz.track.send` | `id`, `pan?`,`name?`,`expiry?`,`service_code?`, `continuous?`,`repeat?`,`interval?` | magspoof; con `continuous:true` reemite en bucle (stream `fuzz.progress`) hasta `fuzz.track.stop`; responde `fuzz.result` |
| `fuzz.track.stop` | — | detiene el magspoof continuo |
| `fuzz.emv.list` | — | responde `fuzz.list` (registros EMV mutados) |
| `fuzz.emv.write` | `id`, `sfi`, `record`, `pan?`,`name?`,`expiry?` | UPDATE RECORD del registro mutado; `fuzz.result` |
| `fuzz.ndef.list` | — | responde `fuzz.list` (plantillas NDEF) |
| `fuzz.ndef.emit` | `id`, `url?`,`text?` | emula el tag NDEF mutado; stream `emu` |

## Events

| event | campos | cuándo |
|---|---|---|
| `hello` | `proto`,`version`,`device` | al conectar (saludo) |
| `device` | `present`,`port`,`fw_name`,`fw`,`role`,`state`,`ok` | estado del BomberCat |
| `progress` | `text` | avance de una operación larga |
| `card` | `apps[]` (cada una `{aid,scheme,label,children[]}`), `flags[]`, `capture_id`, `saved` (nº en RAM) | captura lista |
| `cards` | `items[]` (`{index,label}`) | tarjetas guardadas en RAM (respuesta a `cards.list`) |
| `analysis` | `lines[]`, `findings[]` | informe de seguridad (respuesta a `card.analyze`) |
| `fingerprint` | `hash`, `lines[]`, `recommendations[]` (`{attack_id,title,reason,requires_relay}`) | huella + intel (respuesta a `card.fingerprint`) |
| `write.list` | `items[]` (`{id,label}`) | presets de personalización (respuesta a `write.presets`) |
| `write.preview` | `hex`, `lines[]` | registro personalizado (respuesta a `write.preview`) |
| `write.result` | `ok`, `text`, `detail?` | resultado de `write.personalize` |
| `mut.list` | `items[]` (`{id,title,description}`) | playbooks COMBO (respuesta a `mut.list`) |
| `mut.preview` | `lines[]` | diff de mutación (respuesta a `mut.preview`) |
| `cryptogram` | `lines[]`, `replay_risk` | análisis de criptograma (respuesta a `card.cryptogram`) |
| `profiles` | `items[]` (`{id,title,description}`), `current` | perfiles de terminal (respuesta a `profiles.list`) |
| `pcap` | `path`, `exchanges`, `dir`, `error?`, `lines[]` | estado de la grabación pcap (respuesta a `pcap.status`) |
| `emu` | `line`,`kind` (`rx`\|`tx`\|`card`\|`ac`\|`info`\|`start`\|`done`) | cada línea de emulación |
| `emu.done` | `reason`,`sent?` | emulación terminada |
| `scan` | `result` | resultado de `card.scan_ram` |
| `fuzz.list` | `kind` (`track`\|`emv`\|`ndef`), `items[]` (`{id,title,description,preview?}`) | lista de plantillas |
| `fuzz.result` | `ok`,`text`,`detail?` | resultado de un disparo de fuzz |
| `fuzz.progress` | `text` | progreso de un magspoof continuo (un swipe entregado) |
| `notice` | `text` | aviso informativo |
| `error` | `text`,`intent?` | intent inválido / fallo |

Nodo TLV (`children[]`): `{tag, name, hex, ascii, fmt, children[]}`.

## Reglas de diseño (heredadas del patrón mesh-app / guide)
- El intent lleva **intención, no mecanismo** (la UI nunca manda comandos/shell).
- El supervisor es la **fuente de verdad**; la UI no guarda estado de hardware.
- Eventos asíncronos se **difunden**; sin polling.
- Colas/entradas **acotadas**; cliente lento se descarta sin bloquear al supervisor.
- La UI corre callbacks de socket **en su hilo LVGL** (ver `supervisor_client` C++).
