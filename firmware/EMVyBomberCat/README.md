# EMVyBomberCat — firmware "navaja suiza" para pruebas de tarjetas

Firmware unificado para BomberCat (Electronic Cats, RP2040 + NINA WiFi + PN7150 NFC)
que combina, en una sola imagen, lo del lector EMV propio con capacidades oficiales,
todo manejable por **serie** desde EMVyController.

## Modos (por comando serie, @115200)

| Comando serie              | Modo   | Qué hace                                              |
|----------------------------|--------|------------------------------------------------------|
| `ping` / `info` / `identify` | control | Descubrimiento (Discovery Contract) → `+OK bombercat` / `:fw_name…+OK` / `+OK`+LED |
| `SCAN <centavos>`          | EMV    | Flujo EMV contactless → `JSON_START/…/JSON_END`      |
| `WAIT [ms]`                | APDU   | Espera tarjeta ISO-DEP (`READY:` / `ERR:NOCARD`)     |
| `APDU:<hex>` / `RELEASE`   | APDU   | Passthrough de APDU (`RESP:<hex+SW>`)                |
| `TAG` / `TAGS`             | TAGS   | Lee un tag NFC → `TAG:<proto> TECH:<t> UID:<hex>`    |
| `MAG:<track1>\|<track2>`   | MAG    | Emula un swipe de banda magnética (magspoof) → `OK`  |
| `EMU:<hex>`                | NDEF   | Emula un tag NFC Type 4 (NDEF); observable y cancelable |
| `CARDSCAN`                 | EMV    | Lee una tarjeta EMV por NFC y la guarda en **RAM** del firmware |
| `EMUEMV[:MSD\|aid\|pan\|exp\|t2\|cid\|RAM[ \|cid]]` | EMV | Emula tarjeta EMV: sin args=Visa prueba perfil **qVSDC** (default); `:MSD`=perfil **MSD** (Magnetic Stripe Data, GPO formato `80`, sin criptograma); `:hex…`=captura del host (qVSDC); `:RAM`=la escaneada con CARDSCAN (qVSDC); `cid` (5º campo) = decisión de criptograma 40=TC offline (default host) / 80=ARQC online / 00=AAC (no aplica en MSD) |
| `STOP`                     | EMU    | Detiene la emulación en curso (NDEF o EMV) → `EMU:DONE` |
| `REBOOT` / `RESET`         | —      | Reinicia el MCU (`NVIC_SystemReset`); el USB se re-enumera |

**Emulación NDEF observable** (`EMU:<hex>`): el firmware bombea el card-emulation loop él mismo
(`cardModeReceive`/`cardModeSend` + `T4T_NDEF_EMU_Next`), así que reporta por serie **cada APDU del
lector** — qué app/fichero selecciona (`EMU:RX SELECT-APP/-CC/-NDEF`) y qué offset lee
(`EMU:RX READ off=<n> len=<n>`), la respuesta (`EMU:TX <hex>`) y `EMU:MSG-SENT` al entregar el mensaje.
No bloquea: arranca (`EMU:START`) y sigue hasta `STOP`/`RELEASE`, otro `EMU:`, `REBOOT`, o el auto-stop
de seguridad (180 s) → `EMU:DONE sent=<k> reason=<...>`.

**Emulación de tarjeta EMV** (`EMUEMV`): en vez de un tag NDEF, responde al flujo EMV contactless de un
**terminal de pago** (`SELECT PPSE → FCI`, `SELECT AID → FCI con PDOL`, `GPO → 77 fast-path con el
criptograma dentro`, `GENERATE AC`) con datos canned, para que el terminal **avance y revele su
configuración**. El GPO es **fast path qVSDC puro**, réplica estructural de una tarjeta Visa real que
un POS de prueba acepta (validado con `probe-card` sobre tarjeta bancaria): `77{ 82 AIP=2000, 57
track2, 5F20 "PAYWAVE/VISA", 5F34, 9F10 IAD, 9F26 AC, 9F27 CID, 9F36 ATC, 9F5D, 9F6C CTQ, 9F6E FFI }`
— **sin AFL** (el terminal no hace READ RECORD y la transacción puede completar en el GPO). Los FCIs
del PPSE y del SELECT AID replica a la tarjeta real (label `50`/`9F12` "VISA DEBITO", `5F2D`, `9F11`,
`BF0C{9F5A, IIN 42}` — el IIN va DENTRO del BF0C; un TLV mal formado aquí hacía que el POS abortara
con "tarjeta ilegible"). Reporta
`EMU:RX SELECT-PPSE`, `EMU:RX SELECT-AID <hex> (ESQUEMA)`, y sobre todo el **PDOL del GPO decodificado**
(`  PDOL TTQ(9F66)=… Monto(9F02)=… Pais(9F1A)=… Divisa(5F2A)=… UN(9F37)=…`) y el CDOL1 del GENERATE AC.
**No** genera un criptograma válido (sin la clave del emisor). El **5º campo opcional `<cid>`**
(`EMUEMV:<aid>|<pan>|<exp>|<track2>|<cid>`, también `EMUEMV:RAM|<cid>`) fija la **decisión de
criptograma** (tag 9F27) y, con ella, si el cobro se completa:
`40` = **TC** → el terminal aprueba **offline** y la transacción **completa** (como los cobros
contactless de bajo monto; sin ODA anunciada —AIP 1800— el terminal no puede verificar el AC
dummy y acepta la decisión de la tarjeta). `80` = **ARQC** → el terminal intenta ir **online** y
el cobro se cuelga esperando una autorización que el criptograma fake jamás obtendrá (comportamiento
histórico). `00` = **AAC** → declinada. El firmware confirma `EMU:CARD aid=.. pan=.. exp=.. t2=.. cid=..`
y en el GENERATE AC reporta la decisión efectiva (`EMU:RX GENERATE-AC pide=ARQC da=TC …`). El host
(EMVy ≥ la versión con `cid`) siempre lo manda; firmware viejo lo ignora y siempre va online.
Con `EMUEMV:<aid>|<pan>|<exp>|<track2>`
(hex; vacío = default) presenta los datos de una **captura real** en vez de la Visa de prueba;
el firmware confirma los campos. `emvy bombercat emv-emulate [--card cap.json] [--cid 40|80|00]`
o la Fuente "EMV · tarjeta de pago" (con selector de captura y **Decisión**) en la pestaña Fuzzing.

**Perfil MSD (Magnetic Stripe Data)** (`EMUEMV:MSD`): perfil contactless alterno al qVSDC de arriba,
Fase N1 de [`docs/salmg/nfcopy.md`](../../docs/salmg/nfcopy.md) (puerto del script `NFCopy` de Salvador
Mendoza). MSD es el camino contactless más viejo y simple — algunos kernels de terminal **caen a MSD**
cuando el qVSDC no cuadra — y se distingue del qVSDC en un solo punto: el **formato de la respuesta del
GPO**. qVSDC responde la plantilla `77` con el criptograma (IAD/AC/ATC/CID/CTQ/FFI) empaquetado dentro;
MSD responde el formato **`80`** (tag 80 primitivo, plano): `80 06 0080 08010100` — **AIP=`0080`** (MSD
soportado; sin SDA/DDA/CDA) + **AFL=`08010100`** (SFI 1, registros 1-1), **sin criptograma alguno** en el
GPO (`emvBuildGpoRespMsd`). El AFL hace que el terminal haga READ RECORD (se reusa `emvBuildRecord`, con
el track2 en el tag 57). El SELECT AID también cambia: label `"VISA CREDIT"` (en vez de `"VISA DEBITO"`)
y un PDOL corto que solo pide el TTQ (`9F6602`, en vez del PDOL largo de qVSDC) — ambos, igual que el AID
Visa `A0000000031010`, idénticos a `emvy/core/emulation.py` (la implementación Python de referencia) y al
`VISAMSD[...]` original de NFCopy. **Aditivo y sin riesgo**: `EMUEMV` a secas (sin `:MSD`) sigue sirviendo
exactamente el qVSDC de siempre (bytes sin cambios, validado en hardware real); el perfil se fija con
`gEmuProfile` y se repone a `0` (qVSDC) en cada `STOP`/`RELEASE`/`REBOOT`, así que una sesión MSD nunca
deja "pegado" el perfil para la siguiente. El log reporta `EMU:START mode=emv profile=msd` al arrancar en
este perfil (sin sufijo cuando es qVSDC, igual que antes).

**Escanear → RAM → reemular (on-device)**: `CARDSCAN` lee una tarjeta por NFC y la guarda en la RAM del
firmware (`EMU:SCANNED aid=.. pan=..`); luego `EMUEMV:RAM` la presenta al terminal — todo en la placa, sin
PC ni archivos, hasta reiniciar. `emvy bombercat cardscan` + `emvy bombercat emv-emulate --ram`, o en la
pestaña Fuzzing los botones **Escanear→RAM (BomberCat)** / **Escanear→memoria** y las fuentes EMV
"(tarjeta en RAM del BomberCat)" / "(tarjeta escaneada en memoria de la app)".

También levanta el **AP WiFi `EMVyBomberCat`** (clave `bombercat`, `http://192.168.4.1`) con el
panel web del lector EMV (branding "parte de EMVy Controller"; `/scan`, `/test`, `/log`).

Desde EMVy — interacción **directa** con el firmware (mismo `Transceiver` que cualquier lector):
- `emvy bombercat dump [--raw] [--save nombre]` — volcado completo de la tarjeta
- `emvy bombercat write record|binary|data|append ...` — **escribe** en la tarjeta
- `emvy bombercat analyze` — capacidades/CVM/ODA (AIP, cert. del emisor…)
- `emvy bombercat read` / `-r bombercat discover|apdu|info …` (EMV JSON + passthrough genérico)
- `emvy bombercat cmd TAG` (lee un tag) · `emvy bombercat cmd "MAG:%B4111...^X^...?|;4111...=...?"`
  (emite banda)
- `emvy fuzz ndef emit <plantilla>` (emula un tag NDEF; imprime la actividad del lector APDU-a-APDU)
- `emvy bombercat reboot` (reinicia la placa; reconecta el lector después)

Todos aceptan `--port /dev/ttyACMx` para fijar el puerto si hay más de un dispositivo serie.

## Discovery Contract (plano de control conforme)

Este firmware implementa el **BomberCatControl Discovery Contract v1.0**
(`docs/BomberCatControl-Discovery-Contract.md`, normativo) en su **plano de control**,
para que cualquier host conforme —el CLI de `bombercat-tools`, la GUI y la TUI de EMVy—
lo descubra e identifique de forma **idéntica**:

| Estímulo (host→device) | Respuesta (device→host)                    | Cláusula |
|------------------------|--------------------------------------------|----------|
| `ping` (o `PING`/`Ping`) | `+OK bombercat`  (sin data lines)        | §5, C-6/C-7 |
| `info`                 | `:fw_name emvybombercat` · `:fw <v>` · `:role emv-multitool` · `:state idle\|emulating` · `+OK` | §6.1, C-8 |
| `identify`             | `+OK` inmediato + parpadeo de LED asíncrono (~2 s) | §6.2, C-9 |
| `<verbo desconocido>`  | `-ERR unknown command <verb>`              | §6.3.3, C-11 |

- El verbo es **case-insensitive** (el dispatcher compara en mayúsculas), así que
  `ping`/`PING`/`Ping` producen la misma respuesta (§5.1) — esto reconcilia el `PING`
  (mayúsculas) del reader de EMVy con el `ping` (minúsculas) del CLI del vendor. Lo
  mismo vale para **todos** los verbos operativos (`WAIT`/`APDU:`/`SCAN`/`EMU:`…),
  no solo el plano de control.
- Al arrancar emite el banner `+OK bombercat ready`, **antes** de aceptar comandos —
  igual que el rework upstream (bombercat-firmware v1.1.x). Los hosts conformes lo
  saltan: EMVy Controller (`_wait_ping_ack` en `emvy/readers/bombercat.py` lo descarta
  al esperar el ack de `PING`) y el `DeviceLink` de bombercat-tools (resetea el buffer
  antes de cada comando; y aun colado, `+OK bombercat ready` satisface
  `ok AND "bombercat" in message`).
- `:state` reporta el estado real de emulación: `emulating` mientras una sesión
  `EMU:`/`EMUEMV` está activa (`gEmuActive`), `idle` en cualquier otro caso (el
  barrido `SCAN`/`CARDSCAN` es bloqueante, así que no hay estado intermedio "scanning"
  observable por INFO). Se mantiene `:role emv-multitool` por retrocompatibilidad con
  hosts EMVy antiguos; los hosts conformes al contrato leen `:state`.

**Dialecto EMU: extensión local vs rework upstream.** Dos líneas de la emulación EMV
tienen campos EXTRA respecto al rework upstream (el host EMVy las parsea en ambas
variantes, ver `parse_emu_card`/`parse_generate_ac` en `emvy/readers/bombercat.py`):
  * `EMU:CARD aid=.. pan=.. exp=.. t2=.. cid=..` — el 5º campo `cid=` NO existe
    upstream (el rework no fija decisión de criptograma desde el host).
  * `EMU:RX GENERATE-AC pide=ARQC da=TC <hex>` — el token `da=` (decisión efectiva de
    la tarjeta emulada) NO existe upstream: `pide=<t> <hex>` va directo al hex, que es
    siempre el último token en ambos dialectos.
- El parpadeo de `identify` **no bloquea** el plano de control: la respuesta `+OK` sale
  al instante y el LED se bombea desde `loop()` (`identifyPump`, §6.2.1).

**Desviación conocida (transitoria).** Los verbos **operativos** (`WAIT`/`APDU:`→`RESP:`,
`SCAN`→`JSON_*`, `EMU:`/`EMUEMV`→`EMU:*`, `MAG:`/`RELEASE`/`STOP`→`OK`) conservan el
**dialecto histórico** en vez del framing `+OK`/`-ERR` del contrato (§2.7/§3), por
retrocompatibilidad con `emvy/readers/bombercat.py`, que aún habla ese dialecto. Migrarlos
al framing del contrato es **Fase 2** y depende de que el host se actualice primero (PR en
curso). El descubrimiento (ping/info/identify/verbo-desconocido) —lo que hace que la placa
aparezca con ✓ en `device list`— ya es conforme.

## Estructura (sketch multi-archivo — Arduino concatena los .ino)

- `EMVyBomberCat.ino` — base: lector EMV + passthrough + servidor web + dispatcher serie.
- `modes_tags.ino`    — modo TAGS (reusa el objeto `nfc` PN7150).
- `modes_mag.ino`     — modo MAG (magspoof, pines A=6/B=7).
- `certs.h`           — certificados del servidor web (del lector original).

## Compilar y flashear

### Requisitos (wiki: "First Steps with Arduino")
1. Arduino IDE.
2. Board Manager URL: `https://electroniccats.github.io/Arduino_Boards_Index/package_electroniccats_index.json`
3. Instalar **"Electronic Cats Mbed OS RP2040 Boards"**.
4. Librerías: **Electroniccats_PN7150**, **WiFiNINA**, **ArduinoJson**.

### Opción A — Arduino IDE
Abre `EMVyBomberCat.ino`, selecciona la placa BomberCat, y sube (Upload).

### Opción B — arduino-cli
```sh
./build.sh            # compila (y opcionalmente sube con: ./build.sh upload)
```
También desde la TUI de EMVy: pestaña **BomberCat** → elige el sketch → **Compilar** /
**Compilar y subir (picotool)**.

> **Importante**: esta placa sube por **picotool** (`bombercat.upload.tool=picotool`; reset a
> 1200-bps + carga directa del `.elf`/`.bin` vía `arduino-cli upload`), **no** por `.uf2`. El
> flasheo `.uf2` (BOOTSEL + copiar a `RPI-RP2`) es el que usa `bombercat-tools` para las imágenes
> **oficiales** prebuilt (NFCGate, magspoof…) — no para tu propio firmware compilado aquí.

**Permisos USB (Linux)**: picotool/`arduino-cli upload` necesitan acceso crudo al dispositivo RP2040
en modo BOOTSEL (`idVendor=2e8a`). Sin una regla `udev`, falla con *"No accessible RP2040 devices...
try sudo or check your permissions"* aunque el touch-reset a 1200-bps sí funcione. Arréglalo una vez:
```sh
echo 'SUBSYSTEM=="usb", ATTRS{idVendor}=="2e8a", MODE="0666"' | sudo tee /etc/udev/rules.d/99-pico.rules
sudo udevadm control --reload-rules && sudo udevadm trigger
```
**Alternativa sin permisos**: convierte el `.elf` a `.uf2` con la herramienta del paquete de la placa
y cópialo a la unidad `RPI-RP2` montada (funciona siempre, sin udev ni sudo):
```sh
ELF2UF2=$(find ~/.arduino15 -iname elf2uf2 | head -1)
"$ELF2UF2" build/EMVyBomberCat.ino.elf build/EMVyBomberCat.ino.uf2
cp build/EMVyBomberCat.ino.uf2 /run/media/$USER/RPI-RP2/   # placa en BOOTSEL (doble-tap RESET)
```

### Flasheo rápido de imágenes OFICIALES (sin compilar)
Para intercambiar al firmware oficial (NFCGate/magspoof/DetectTags…):
```sh
emvy bombercat fw list
emvy bombercat fw flash NFCGate
```
(La BomberCat debe entrar en modo bootloader — doble-tap RESET si no entra sola.)

> Uso autorizado (pentest/lab con tarjetas propias). NFC/magspoof requieren el
> hardware del BomberCat (PN7150 + bobina); en otros RP2040 sólo corre el
> andamiaje WiFi/serie.
