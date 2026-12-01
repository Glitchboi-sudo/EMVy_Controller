# Hardware soportado

EMVy Controller aísla el hardware detrás de la abstracción `Transceiver`, así que la misma lógica EMV
funciona por cualquier backend. Si falta una dependencia o el hardware, ese backend simplemente no
aporta dispositivos (**degradación elegante**).

| Backend | Dependencia | Cubre | Notas |
|---|---|---|---|
| **pcsc** | `pyscard` | chip de contacto + contactless PC/SC | requiere `pcscd` + driver `ccid` |
| **nfc** | `nfcpy` | NFC/ISO-DEP (EMV contactless, Type 4) | PN532/PN533, ACR122 (libnfc), RC-S380 |
| **msr** | `evdev` / `pyserial` | banda magnética (HID / serie) | parsea el swipe con `core.track` |
| **bombercat** | `pyserial` | EMV contactless, passthrough APDU, magspoof, relay, emulación | Electronic Cats RP2040 |

---

## PC/SC (lectores de chip)

Es el backend por defecto y el más estable. Requiere el daemon `pcscd` y el driver CCID del sistema
(ver [`INSTALACION.md`](INSTALACION.md)).

```sh
lsusb | grep -i reader        # verifica el lector (p.ej. Alcor AU9540)
emvy readers                   # lo debe listar como backend 'pcsc'
emvy atr                       # inserta una tarjeta y lee su ATR
```

El socket `pcscd.socket` lo arranca/para la app automáticamente (`systemctl` vía polkit, sin sudo en
la mayoría de setups); si no tiene permiso, actívalo a mano: `sudo systemctl enable --now pcscd.socket`.

---

## NFC / contactless

Con `nfcpy` (extra `[nfc]`). EMV contactless habla APDUs sobre ISO-DEP, así que el mismo `core.emv`
funciona sin cambios. También lee tags **NFC Forum Type 4** (NDEF) con `emvy dump --mode nfc`.

---

## Banda magnética

Con `evdev` (lectores HID que "teclean" el swipe) o `pyserial` (lectores serie), extra `[msr]`.

```sh
emvy -r msr track --read       # lee un swipe del lector MSR
```

---

## BomberCat (Electronic Cats, RP2040)

Placa versátil por USB serie: lector EMV contactless, passthrough APDU, magspoof, relay NFC y
**emulación** de tag NDEF o de tarjeta EMV (para perfilar/fuzzear terminales). Extra `[bombercat]`.

```sh
emvy bombercat setup                 # prepara el framework oficial (venv aislado)
emvy bombercat read --save cap1      # lee EMV contactless → captura
emvy -r bombercat discover|apdu|info # úsalo como cualquier lector
emvy bombercat fw list               # firmwares oficiales (UF2)
emvy bombercat fw flash NFCGate      # descarga + flashea (bootloader UF2)
```

### Firmware

- **Oficiales prebuilt** (`.uf2`): se flashean por bootloader UF2 (reset 1200-bps → unidad `RPI-RP2`;
  si no entra solo, doble-tap RESET). Recuperable vía BOOTSEL.
- **Firmware unificado EMVy** (`firmware/EMVyBomberCat/`): EMV + passthrough + tags + magspoof +
  emulación NDEF/EMV. Se **compila** con `arduino-cli` y se **sube por picotool**
  (`arduino-cli upload`, **no** por `.uf2` — el `.uf2` a `RPI-RP2` es solo para las imágenes
  oficiales).

### Gotchas conocidos en Linux

- **Regla udev para subir firmware**: `arduino-cli upload` / picotool puede fallar con "try sudo or
  check your permissions". Solución:

  ```sh
  echo 'SUBSYSTEM=="usb", ATTRS{idVendor}=="2e8a", MODE="0666"' | \
    sudo tee /etc/udev/rules.d/99-pico.rules
  sudo udevadm control --reload-rules --trigger
  ```

- **Identificación USB**: un BomberCat genuino puede enumerar como
  `2341:005e Arduino SA Nano RP2040 Connect` por un bug de packaging del core
  `electroniccats:mbed_rp2040` v2.0.0. Es **cosmético**; el mapeo de pines (IRQ=11/VEN=13 del PN7150)
  es correcto. Detalle completo en `CLAUDE.md §12`.

Para el detalle de la emulación NDEF/EMV observable, los comandos serie y el relay NFC, ver
`CLAUDE.md §9`.

## Relay MITM de contacto (vpcd / vsmartcard)

El relay de **contacto** terminal↔tarjeta de EMVy (`emvy relay start`) no necesita hardware
extra además del lector PC/SC que ya uses: el SO ve una **tarjeta virtual** servida por el driver
**`vpcd`** del proyecto **vsmartcard**, y EMVy reenvía cada APDU al lector real (opcionalmente
pasándolo por el motor de mutaciones e intercept, y grabándolo). Es la Fase 1 de
`docs/atrium/05-relay-mitm-y-hardware.md`.

**Qué hace falta (una vez):** compilar e instalar **vsmartcard** (`vpcd` + `virtualsmartcard`)
desde fuente — no suele venir en paquetes. En Arch/Debian, a grandes rasgos:

```sh
# deps de build: pcsclite, help2man, autotools (ajusta al gestor de tu distro)
git clone https://github.com/frankmorgner/vsmartcard
cd vsmartcard/virtualsmartcard
autoreconf -vis && ./configure --sysconfdir=/etc && make && sudo make install
# registra el lector virtual vpcd en pcscd:
#   /etc/reader.conf.d/vpcd  → FRIENDLYNAME "Virtual PCD", DEVICENAME 0.0.0.0:0x8C7B (35963), LIBPATH .../libifdvpcd.so
sudo systemctl restart pcscd
```

`vpcd` queda **escuchando** en `localhost:35963` (puerto por defecto). Comprueba el estado con:

```sh
emvy relay status            # ¿vpcd accesible? ¿lector virtual registrado en PC/SC?
```

**Uso:**

```sh
emvy -r 0 relay start                      # reenvía el lector 0 a la tarjeta virtual
emvy -r 0 relay start --mutations COMBO-A   # + muta en vuelo (playbook COMBO)
emvy -r 0 -R relay start                     # + graba la sesión (<proyecto>/sessions/)
```

Pon la tarjeta real en el lector `-r`, arranca el relay (foreground, **Ctrl-C** para parar) y usa
el terminal/POS contra la tarjeta virtual: su tráfico pasa por EMVy. El protocolo de socket de
`vpcd` lo habla `emvy/readers/vpcd.py` directamente (no depende de la librería de vsmartcard en
tiempo de ejecución); la lógica es testeable offline (`tests/test_vpcd.py` con socket falso), pero
el **camino end-to-end requiere vpcd instalado** y validarlo con un lector + tarjeta reales.
