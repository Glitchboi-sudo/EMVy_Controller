# EMVy Controller — port M5Stack Cardputer Zero

Versión **portátil** de EMVy Controller para el **M5Stack Cardputer Zero**. Conectas
tu **BomberCat por USB** y haces en mano lo esencial de EMVy: **capturar/explorar**
tarjetas, **emular** EMV/NDEF y **fuzzing** de terminales — sin PC.

> El Cardputer Zero **no** es un ESP32: es un Raspberry Pi CM0 (RP3A0) con **Debian 13
> arm64**. Por eso el núcleo `emvy/` de Python se reutiliza **intacto** como librería; no
> se reescribe nada de la lógica EMV. Se construye una **GUI nueva** (LVGL nativa) y se
> dejan fuera la TUI/CLI como interfaz.

## Arquitectura

```
┌──────────────────────────┐   socket Unix NDJSON   ┌───────────────────────────┐
│  emvy-zero-ui (C++/LVGL)  │ ◀───(intents/events)──▶ │  emvyd (supervisor Python) │
│  fbdev /dev/fb0 320×170   │                         │  dueño de /dev/ttyACM0     │
│  teclado tca8418 (evdev)  │                         │  reutiliza emvy/ intacto   │
└──────────────────────────┘                         └───────────────────────────┘
```

- **UI** (`ui/`): LVGL 9.5 sobre framebuffer + teclado evdev. Pantallas: Inicio,
  Capturar/Explorar (árbol TLV), Emular (EMV/NDEF con log en vivo), Fuzzing (banda/
  EMV/NDEF). Pila de pantallas, navegación por teclado (Arriba/Abajo mueven, Enter
  abre, **Esc** vuelve). Sin estado de hardware: manda intents, refleja events.
- **Supervisor** (`supervisor/`): `emvyd.py` es el **único dueño** del puerto serie
  del BomberCat (una op a la vez). Reutiliza `emvy.readers.bombercat`,
  `emvy.session.capture`, `emvy.core.cardfuzz`. Socket `AF_UNIX`/NDJSON (ver
  `supervisor/protocol.md`), 0600, SO_PEERCRED, colas acotadas. Corre como el
  usuario, nunca root.

El patrón **UI↔supervisor** (en vez de un solo proceso) es necesario porque el
BomberCat expone **un** `/dev/ttyACM*`: concentrar su propiedad en un daemon evita
colisiones y una emulación huérfana que sature el equipo (512 MB).

## Construir

### UI (en el dispositivo, build nativo arm64)

```sh
cd ui
cmake -S . -B build -G Ninja     # baja LVGL 9.5 en el primer configure
ninja -C build -j2               # -j2: no agotar la RAM (512 MB) → build/emvy-zero-ui
```
Requiere `cmake` (≥3.31), `ninja`, `g++`. Salida por `/dev/fb0`; teclado desde
`/dev/input/cardputer-zero-internal` (override: `EMVY_KBD_DEV`).

### Paquete `.deb` + APPLaunch (en el dispositivo)

```sh
bash packaging/build-deb.sh      # -> emvy-zero_<ver>_arm64.deb
sudo apt install -y --no-install-recommends ./emvy-zero_<ver>_arm64.deb
```
Instala la UI en `/usr/bin/emvy-zero-ui`, el supervisor y el paquete `emvy`
vendorizado en `/usr/lib/emvy-zero/`, el lanzador en `/usr/share/APPLaunch/bin/
emvy-zero`, la entrada `.desktop` y el **icono de EMVy** en
`/usr/share/APPLaunch/share/images/emvy-zero.png`. Aparece en el launcher como
**«EMVy Controller»**. Dependencias Debian: `python3` (3.13) + `python3-serial`.

## Probar sin pantalla (headless)

El estado se valida capturando el framebuffer crudo (`/dev/fb0`, RGB565) y la
navegación inyectando teclas con un teclado virtual uinput (ver los scripts de
integración del repo de desarrollo). El supervisor se prueba con el cliente
`supervisor/emvyctl_sock.py`.

## Uso previsto

Pentest/laboratorio/CTF con tarjetas **propias o de laboratorio**. No usar contra
tarjetas ajenas ni para fraude.
