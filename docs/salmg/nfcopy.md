# NFCopy → EMVyController

Análisis del proyecto **NFCopy** (Salvador Mendoza — `github.com/salmg/NFCopy`,
checkout local en [`tmp/nfcopy/`](../../tmp/nfcopy/)) frente a lo que EMVy Controller
ya hace, con la propuesta de qué portar y cómo encaja en la arquitectura "núcleo
puro, efectos en los bordes".

> Hermano de este doc: [plexus.md](plexus.md). El análisis análogo de ATRIUM vive
> en [`docs/atrium/`](../atrium/README.md).

## Qué es NFCopy en una frase

Un script (Python 2, ~170 líneas, `NFCopy.py`) que pone un **ACR122U** (chip
**PN532**) en **modo target/emulación** (`TG_INIT_AS_TARGET`) vía la librería
**RFIDIOt** de Adam Laurie, y responde a un terminal/POS contactless el flujo de
una **transacción Visa MSD** con datos *canned* (constantes), midiendo el **delay
de cada APDU**. Adaptación a ACR122U de la idea de `SwipeYours` (Android). No
incluye lectura de tarjeta **a propósito** (para evitar uso fraudulento): solo
reproduce un valor preparado.

## Cómo funciona (el flujo exacto)

El bucle `TG_GET_DATA` (recibe APDU del terminal) → `TG_SET_DATA` (responde)
despacha por el comando entrante:

| Comando del terminal | Respuesta canned (`VISAMSD[...]`) |
|---|---|
| `SELECT PPSE` (`2PAY.SYS.DDF01`) | FCI que anuncia el AID `A0000000031010` (Visa) |
| `SELECT AID A0000000031010` | FCI con etiqueta "VISA CREDIT" + **PDOL** (`9F38 03 9F6602`) |
| `GPO` (`80A80000...`) | **`80 06 0080 08010100`** — formato `80`: **AIP=`0080`** + AFL |
| `READ RECORD` (`00B2...`) | `70 15 57 13 <track2 MSD> 9000` — Track2 en tag 57 |

El dato de pago es `MSDdata = '4006884501025442d24092010339000037556f'` (Track2:
PAN `4006884501025442`, caducidad/servicio `2409`, discrecional). El UID/SENS_RES/
SEL_RES del target son fijos (`uid='dc4420'`, `sens_res='0800'`, `sel_res='60'`).

## La pieza clave: **MSD ≠ qVSDC**

EMVy **ya emula** este mismísimo flujo (PPSE→AID→GPO→READ RECORD con Visa canned)
en el firmware `EMVyBomberCat` (`EMUEMV`, función `emvBuildGpoResp`), **pero con
otro perfil contactless**:

| | NFCopy | EMVy hoy (`EMUEMV`) |
|---|---|---|
| Perfil | **MSD** (Magnetic Stripe Data) | **qVSDC** (fast path) |
| Formato GPO | `80` (AIP+AFL planos) | `77` (plantilla con criptograma dentro) |
| AIP | `0080` (MSD soportado) | `2000` (como la tarjeta real capturada) |
| Criptograma | **ninguno** (MSD no lo lleva en el GPO) | `9F26`/`9F27`/`9F36` dummy en el 77 |
| Datos online | Track2 (como banda) | IAD + AC + ATC + CTQ + FFI |
| Hardware | ACR122U/PN532 (RFIDIOt, Py2) | BomberCat (PN7150) |

El **MSD** es el camino contactless más viejo y simple (emula una banda sobre
NFC); algunos kernels de terminal **caen a MSD** cuando el qVSDC no cuadra. EMVy
**no tiene perfil MSD hoy** — ese es el hueco real que NFCopy señala.

## En EMVy hoy

- `firmware/EMVyBomberCat/EMVyBomberCat.ino`: `EMUEMV` sirve el flujo **qVSDC**
  (`emvBuildPpseFci`/`emvBuildGpoResp`/`emvBuildRecord`), con inyección de datos
  reales de captura (`EMUEMV:<aid>|<pan>|<exp>|<track2>`).
- `emvy/readers/bombercat.py`: `emv_emulate(card=None, from_ram=False, ...)`.
- `emvy/core/cardfuzz.py`: plantillas de registro EMV (puras) para **escribir** en
  tarjeta de prueba — muta el `70`, no construye el flujo de emulación completo.
- No existe: un perfil **MSD** de emulación, ni un path de emulación por ACR122U.

## Propuesta para EMVy

**Fase N1 — Perfil de emulación MSD (prioridad ALTA, bajo riesgo, aditivo).**
- **`emvy/core/emulation.py`** (NUEVO, puro): dado un `EmvCard` (o PAN/caducidad/
  track2), construir con `core.tlv` las cuatro respuestas canned del perfil MSD:
  PPSE FCI (anuncia el AID), SELECT AID FCI (+ PDOL), **GPO formato `80`** con
  AIP=`0080`+AFL, y READ RECORD `70` con Track2 (tag 57). Es el inverso/paralelo
  puro de lo que hoy hace el firmware en C++ — y deja la puerta a emular MSD desde
  **cualquier** transporte, no solo BomberCat.
- **Firmware**: añadir el modo MSD al dispatch de `EMUEMV` (p.ej. `EMUEMV:MSD...`
  o un flag de perfil), sirviendo el GPO `80`/AIP `0080`. **Aditivo**: no toca el
  qVSDC ya probado en hardware.
- **Backend/CLI/UI**: `bombercat.emv_emulate(..., profile="msd"|"qvsdc")`; CLI
  `emvy bombercat emv-emulate --profile msd`; selector de perfil en la pestaña
  **Fuzzing** (GUI/TUI), junto al selector de Fuente ya existente.
- **Tests**: validar los TLV MSD con `core.tlv` + `core.emvbits` (decodificar
  AIP=`0080` → "MSD soportado, sin SDA/DDA/CDA"), igual que los COMBO validan sus
  mutaciones. 100% offline.

**Fase N2 — Emulación por ACR122U/PN532 sin BomberCat (OPCIONAL, alto esfuerzo,
DIFERIDA).**
- Lo distintivo de NFCopy a nivel hardware: emular una tarjeta contactless con un
  **ACR122U de ~20 USD** (target-mode del PN532), sin BomberCat. El doc
  [`docs/atrium/05`](../atrium/05-relay-mitm-y-hardware.md) ya marcó "emular
  contactless sin BomberCat" como admirable pero no prioritario.
- Vía realista: **nfcpy en modo target** (`nfc.clf.ContactlessFrontend` +
  `listen`), **no** RFIDIOt (Python 2, abandonado). Nuevo backend
  `readers/` o extensión de `readers/nfc.py` que exponga un `emulate(card)` sobre
  el `send` canned de la Fase N1.
- Riesgo: el target-mode de nfcpy es inestable con muchos chips, el timing RF del
  ACR122U es ajustado (el propio NFCopy lo instrumenta con el delay tracker), y no
  todos los lectores lo soportan. **Se documenta como fase futura; no se
  implementa ahora.**

## Qué **no** portar

- **RFIDIOt / Python 2**: dependencia muerta. La lógica canned se reescribe con
  `core.tlv` (Fase N1); el transporte, con nfcpy si algún día se hace N2.
- **UID/SENS_RES/SEL_RES hardcodeados**: son parámetros de bajo nivel del
  target-mode; se parametrizarían en N2, no se copian tal cual.
- **El delay tracker como feature propia**: EMVy ya tiene timing en `sessionlog`/
  consola cruda; se reutiliza si hace falta, no se porta el `print` del script.

## Esfuerzo estimado

- **N1** ≈ 150–250 líneas de `core` + ~60–100 de firmware (aditivo) + tests. El
  grueso es construir y validar los TLV canned MSD; el firmware reusa el dispatch
  existente.
- **N2** ≈ varias semanas realistas (target-mode nfcpy + timing). No recomendada
  hasta tener una necesidad concreta de emular sin BomberCat.

## Por qué sí (N1)

Añade un **segundo perfil contactless** (MSD) a la emulación que EMVy ya tiene,
cubriendo terminales/kernels que caen a MSD — justo el escenario que NFCopy
demostró. Es puro, testeable offline, aditivo sobre el firmware probado, y encaja
en el carril de emulación de la pestaña Fuzzing sin UI nueva.
