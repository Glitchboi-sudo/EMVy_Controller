# Repos de salmg → EMVyController

Análisis comparativo de los proyectos de **Salvador Mendoza** (`github.com/salmg`)
frente a EMVy Controller, con propuesta de qué portar y cómo encaja en la
arquitectura "núcleo puro, efectos en los bordes". Mismo formato y espíritu que
[`docs/atrium/`](../atrium/README.md) (**ATRIUM** ya tiene su propio análisis allí,
con sus piezas de prioridad alta ya portadas: mutaciones, fingerprint/intel,
sessionlog, apduprint).

## Los tres repos y su estado

| Repo | Qué es | Estado en EMVy | Doc |
|---|---|---|---|
| **ATRIUM** | Workbench EMV: relay MITM + mutaciones + intel + host ISO 8583 + agente LLM | **~60% portado** (lógica pura de prioridad alta); pendiente relay vpcd, recorded, proxy remoto | [`docs/atrium/`](../atrium/README.md) |
| **Plexus** | Editor visual de **grafos de relay** sobre ATRIUM (React + runtime Python) | **No portado** — se porta el *concepto* (grafo + Chain) a core + GUI mínima, no el frontend React | [plexus.md](plexus.md) |
| **NFCopy** | Emulación de **transacción Visa MSD** por ACR122U/PN532 (RFIDIOt, Py2) | **No portado** — EMVy emula qVSDC, no MSD | [nfcopy.md](nfcopy.md) |

## Resumen de la propuesta

**NFCopy** aporta un **perfil de emulación MSD** (AIP `0080`, magstripe-sobre-NFC) que
EMVy no tiene — su `EMUEMV` solo hace **qVSDC**. Es el port más limpio y de menor
riesgo (lógica canned pura + modo aditivo en el firmware).

**Plexus** aporta un **modelo de grafo de relay** (puertos con rol/canal + motor
`Chain` que compone transforms alrededor de una tarjeta). Mapea casi 1:1 a piezas que
EMVy ya tiene sueltas (`mutations`/`intercept`/`recorder`/`emv flow`/lectores); lo
que falta es el **compositor declarativo** que las una. Su rig estrella
(`probe → mutation → capture`) corre **sin hardware**.

## Plan por fases (orden aprobado: docs → N1 → P1 → P2 → P3)

| Fase | Entregable | Prioridad | Hardware |
|---|---|---|---|
| **N1** | Perfil de emulación **MSD** (`core/emulation.py` + firmware aditivo + UI Fuzzing) | Alta | BomberCat (ya) |
| **P1** | Modelo de grafo puro (`core/relaygraph.py` + validación + catálogo) | Alta | ninguno |
| **P2** | Motor `Chain` (`core/relaychain.py`) + backend **recorded** + CLI `relay-graph` | Media-alta | ninguno (offline) |
| **P3** | Panel GUI **mínimo** (editor YAML + validación en vivo + traza en consola cruda) | Media | ninguno |
| **N2** | Emulación por **ACR122U/PN532** sin BomberCat (nfcpy target-mode) | Baja (diferida) | ACR122U |
| *(vpcd)* | Relay en vivo (Fase 1 de [`atrium/05`](../atrium/05-relay-mitm-y-hardware.md)) — desbloquea el terminal `relay` del grafo | Media (futura) | ninguno (vpcd) |

> **Dependencia clave:** el relay *en vivo* de Plexus necesita el motor vpcd de
> ATRIUM (no elegido aún). Sin él, Plexus funciona en modo **offline**
> (`probe → mutation → recorded`), que ya es útil y es la base para enchufar el relay
> vivo después.

## Cómo leer estos docs

Cada uno sigue: **Qué es** → **Cómo funciona / idea central** → **En EMVy hoy** (la
brecha exacta) → **Propuesta por fases** (módulos/comandos/UI concretos) → **Qué no
portar** → **Esfuerzo** → **Por qué sí**.

1. [NFCopy — emulación MSD](nfcopy.md)
2. [Plexus — grafos de relay](plexus.md)
