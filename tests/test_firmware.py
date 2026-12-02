"""Tests del flasheo de firmware BomberCat: parseo de la lista de firmwares
(la UI de firmware se cubre en los smokes de la GUI, test_gui.py)."""
from emvy.integrations import bombercat_tools as bt


def test_parse_fw_names():
    sample = (
        "╭─ banner ─╮\n"
        "│   :=-- ascii art  │\n"                       # arte: se descarta
        "┃ Firmware ┃ Size ┃ Description ┃\n"           # cabecera pesada: se ignora
        "│ NFCGate                     │ 267 KB │ relay… │\n"
        "│ magspoof                    │ 100 KB │ mag    │\n"
        "│ ESP32SerialPassthroughFlash │ 176 KB │ util   │\n"
    )
    assert bt.parse_fw_names(sample) == ["NFCGate", "magspoof", "ESP32SerialPassthroughFlash"]
