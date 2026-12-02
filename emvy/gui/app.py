"""GUI de escritorio (PySide6) de EMVy Controller.

Frontend nativo alternativo a la TUI. Reutiliza **el mismo núcleo puro**
(`core`/`session`/`project`/`readers`/`cardfuzz`): esta capa solo orquesta
estado (lector, captura) y lanza las operaciones de hardware en hilos de trabajo
(`gui.worker`), devolviendo resultados/traza a la GUI por señales Qt.

`MainWindow` mantiene el estado de sesión y expone métodos que los paneles
llaman (`connect_reader`, `capture`, `send_apdu`, `emit_ndef`…). La traza de
cada intercambio (APDU + transporte, en crudo) fluye a la **consola cruda** del
dock inferior por las señales `apdu_event`/`wire_event`.
"""
from __future__ import annotations

import sys

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication, QDockWidget, QFrame, QHBoxLayout, QLabel, QListWidget,
    QListWidgetItem, QMainWindow, QStatusBar, QTabWidget, QVBoxLayout, QWidget,
)

from .. import __release__, __version__, i18n
from ..core import emv
from ..core.hexutil import from_hex, to_hex
from ..project import env as envmod
from ..project import store
from ..readers import registry
from ..session.capture import capture_card
from .panels.charges import ChargesPanel
from .panels.console import RawConsole
from .panels.dashboard import DashboardPanel
from .panels.explorer import ExplorerPanel
from .panels.firmware import (
    DevicePanel, MagspoofPanel, MifarePanel, RelayPanel, TagsPanel,
)
# DetectReaders (firmware) — aliasado para no colisionar con el panel de lectores
# hardware (`.panels.readers.ReadersPanel`), que también se llama ReadersPanel.
from .panels.firmware import ReadersPanel as FwReadersPanel
from .panels.fuzz import FuzzPanel
from .panels.intercept import InterceptPanel
from .panels.poc import PocPanel
from .panels.projects import ProjectsPanel
from .panels.readers import ReadersPanel
from .panels.relay import RelayGraphPanel
from .panels.settings import SettingsPanel
from .panels.tools import ToolsPanel
from .panels.variables import VariablesPanel
from .worker import submit


class MainWindow(QMainWindow):
    # Señales de sesión / traza (emitidas desde hilos de trabajo → GUI).
    apdu_event = Signal(object)      # core.apdu.TraceEvent
    wire_event = Signal(object)      # readers.types.WireEvent
    reader_changed = Signal()
    dump_ready = Signal(object)      # session.CardDump
    notify = Signal(str)             # mensaje breve a la barra de estado
    intercept_event = Signal(object) # core.intercept.Exchange (MITM en vivo)

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"EMVy Controller {__version__} {__release__}")
        from .brand import brand_icon
        from .theme import ACCENT
        self.setWindowIcon(brand_icon("logo", ACCENT))
        self.resize(1120, 760)

        # -- estado de sesión ----------------------------------------------
        self.reader = None
        self.reader_device = None
        self.last_dump = None
        self.card_atr: str | None = None
        self.intercept_rules: list = []
        self.intercept_active: bool = False
        self.pcap_tap = None              # PcapTap activo (grabación .pcap de la sesión)
        import threading
        self._emu_stop = threading.Event()   # señal para detener la emulación NDEF
        self._scanned_card = None            # tarjeta escaneada a memoria (RAM app), EmvCard

        from PySide6.QtCore import QThreadPool
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(1)   # serializa las operaciones de hardware

        # -- consola cruda (dock inferior) ---------------------------------
        self.console = RawConsole()
        dock = QDockWidget("Consola cruda — envío / recepción", self)
        dock.setObjectName("console-dock")
        dock.setWidget(self.console)
        dock.setAllowedAreas(Qt.BottomDockWidgetArea | Qt.TopDockWidgetArea)
        self.addDockWidget(Qt.BottomDockWidgetArea, dock)
        self._console_dock = dock
        self.console.send_apdu.connect(self.send_apdu)
        self.console.save_to_project.connect(self._save_console_to_project)

        # -- pestañas -------------------------------------------------------
        self.dashboard_panel = DashboardPanel(self)
        self.projects_panel = ProjectsPanel(self)
        self.variables_panel = VariablesPanel(self)
        self.readers_panel = ReadersPanel(self)
        self.explorer_panel = ExplorerPanel(self)
        self.tools_panel = ToolsPanel(self)
        self.charges_panel = ChargesPanel(self)
        self.poc_panel = PocPanel(self)
        self.intercept_panel = InterceptPanel(self)
        self.relaygraph_panel = RelayGraphPanel(self)
        # Paneles BomberCat — un Tab por firmware (ADR-001). El DevicePanel es el
        # control-plane (posee el puerto, compila/flashea); los demás son gated.
        self.device_panel = DevicePanel(self)
        self.tags_panel = TagsPanel(self)
        self.readers_fw_panel = FwReadersPanel(self)
        self.magspoof_panel = MagspoofPanel(self)
        self.mifare_panel = MifarePanel(self)
        self.relay_panel = RelayPanel(self)
        # Compat: `firmware_panel` (usado por compile_firmware/setup_usb_permissions)
        # es el DevicePanel. `_fw_panels` = todos, para el broadcast de estado.
        self.firmware_panel = self.device_panel
        self._fw_panels = [self.device_panel, self.tags_panel, self.readers_fw_panel,
                           self.magspoof_panel, self.mifare_panel, self.relay_panel]
        self.fuzz_panel = FuzzPanel(self)
        self.settings_panel = SettingsPanel(self)
        # (id estable, panel, clave i18n) — el id desacopla la lógica del texto
        # traducible; el orden es el de las pestañas.
        self._tab_specs = [
            ("home", self.dashboard_panel, "nav.home"),
            ("projects", self.projects_panel, "nav.projects"),
            ("variables", self.variables_panel, "nav.variables"),
            ("readers", self.readers_panel, "nav.readers"),
            ("explorer", self.explorer_panel, "nav.explorer"),
            ("tools", self.tools_panel, "nav.tools"),
            ("charges", self.charges_panel, "nav.charges"),
            ("poc", self.poc_panel, "nav.poc"),
            ("intercept", self.intercept_panel, "nav.intercept"),
            ("relaygraph", self.relaygraph_panel, "nav.relaygraph"),
            ("device", self.device_panel, "nav.device"),
            ("tags", self.tags_panel, "nav.tags"),
            ("readers_fw", self.readers_fw_panel, "nav.readers_fw"),
            ("magspoof", self.magspoof_panel, "nav.magspoof"),
            ("mifare", self.mifare_panel, "nav.mifare"),
            ("relay", self.relay_panel, "nav.relay"),
            ("fuzzing", self.fuzz_panel, "nav.fuzzing"),
            ("settings", self.settings_panel, "nav.settings"),
        ]
        self._tab_ids = [tid for tid, _, _ in self._tab_specs]
        self.tabs = QTabWidget()
        for _tid, panel, key in self._tab_specs:
            self.tabs.addTab(panel, i18n.t(key))
        # Navegación por **barra lateral** (más limpia que 11 pestañas arriba):
        # el QTabWidget conserva las páginas (y `self.tabs` sigue siendo la API)
        # pero su barra de pestañas se oculta y se conduce desde la lista lateral.
        self.tabs.tabBar().hide()
        self.tabs.setObjectName("main-tabs")
        self.nav = self._build_sidebar()
        # riel izquierdo: marca + navegación (un único contenedor estilizado)
        sidebar = QWidget(); sidebar.setObjectName("sidebar"); sidebar.setFixedWidth(228)
        lv = QVBoxLayout(sidebar); lv.setContentsMargins(0, 0, 0, 0); lv.setSpacing(0)
        lv.addWidget(self._build_brand())
        lv.addWidget(self.nav, 1)
        # columna derecha: barra superior de contexto + contenido
        right = QWidget()
        rv = QVBoxLayout(right); rv.setContentsMargins(0, 0, 0, 0); rv.setSpacing(0)
        rv.addWidget(self._build_topbar())
        rv.addWidget(self.tabs, 1)
        central = QWidget()
        h = QHBoxLayout(central); h.setContentsMargins(0, 0, 0, 0); h.setSpacing(0)
        h.addWidget(sidebar); h.addWidget(right, 1)
        self.setCentralWidget(central)
        # La consola cruda solo es útil donde hay tráfico con el hardware; se
        # oculta en Inicio/Proyectos/Variables para una vista más limpia.
        self.tabs.currentChanged.connect(self._on_tab_changed)

        # -- barra de estado ------------------------------------------------
        self.setStatusBar(QStatusBar())
        self._status = QLabel()
        self.statusBar().addWidget(self._status)

        # -- cableado de señales -------------------------------------------
        self.apdu_event.connect(self._on_apdu_event)
        self.wire_event.connect(self._on_wire_event)
        self.reader_changed.connect(self._update_status)
        self.dump_ready.connect(self._on_dump)
        self.notify.connect(lambda m: self.statusBar().showMessage(m, 6000))

        self._update_status()
        self._on_tab_changed(self.tabs.currentIndex())   # estado inicial de la consola

    # Pestañas (por id) donde la consola cruda (APDU/transporte) aporta; en el
    # resto se oculta para reducir ruido visual.
    _CONSOLE_TAB_IDS = frozenset({"readers", "explorer", "tools", "charges",
                                  "poc", "intercept", "device", "tags", "readers_fw",
                                  "magspoof", "mifare", "relay", "fuzzing"})

    # Navegación agrupada de la barra lateral: (clave-grupo i18n, [(id, icono)…]).
    # HARDWARE lista un Tab por firmware BomberCat (ADR-001): Dispositivo (control-plane)
    # + los gated (Tags/Readers/Magspoof/Mifare/Relay).
    _NAV_GROUPS = (
        ("group.session", (("home", "home"), ("projects", "folder"),
                           ("variables", "sliders"), ("readers", "plug"))),
        ("group.card", (("explorer", "search"), ("tools", "wrench"))),
        ("group.ops", (("charges", "credit-card"), ("poc", "flask"),
                       ("intercept", "shield"), ("relaygraph", "activity"),
                       ("fuzzing", "zap"))),
        ("group.hardware", (("device", "cpu"), ("tags", "tag"), ("readers_fw", "plug"),
                            ("magspoof", "credit-card"), ("mifare", "key"),
                            ("relay", "radio"))),
        ("group.settings", (("settings", "sliders"),)),
    )

    def _tab_id_index(self, tab_id: str) -> int:
        return self._tab_ids.index(tab_id)

    def _build_sidebar(self) -> QListWidget:
        from .icons import icon
        nav = QListWidget(); nav.setObjectName("nav")
        nav.setIconSize(QSize(17, 17))
        nav.setUniformItemSizes(False)
        self._nav_to_tab: dict[int, int] = {}
        self._nav_headers: list[tuple] = []      # (row, group_key) para retraducir
        self._nav_items: list[tuple] = []        # (row, tab_id) para retraducir
        self._tab_group: dict[str, str] = {}     # tab_id -> group_key (para el breadcrumb)
        first_row = None
        for gkey, items in self._NAV_GROUPS:
            for tab_id, _ic in items:
                self._tab_group[tab_id] = gkey
            hdr = QListWidgetItem(i18n.t(gkey)); hdr.setFlags(Qt.NoItemFlags)
            nav.addItem(hdr); self._nav_headers.append((nav.row(hdr), gkey))
            for tab_id, ic in items:
                if tab_id not in self._tab_ids:
                    continue
                it = QListWidgetItem(icon(ic, color="#CBD5E1"), i18n.t("nav." + tab_id))
                nav.addItem(it)
                row = nav.row(it)
                self._nav_to_tab[row] = self._tab_id_index(tab_id)
                self._nav_items.append((row, tab_id))
                if first_row is None:
                    first_row = row
        nav.currentRowChanged.connect(self._on_nav_changed)
        if first_row is not None:
            nav.setCurrentRow(first_row)
        return nav

    def _build_brand(self) -> QWidget:
        """Marca en la cabecera del riel: logo + nombre + descriptor (overline)."""
        from .brand import brand_pixmap
        from .theme import ACCENT
        w = QWidget(); w.setObjectName("brand-lockup")
        row = QHBoxLayout(w); row.setContentsMargins(16, 16, 14, 16); row.setSpacing(11)
        mark = QLabel(); mark.setPixmap(brand_pixmap("logo", 26, ACCENT))
        mark.setFixedSize(mark.pixmap().size())
        col = QVBoxLayout(); col.setSpacing(0)
        name = QLabel("EMVy"); name.setObjectName("brand-name")
        sub = QLabel("PENTEST CONSOLE"); sub.setObjectName("brand-sub")
        col.addWidget(name); col.addWidget(sub)
        row.addWidget(mark, 0, Qt.AlignVCenter); row.addLayout(col); row.addStretch(1)
        return w

    def _build_topbar(self) -> QFrame:
        """Barra superior de contexto: título + breadcrumb, chips de sesión
        (proyecto / lector / tarjeta) y una acción rápida primaria."""
        from .components import Chip, button
        bar = QFrame(); bar.setObjectName("topbar"); bar.setFixedHeight(52)
        row = QHBoxLayout(bar); row.setContentsMargins(20, 6, 16, 6); row.setSpacing(10)

        titlecol = QVBoxLayout(); titlecol.setSpacing(1)
        self._page_title = QLabel("Inicio"); self._page_title.setObjectName("topbar-title")
        self._crumb = QLabel(""); self._crumb.setObjectName("topbar-crumb")
        titlecol.addWidget(self._page_title); titlecol.addWidget(self._crumb)
        row.addLayout(titlecol, 0)
        row.addStretch(1)

        self._chip_proj = Chip("Sin proyecto", "neutral")
        self._chip_rdr = Chip("Sin lector", "off")
        self._chip_card = Chip("Sin tarjeta", "off")
        for c in (self._chip_proj, self._chip_rdr, self._chip_card):
            row.addWidget(c, 0, Qt.AlignVCenter)
        self._pcap_btn = button("PCAP", icon_name="radio", on_click=self._toggle_pcap)
        self._pcap_btn.setCheckable(True)
        self._pcap_btn.setToolTip(
            "Graba todo el tráfico APDU de la sesión (capturas, consola, escritura, "
            "ataques) en un .pcap abierto directo en Wireshark")
        row.addWidget(self._pcap_btn, 0, Qt.AlignVCenter)
        self._topbar_cta = button("Capturar", variant="primary", icon_name="search",
                                  on_click=lambda: self._quick_capture())
        row.addWidget(self._topbar_cta, 0, Qt.AlignVCenter)
        return bar

    def _quick_capture(self) -> None:
        """Acción rápida de la barra superior: va al Explorador y captura."""
        try:
            self.tabs.setCurrentIndex(self._tab_id_index("explorer"))
        except Exception:
            pass
        self.capture("auto")

    # -- grabación pcap de la sesión ----------------------------------------
    def _pcap_path(self):
        """Ruta del próximo .pcap: artifacts/ del proyecto activo, o el artifacts/
        global del data home si no hay proyecto."""
        from datetime import datetime
        from .. import config
        proj = store.active_project()
        d = proj.artifacts_dir if proj else config.data_home() / "artifacts"
        d.mkdir(parents=True, exist_ok=True)
        return d / f"sniff-{datetime.now().strftime('%Y%m%d-%H%M%S')}.pcap"

    def _toggle_pcap(self, checked: bool) -> None:
        from .components import _repolish
        if checked:
            if self.pcap_tap is not None:
                return
            from ..core.pcap import PcapTap
            try:
                self.pcap_tap = PcapTap(self._pcap_path())
            except OSError as e:
                self._pcap_btn.setChecked(False)
                self.notify.emit(f"No se pudo iniciar la grabación pcap: {e}")
                return
            self._pcap_btn.setProperty("variant", "danger")
            _repolish(self._pcap_btn)
            self.notify.emit(f"Grabando APDUs → {self.pcap_tap.path}")
        else:
            tap = self.pcap_tap
            self.pcap_tap = None
            self._pcap_btn.setProperty("variant", "")
            _repolish(self._pcap_btn)
            if tap is None:
                return
            tap.close()
            msg = f"PCAP guardado: {tap.path} ({tap.exchanges} intercambio(s))."
            if tap.error:
                msg += f" Aviso: error de escritura ({tap.error})."
            self.notify.emit(msg)

    def closeEvent(self, event) -> None:  # noqa: N802 (API de Qt)
        """Al cerrar la ventana se cierra la grabación pcap abierta (si hay)."""
        if self.pcap_tap is not None:
            try:
                self.pcap_tap.close()
            except Exception:
                pass
            self.pcap_tap = None
        super().closeEvent(event)

    def _set_page_title(self, tab_id: str) -> None:
        if not (hasattr(self, "_page_title") and tab_id):
            return
        self._page_title.setText(i18n.t("nav." + tab_id))
        gkey = getattr(self, "_tab_group", {}).get(tab_id)
        crumb = i18n.t(gkey) if gkey else ""
        self._crumb.setText(f"{crumb}  ›  {i18n.t('nav.' + tab_id)}" if crumb else "")

    # -- idioma / tema en vivo --------------------------------------------
    def retranslate(self) -> None:
        """Reaplica el idioma a las etiquetas de pestañas y barra lateral (el
        resto de textos se traducen al reconstruir/reiniciar)."""
        for i, (_tid, _panel, key) in enumerate(self._tab_specs):
            self.tabs.setTabText(i, i18n.t(key))
        for row, gkey in getattr(self, "_nav_headers", []):
            self.nav.item(row).setText(i18n.t(gkey))
        for row, tab_id in getattr(self, "_nav_items", []):
            self.nav.item(row).setText(i18n.t("nav." + tab_id))
        idx = self.tabs.currentIndex()
        if 0 <= idx < len(self._tab_ids):
            self._set_page_title(self._tab_ids[idx])
        try:
            self.settings_panel.retranslate()
        except Exception:
            pass

    def apply_theme_live(self, palette_name: str) -> None:
        """Recolorea toda la GUI aplicando el QSS de la paleta elegida."""
        from PySide6.QtWidgets import QApplication
        from .theme import apply_theme
        app = QApplication.instance()
        if app is not None:
            apply_theme(app, palette_name)

    def _on_nav_changed(self, row: int) -> None:
        idx = self._nav_to_tab.get(row)
        if idx is not None:
            self.tabs.setCurrentIndex(idx)

    def _on_tab_changed(self, index: int) -> None:
        tab_id = self._tab_ids[index] if 0 <= index < len(self._tab_ids) else ""
        self._set_page_title(tab_id)
        self._console_dock.setVisible(tab_id in self._CONSOLE_TAB_IDS)
        if tab_id == "tools":
            self.tools_panel.gp_refresh()      # keysets del proyecto activo
        # mantener la selección de la barra lateral en sincronía
        for row, ti in getattr(self, "_nav_to_tab", {}).items():
            if ti == index and self.nav.currentRow() != row:
                self.nav.blockSignals(True); self.nav.setCurrentRow(row)
                self.nav.blockSignals(False)
                break

    # -- perfil de terminal del proyecto activo ----------------------------
    def current_profile(self) -> dict:
        proj = store.active_project()
        if proj:
            return envmod.to_terminal_profile(store.load_project_variables(proj))
        return emv.default_terminal_profile()

    def active_send(self):
        if not self.reader:
            return None
        send = self.reader.transceive
        if self.intercept_active and self.intercept_rules:
            from ..core import intercept
            send = intercept.intercepting(
                send, self.intercept_rules,
                on_event=lambda ex: self.intercept_event.emit(ex))
        if self.pcap_tap is not None:
            # el más externo: graba lo que realmente sale al lector (comandos
            # ya mutados por el interceptor incluidos)
            send = self.pcap_tap.wrap(send)
        return send

    # -- traza en vivo → consola cruda -------------------------------------
    def _on_apdu_event(self, e) -> None:
        self.console.apdu(e.command, e.response, e.sw)

    def _on_wire_event(self, e) -> None:
        self.console.wire(e.direction, e.text, e.transport)

    def _update_status(self) -> None:
        proj = store.active_label() if hasattr(store, "active_label") else None
        if proj is None:
            p = store.active_project()
            proj = p.name if p else "—"
        has_proj = bool(proj) and proj != "—"
        rdr = self.reader_device.name if self.reader_device else None
        self._status.setText("")
        # chips de sesión en la barra superior (color según estado)
        if hasattr(self, "_chip_proj"):
            self._chip_proj.set_chip(proj if has_proj else "Sin proyecto",
                                     "accent" if has_proj else "neutral")
            self._chip_rdr.set_chip(rdr if rdr else "Sin lector", "on" if rdr else "off")
            self._chip_card.set_chip("Tarjeta lista" if self.card_atr else "Sin tarjeta",
                                     "on" if self.card_atr else "off")
        try:
            self.dashboard_panel.reload()
        except Exception:
            pass

    def refresh_all(self) -> None:
        """Recarga los paneles dependientes de proyecto/estado (tras crear/
        activar un proyecto, guardar variables, etc.) — como refresh_ui de la TUI."""
        for panel in (self.dashboard_panel, self.projects_panel, self.variables_panel,
                      self.readers_panel, self.explorer_panel, self.poc_panel,
                      self.settings_panel):
            try:
                panel.reload()
            except Exception:
                pass
        # el combo de capturas del fuzz depende del proyecto activo
        try:
            self.fuzz_panel._reload_captures()
        except Exception:
            pass
        self._update_status()

    # -- lector: conectar / desconectar ------------------------------------
    def connect_reader(self, device) -> None:
        if device is None:
            self.notify.emit("Selecciona un lector.")
            return
        self.console.banner(f"conectando: {device.name} [{device.backend}]")

        def _open():
            r = registry.open_device(
                device,
                on_event=lambda e: self.apdu_event.emit(e),
                on_wire=lambda e: self.wire_event.emit(e))
            atr = r.atr() if r.atr else b""
            return r, atr

        def _ok(res):
            self.reader, atr = res
            self.reader_device = device
            self.card_atr = to_hex(atr, sep=" ") if atr else None
            self.console.banner(f"conectado: {device.name}"
                                + (f" · ATR {self.card_atr}" if self.card_atr else ""))
            self.reader_changed.emit()
            self.notify.emit("Lector conectado.")

        submit(self.pool, _open, on_result=_ok,
               on_error=lambda m: self.notify.emit(f"Conexión: {m}"))

    def disconnect_reader(self) -> None:
        name = self.reader_device.name if self.reader_device else "lector"
        if self.reader:
            try:
                self.reader.close()
            except Exception:
                pass
        self.reader = None
        self.reader_device = None
        self.card_atr = None
        self.console.banner(f"desconectado: {name}")
        self.reader_changed.emit()
        self.notify.emit("Lector desconectado.")

    def _need_reader(self) -> bool:
        if self.reader and self.reader.transceive:
            return True
        self.notify.emit("Conecta un lector primero (pestaña Lectores).")
        return False

    # -- captura -----------------------------------------------------------
    def capture(self, mode: str = "auto", raw: bool = False) -> None:
        # Banda magnética: el lector no tiene `transceive` (no es EMV), sino
        # `read_swipe`. Se lee un swipe y se decodifican las pistas — no pasa por
        # `_need_reader` (que exige APDUs).
        if self.reader and self.reader.transceive is None and self.reader.read_swipe:
            self._capture_swipe()
            return
        if not self._need_reader():
            return
        self.notify.emit("Capturando…")

        send = self.active_send()
        # Contactless (BomberCat): flujo EMV **mínimo** — sin bruteforce de AIDs
        # ni barrido ciego de registros/GET DATA. Esos exhaustivos son cientos de
        # APDUs y, sobre NFC de rango milimétrico sostenido a mano, la tarjeta se
        # mueve a media lectura → ERR:TXFAIL. Con PPSE→SELECT→GPO→AFL basta y es
        # ~15 APDUs (rápido y fiable). En lectores de contacto (estables) se hace
        # el barrido completo.
        lean = getattr(self.reader_device, "backend", None) == "bombercat"

        def _cap(progress=None):
            return capture_card(
                send,
                atr=(self.reader.atr() if self.reader.atr else b""),
                reader=(self.reader_device.name if self.reader_device else ""),
                profile=self.current_profile(), raw=raw, mode=mode,
                brute=not lean, sweep=not lean, get_data=not lean, progress=progress)

        submit(self.pool, _cap, want_progress=True,
               on_line=lambda m: self.console.info(m),
               on_result=lambda d: self.dump_ready.emit(d),
               on_error=lambda m: self.notify.emit(f"Captura: {m}"))

    def _capture_swipe(self) -> None:
        """Lee un swipe del lector de banda y decodifica las pistas."""
        self.notify.emit("Pasa la tarjeta por el lector…")
        self.console.banner("banda magnética: esperando swipe (30 s)…")
        reader = self.reader
        name = self.reader_device.name if self.reader_device else ""

        def _do(progress=None):
            # OJO: corre en el hilo del worker → NO tocar widgets aquí. El swipe
            # crudo se manda a la consola por `progress` (señal → hilo GUI).
            from ..session.capture import swipe_to_dump
            raw = reader.swipe(timeout=30.0)
            if raw and progress:
                progress(f"swipe crudo: {raw}")
            return swipe_to_dump(raw, reader=name)

        submit(self.pool, _do, want_progress=True,
               on_line=lambda m: self.console.info(m),
               on_result=lambda d: self.dump_ready.emit(d),
               on_error=lambda m: self.notify.emit(f"Swipe: {m}"))

    def _on_dump(self, dump) -> None:
        self.last_dump = dump
        self.explorer_panel.show_dump(dump)
        self.dashboard_panel.reload()
        n_apps, n_blobs = len(dump.applications), len(dump.blobs)
        backend = getattr(self.reader_device, "backend", None)
        aid0 = dump.applications[0].get("aid") if dump.applications else None
        if aid0 == "MAGSTRIPE":
            ch = dump.applications[0].get("cardholder") or {}
            if ch.get("PAN"):
                self.notify.emit(f"Banda leída: PAN {ch['PAN']}"
                                 + (f" · exp {ch['Caducidad (YYMM)']}" if ch.get("Caducidad (YYMM)") else ""))
            else:
                self.notify.emit(f"Banda leída: {ch.get('Datos', '(sin datos)')}")
        elif backend == "msr" and not dump.applications:
            self.notify.emit("No se leyó nada (timeout). Pasa la tarjeta de nuevo.")
        elif backend == "bombercat" and not dump.applications and n_blobs <= 1:
            self.notify.emit("Sin datos: la tarjeta pudo moverse (rango NFC de mm). "
                             "Sosténla firme y reintenta.")
        else:
            self.notify.emit(f"Captura: {n_apps} app(s), {n_blobs} blobs.")

    # -- APDU manual (desde la consola) ------------------------------------
    def send_apdu(self, hexstr: str) -> None:
        if not self._need_reader():
            return
        try:
            data = from_hex(hexstr)
        except ValueError:
            self.notify.emit("APDU hex inválido.")
            return
        send = self.active_send()
        submit(self.pool, lambda: send(data),
               on_error=lambda m: self.notify.emit(f"APDU: {m}"))

    # -- fuzzing: magspoof / NDEF ------------------------------------------
    def emit_magspoof(self, track1, track2, continuous: bool = False,
                      on_done=None) -> None:
        import threading
        from ..readers import bombercat
        devs = [d for d in registry.list_all_devices() if d.backend == "bombercat"]
        if not devs:
            self.notify.emit("No se detectó BomberCat.")
            if on_done:
                on_done()
            return
        self.console.banner("magspoof")
        self._mag_stop = threading.Event()
        repeat = 0 if continuous else 1       # 0 = bucle hasta stop()
        if continuous:
            self.console.info("magspoof: continuo — pulsa Detener para parar.")

        def _run(progress=None):
            return bombercat.magspoof_emit(
                devs[0], track1, track2, repeat=repeat,
                stop=self._mag_stop.is_set,
                on_emit=lambda i, r: progress and progress(f"swipe {i}: {r}"))

        submit(self.pool, _run, want_progress=True,
               on_line=lambda ln: self.console.info(f"magspoof: {ln}"),
               on_result=lambda out: self.console.info(f"magspoof: {out}"),
               on_error=lambda m: self.notify.emit(f"magspoof: {m}"),
               on_finished=(on_done or (lambda: None)))

    def stop_magspoof(self) -> None:
        ev = getattr(self, "_mag_stop", None)
        if ev is not None:
            ev.set()

    def _on_emu_line(self, line: str) -> None:
        """Línea de wire de emulación → consola cruda y, si la grabación pcap
        está activa, también al .pcap (la emulación no pasa por `active_send`:
        el intercambio lo hace el firmware del BomberCat y solo lo vemos como
        líneas EMU:RX/EMU:TX con el APDU completo en hex)."""
        self.console.wire("rx", line, "emu")
        tap = self.pcap_tap
        if tap is not None:
            tap.record_wire_line(line)

    def emit_ndef(self, ndef_hex: str) -> None:
        from ..readers import bombercat
        devs = [d for d in registry.list_all_devices() if d.backend == "bombercat"]
        if not devs:
            self.notify.emit("No se detectó BomberCat.")
            return
        self._emu_stop.clear()
        self.console.banner(f"emulación NDEF ({len(ndef_hex)//2} bytes) — acerca un "
                            "lector (Detener para parar)")
        submit(self.pool,
               lambda progress=None: bombercat.ndef_emulate(
                   devs[0], ndef_hex, timeout=None, stop=self._emu_stop.is_set,
                   on_line=progress),
               want_progress=True,
               on_line=self._on_emu_line,
               on_error=lambda m: self.notify.emit(f"NDEF EMU: {m}"))

    def emit_emv(self, card=None, from_ram: bool = False, cid: str = "40",
                 profile: str = "qvsdc") -> None:
        from ..readers import bombercat
        devs = [d for d in registry.list_all_devices() if d.backend == "bombercat"]
        if not devs:
            self.notify.emit("No se detectó BomberCat.")
            return
        self._emu_stop.clear()
        who = ("RAM del BomberCat" if from_ram else
               "tarjeta de prueba" if card is None else
               f"captura (PAN {card.pan_digits or '?'})")
        decision = {"40": "aprueba offline (TC)", "80": "pide online (ARQC)",
                    "00": "declina (AAC)"}.get(cid, cid)
        perfil = "MSD" if profile == "msd" else "qVSDC"
        self.console.banner(f"emulación de tarjeta EMV [{who}] — perfil {perfil} — {decision} — "
                            "acerca el terminal/POS (Detener para parar)")
        submit(self.pool,
               lambda progress=None: bombercat.emv_emulate(
                   devs[0], card=card, from_ram=from_ram, cid=cid, timeout=None,
                   stop=self._emu_stop.is_set, on_line=progress, profile=profile),
               want_progress=True,
               on_line=self._on_emu_line,
               on_error=lambda m: self.notify.emit(f"EMV EMU: {m}"))

    def scan_to_memory(self, then=None) -> None:
        """Escanea (captura) la tarjeta con el lector conectado y la guarda en la
        memoria de la app (`self._scanned_card`) para emularla como tarjeta EMV.
        Si `then` se aporta, se llama con el `EmvCard` resultante (p.ej. para
        volcarlo al editor)."""
        if not self._need_reader():
            return
        from ..payments import EmvCard
        self.notify.emit("Escaneando a memoria…")
        send = self.active_send()
        lean = getattr(self.reader_device, "backend", None) == "bombercat"

        def _cap(progress=None):
            return capture_card(
                send, atr=(self.reader.atr() if self.reader.atr else b""),
                reader=(self.reader_device.name if self.reader_device else ""),
                profile=self.current_profile(), raw=False, mode="auto",
                brute=not lean, sweep=not lean, get_data=not lean, progress=progress)

        def _ok(dump):
            self.last_dump = dump
            card = EmvCard.from_dump(dump)
            self._scanned_card = card
            self.explorer_panel.show_dump(dump)
            self.dashboard_panel.reload()
            self.notify.emit(f"Tarjeta en memoria: PAN {card.pan_digits or '?'} "
                             f"AID {card.aid or '?'}.")
            self._fill_card_editor(card)      # el editor se llena solo al escanear
            if then:
                then(card)

        submit(self.pool, _cap, want_progress=True,
               on_line=lambda m: self.console.info(m),
               on_result=_ok,
               on_error=lambda m: self.notify.emit(f"Escaneo: {m}"))

    def scan_to_bombercat_ram(self, then=None) -> None:
        """Lee una tarjeta por NFC y la guarda en la RAM del firmware (CARDSCAN),
        para reemularla con la fuente EMV '(tarjeta en RAM del BomberCat)'. Si
        `then` se aporta, se llama con un `EmvCard` de los campos escaneados."""
        from ..payments import EmvCard
        from ..readers import bombercat
        devs = [d for d in registry.list_all_devices() if d.backend == "bombercat"]
        if not devs:
            self.notify.emit("No se detectó BomberCat.")
            return
        self.console.banner("CARDSCAN — acerca la tarjeta a leer (se guarda en la RAM del BomberCat)")

        def _ok(d):
            self._scanned_card = EmvCard(pan=d.get("pan", ""), expiry=d.get("exp", ""),
                                         aid=d.get("aid", ""), track2=d.get("t2", ""))
            self.notify.emit(f"Escaneada a RAM: PAN {d.get('pan', '?')} AID {d.get('aid', '?')}.")
            self._fill_card_editor(self._scanned_card)   # el editor se llena solo
            if then:
                then(self._scanned_card)

        submit(self.pool,
               lambda progress=None: bombercat.card_scan_to_ram(devs[0], on_line=progress),
               want_progress=True,
               on_line=lambda l: self.console.wire("rx", l, "emu"),
               on_result=_ok,
               on_error=lambda m: self.notify.emit(f"CARDSCAN: {m}"))

    def _fill_card_editor(self, card) -> None:
        """Vuelca la tarjeta al Editor de tarjeta EMV de la pestaña Fuzzing (para
        que se llene solo al escanear). Best-effort: no rompe si el panel no está."""
        try:
            self.fuzz_panel._ed_populate(card)
        except Exception:  # noqa: BLE001
            pass

    def stop_ndef(self) -> None:
        """Detiene la emulación (NDEF o EMV) en curso (señala al worker STOP)."""
        self._emu_stop.set()
        self.notify.emit("Deteniendo emulación…")

    def _save_console_to_project(self, text: str) -> None:
        """Guarda el volcado de la consola en logs/ del proyecto activo."""
        proj = store.active_project()
        if not proj:
            self.notify.emit("No hay proyecto activo (créalo/actívalo en Proyectos).")
            return
        if not text.strip():
            self.notify.emit("La consola está vacía.")
            return
        from datetime import datetime
        name = f"consola-{datetime.now():%Y%m%d-%H%M%S}"
        dest = store.save_log(proj, name, text)
        self.notify.emit(f"Consola guardada en {dest}")

    def reboot_bombercat(self) -> None:
        """Reinicia el BomberCat (REBOOT). Detiene antes cualquier emulación para
        soltar el puerto; tras el reset hay que reconectar el lector."""
        from ..readers import bombercat
        self._emu_stop.set()
        devs = [d for d in registry.list_all_devices() if d.backend == "bombercat"]
        if not devs:
            self.notify.emit("No se detectó BomberCat.")
            return
        self.console.banner("REBOOT BomberCat — reconecta el lector tras el reinicio")

        def _done(out) -> None:
            self.console.wire("rx", f"# REBOOT → {out}", "emu")
            if self.reader_device and self.reader_device.backend == "bombercat":
                self._disconnect_after_reboot()
            self.notify.emit("BomberCat reiniciado. Reconecta el lector (pestaña Lectores).")

        submit(self.pool, lambda: bombercat.reboot(devs[0]),
               on_result=_done,
               on_error=lambda m: self.notify.emit(f"REBOOT: {m}"))

    def _disconnect_after_reboot(self) -> None:
        try:
            if self.reader and self.reader.close:
                self.reader.close()
        except Exception:
            pass
        self.reader = None
        self.reader_device = None
        self.card_atr = None
        self.reader_changed.emit()

    # -- escritura en tarjeta ----------------------------------------------
    def write_record(self, sfi: int, record: int, data: bytes) -> None:
        self.write_op("record", {"sfi": sfi, "record": record, "data": data})

    def write_op(self, op: str, params: dict) -> None:
        """Escritura **inteligente**: prueba la escritura directa y, si la tarjeta
        exige canal seguro (6982/6985), abre GlobalPlatform con el keyset elegido y
        reintenta — un solo paso. `params` puede traer `keyset` (nombre) y `enc`."""
        if not self._need_reader():
            return
        from ..core import cardwrite
        from ..core.gp import content
        from ..core.gp.scp import SEC_CENC, SEC_CMAC
        send = self.active_send()
        data = params["data"]
        ks = None
        ksname = params.get("keyset")
        if ksname:
            from ..project import store
            proj = store.active_project()
            ks = store.get_keyset(proj, ksname) if proj else None
        self.console.banner(f"{op.upper()} {to_hex(data)}"
                            + (f" · keyset {ksname}" if ksname else ""))

        def write_fn(s):
            if op == "record":
                return cardwrite.update_record(s, params["sfi"], params["record"], data)
            if op == "binary":
                return cardwrite.update_binary(s, params["offset"], data, sfi=params.get("sfi"))
            if op == "data":
                return cardwrite.put_data(s, params["tag"], data)
            if op == "append":
                return cardwrite.append_record(s, params["sfi"], data)
            raise ValueError(op)

        def _do():
            return content.smart_write(
                send, write_fn, keyset=ks,
                security_level=SEC_CENC if params.get("enc") else SEC_CMAC)

        def _ok(res):
            self.tools_panel.write.append_gp_lines(res.log)
            self.tools_panel.log_write(op, res.response)
            r = res.response
            tail = f" (canal seguro SCP{res.protocol})" if res.secured else ""
            self.notify.emit(f"{op.upper()} → SW {r.sw_hex} {cardwrite.write_status(r.sw)}{tail}")

        submit(self.pool, _do, on_result=_ok,
               on_error=lambda m: self.notify.emit(f"Escritura: {m}"))

    # -- GlobalPlatform: canal seguro + gestión de contenido ---------------
    def gp_op(self, action: str, keyset_name: str, *, enc: bool = False, **kw) -> None:
        if not self._need_reader():
            return
        from ..project import store
        proj = store.active_project()
        ks = store.get_keyset(proj, keyset_name) if proj else None
        if not ks:
            self.notify.emit(f"Keyset {keyset_name!r} no existe."); return
        send = self.active_send()
        self.console.banner(f"GP {action} (keyset {ks.name})")

        def _do():
            from ..core.gp import apdu as gpapdu
            from ..core.gp import cap as capmod
            from ..core.gp import content
            from ..core.gp.scp import SEC_CENC, SEC_CMAC
            chan = content.authenticate(send, ks, security_level=SEC_CENC if enc else SEC_CMAC)
            lines = [f"Canal seguro: SCP{chan.protocol} (keyset {ks.name})"]
            if action == "status":
                inv = content.list_all(chan)
                for key, label in (("isd", "ISD"), ("apps", "Apps/SD"),
                                   ("load_files", "Paquetes")):
                    lines.append(f"── {label} ──")
                    if not inv[key]:
                        lines.append("  (ninguno)")
                    for a in inv[key]:
                        lines.append(f"  {a.aid}  {a.lifecycle}  {a.privileges}")
                        lines += [f"      └ módulo {m}" for m in a.modules]
            elif action == "delete":
                content.delete(chan, from_hex(kw["aid"]), related=kw.get("related", True))
                lines.append(f"DELETE {kw['aid']} OK")
            elif action == "wipe":
                res = content.restore_virgin(
                    chan, keep_aids=kw.get("keep", ()),
                    delete_packages=kw.get("packages", False))
                lines += res.log
            elif action == "instantiate":
                content.install_instance(
                    chan, from_hex(kw["package"]), from_hex(kw["module"]),
                    from_hex(kw["instance"]),
                    make_selectable=not kw.get("no_selectable", False))
                lines.append(f"Instancia creada: {kw['instance']} "
                             f"(módulo {kw['module']})")
            elif action == "install":
                capf = capmod.parse_cap(kw["cap"])
                lines.append(f"CAP: paquete {capf.package_aid_hex}")
                res = content.install_cap(chan, capf, force=kw.get("force", False))
                lines += [f"  {s}: {v}" for s, v in res.steps]
                lines.append(f"Instalado: paquete {res.package_aid}"
                             + (f", instancia {res.instance_aid}" if res.instance_aid else ""))
            return lines

        submit(self.pool, _do,
               on_result=lambda lines: self.tools_panel.gp_log(lines),
               on_error=lambda m: self.tools_panel.gp_log([f"✗ GP: {m}"]))

    # -- ISO 8583: enviar a un host ----------------------------------------
    def send_iso8583(self, host: str, port: int, data: bytes, header: int) -> None:
        from ..payments import iso_host
        submit(self.pool,
               lambda: iso_host.send_message(host, port, data, header=header),
               on_result=lambda r: self.tools_panel.iso_response(r),
               on_error=lambda m: self.notify.emit(f"ISO 8583: {m}"))

    # -- Cobros: flujo de switch ISO 8583 ----------------------------------
    def run_switch_flow(self, kind: str, *, amount: int = 500, dry_run: bool = True,
                        sign_on: bool = True) -> None:
        from ..payments import EmvCard, SwitchConfig, switch
        proj = store.active_project()
        variables = ({v.name: v.value for v in store.load_project_variables(proj)}
                     if proj else {})
        cfg = SwitchConfig.from_vars(lambda k: variables.get(k))

        def _do():
            if kind == "signon":
                return switch.run_signon(cfg)
            if kind == "reversal":
                return switch.run_reversal(cfg, stan=variables.get("stan", "000001"),
                                           rrn=variables.get("rrn", ""),
                                           amount_cents=amount, dry_run=dry_run, sign_on=sign_on)
            card = EmvCard.from_dump(self.last_dump) if self.last_dump else None
            if card is None:
                raise RuntimeError("Necesitas una tarjeta (captura una en el Explorador).")
            return switch.run_purchase(cfg, card, amount, dry_run=dry_run, sign_on=sign_on)

        def _ok(res):
            if proj:
                try:
                    from datetime import datetime
                    tdir = proj.path / "transactions"; tdir.mkdir(parents=True, exist_ok=True)
                    (tdir / f"{datetime.now():%Y%m%d-%H%M%S}-{kind}.txt").write_text(res.summary())
                except Exception:
                    pass
            self.charges_panel.log_flow(kind, res)

        submit(self.pool, _do, on_result=_ok,
               on_error=lambda m: self.notify.emit(f"Switch: {m}"))

    # -- PoC: ejecutar un plugin del proyecto ------------------------------
    def run_poc(self, poc_id: str, *, dry_run: bool = True, allow_write: bool = False,
                capture_name: str | None = None) -> None:
        from .. import poc as pocmod
        from ..payments import EmvCard
        proj = store.active_project()
        if not proj:
            self.notify.emit("No hay proyecto activo.")
            return

        def _do():
            pocmod.clear(); pocmod.load_plugins(proj)
            p = pocmod.get(poc_id)
            if not p:
                raise RuntimeError(f"PoC {poc_id!r} no encontrado.")
            if capture_name:                     # tarjeta desde una captura guardada
                from ..session.model import CardDump
                path = proj.captures_dir / (capture_name if capture_name.endswith(".json")
                                            else capture_name + ".json")
                card = EmvCard.from_dump(CardDump.from_json(path.read_text()))
            else:
                card = EmvCard.from_dump(self.last_dump) if self.last_dump else None
            run_dir = pocmod.runner.run_dir_for(proj, p.meta.id)
            ctx = pocmod.make_context(proj, card=card, run_dir=run_dir,
                                      dry_run=dry_run, allow_write=allow_write)
            result = pocmod.run_poc(p, ctx)
            pocmod.save_result(ctx, p.meta, result)
            return p.meta, result, run_dir

        submit(self.pool, _do,
               on_result=lambda r: self.poc_panel.show_result(*r),
               on_error=lambda m: self.notify.emit(f"PoC: {m}"))

    # -- Intercept: aplicar reglas / activar -------------------------------
    def apply_intercept(self, text: str):
        from ..core import intercept
        rules, errors = intercept.parse_rules(text)
        self.intercept_rules = rules
        return rules, errors

    # -- BomberCat: compilar / subir firmware ------------------------------
    def compile_firmware(self, sketch_dir: str, *, upload: bool = False, port: str | None = None) -> None:
        from ..integrations import arduino as ard
        self.firmware_panel.log(f"→ {'compilar y subir' if upload else 'compilar'}: {sketch_dir}")

        def _do():
            if upload:
                return ard.upload_sketch(sketch_dir, port=port)
            return ard.compile_sketch(sketch_dir)

        submit(self.pool, _do,
               on_result=lambda r: self.firmware_panel.log_result(r),
               on_error=lambda m: self.notify.emit(f"Firmware: {m}"))

    def setup_usb_permissions(self) -> None:
        """Instala reglas udev + grupos para el BomberCat (via bombercat-tools
        setup-env, elevado con pkexec). Resuelve los fallos de permiso de
        picotool/serie sin tener que hacerlo a mano."""
        from ..integrations import bombercat_tools as bctools
        self.firmware_panel.log("→ configurando permisos USB (udev + grupos)… "
                                "acepta el diálogo de elevación si aparece.")

        def _do():
            return bctools.setup_env_gui()

        submit(self.pool, _do,
               on_result=lambda r: (self.firmware_panel.log_result(r),
                                    self.notify.emit("Permisos USB: revisa el log "
                                                     "(reconecta el BomberCat tras aplicar).")),
               on_error=lambda m: (self.firmware_panel.log(f"✗ {m}"),
                                   self.notify.emit(f"Permisos USB: {m}")))

    # -- BomberCat: operar firmwares oficiales (bombercat-tools) ------------
    # Todo pasa por bombercat_tools (subprocess contra el venv del vendor) en un
    # worker; el resultado vuelve a los renderizadores del panel por señal Qt.
    def firmware_port(self) -> str | None:
        """Puerto serie compartido por todos los paneles de firmware (lo posee el
        DevicePanel)."""
        return self.device_panel.port()

    def _fw_broadcast(self, st: dict) -> None:
        """Propaga el estado (fw + capacidades) a TODOS los paneles de firmware,
        que re-gatean su habilitación a la vez (solo uno queda activo)."""
        for p in self._fw_panels:
            try:
                p.set_status(st)
            except Exception:
                pass

    def refresh_device(self) -> None:
        from ..integrations import bombercat_tools as bt
        self.device_panel.log("→ status…")
        submit(self.pool, lambda: bt.status_json(port=self.firmware_port()),
               on_result=self._fw_broadcast,
               on_error=lambda m: (self.device_panel.log(f"✗ {m}"),
                                   self.notify.emit(f"BomberCat: {m}")))

    def identify_device(self) -> None:
        from ..integrations import bombercat_tools as bt
        self.device_panel.log("→ identify (parpadeo del LED)…")
        submit(self.pool, lambda: bt.identify(port=self.firmware_port()),
               on_result=lambda r: self.device_panel.log_result(r),
               on_error=lambda m: self.notify.emit(f"identify: {m}"))

    def reload_flash_images(self) -> None:
        from ..integrations import bombercat_tools as bt
        self.device_panel.log("→ flash --list (arranca el venv del vendor la 1ª vez)…")
        submit(self.pool, bt.fw_list_names,
               on_result=lambda names: self.device_panel.set_images(names),
               on_error=lambda m: (self.device_panel.log(f"✗ {m}"),
                                   self.notify.emit(f"Imágenes: {m}")))

    def flash_image(self, name: str, *, port: str | None = None) -> None:
        """Flashea una imagen oficial `.uf2`, con confirmación (borra la config)."""
        from PySide6.QtWidgets import QMessageBox
        from ..integrations import bombercat_tools as bt
        if QMessageBox.question(
                self, "Flashear firmware",
                f"Se flasheará «{name}». Esto reescribe toda la imagen y BORRA la "
                "configuración guardada en la placa (WiFi/relay de NFCGate).\n\n¿Continuar?"
        ) != QMessageBox.Yes:
            return
        p = port or self.firmware_port()
        self.device_panel.log(f"→ flasheando {name}… no desconectes la placa.")
        submit(self.pool, lambda: bt.flash_capture(name, port=p),
               on_result=lambda r: (self.device_panel.log_result(r), self.refresh_device()),
               on_error=lambda m: (self.device_panel.log(f"✗ {m}"),
                                   self.notify.emit(f"Flasheo: {m}")))

    def tags_read(self, timeout: int) -> None:
        from ..integrations import bombercat_tools as bt
        self.tags_panel.log(f"→ tags read (timeout {timeout}s)…")
        submit(self.pool, lambda: bt.tags_read(timeout),
               on_result=lambda d: (self.tags_panel.show_tag(d),
                                    self.tags_panel.log("✓ tag leído")),
               on_error=lambda m: (self.tags_panel.log(f"✗ {m}"),
                                   self.notify.emit(f"Tags: {m}")))

    def readers_read(self, timeout: int) -> None:
        from ..integrations import bombercat_tools as bt
        self.readers_fw_panel.log(f"→ readers read (timeout {timeout}s)…")
        submit(self.pool, lambda: bt.readers_read(timeout),
               on_result=lambda d: (self.readers_fw_panel.show_reader(d),
                                    self.readers_fw_panel.log("✓ lector detectado")),
               on_error=lambda m: (self.readers_fw_panel.log(f"✗ {m}"),
                                   self.notify.emit(f"Readers: {m}")))

    # -- magspoof -----------------------------------------------------------
    def magspoof_show(self) -> None:
        from ..integrations import bombercat_tools as bt
        submit(self.pool, lambda: bt.magspoof_show(port=self.firmware_port()),
               on_result=lambda d: self.magspoof_panel.show_magspoof(d),
               on_error=lambda m: self.notify.emit(f"magspoof: {m}"))

    def magspoof_play(self) -> None:
        from ..integrations import bombercat_tools as bt
        self.magspoof_panel.log("→ magspoof play…")
        submit(self.pool, lambda: bt.magspoof_play(port=self.firmware_port()),
               on_result=lambda r: self.magspoof_panel.log_result(r),
               on_error=lambda m: self.notify.emit(f"magspoof: {m}"))

    def magspoof_nfc_visa(self) -> None:
        from ..integrations import bombercat_tools as bt
        self.magspoof_panel.log("→ magspoof nfc visa…")
        submit(self.pool, lambda: bt.magspoof_nfc_visa(port=self.firmware_port()),
               on_result=lambda r: self.magspoof_panel.log_result(r),
               on_error=lambda m: self.notify.emit(f"magspoof: {m}"))

    def magspoof_card_list(self) -> None:
        from ..integrations import bombercat_tools as bt
        submit(self.pool, lambda: bt.magspoof_card_list(port=self.firmware_port()),
               on_result=lambda c: self.magspoof_panel.show_cards(c),
               on_error=lambda m: self.notify.emit(f"magspoof: {m}"))

    def magspoof_card_select(self, name: str) -> None:
        from ..integrations import bombercat_tools as bt
        if not name:
            self.notify.emit("magspoof: indica el nombre de la tarjeta.")
            return
        submit(self.pool, lambda: bt.magspoof_card_select(name, port=self.firmware_port()),
               on_result=lambda r: self.magspoof_panel.log_result(r),
               on_error=lambda m: self.notify.emit(f"magspoof: {m}"))

    def magspoof_card_add(self, name: str, t1: str, t2: str) -> None:
        from ..integrations import bombercat_tools as bt
        if not name or not (t1 or t2):
            self.notify.emit("magspoof: indica nombre y al menos un track.")
            return
        submit(self.pool,
               lambda: bt.magspoof_card_add(name, t1=t1 or None, t2=t2 or None,
                                            port=self.firmware_port()),
               on_result=lambda r: (self.magspoof_panel.log_result(r), self.magspoof_card_list()),
               on_error=lambda m: self.notify.emit(f"magspoof: {m}"))

    # -- mifare -------------------------------------------------------------
    def mifare_keys(self) -> None:
        from ..integrations import bombercat_tools as bt
        submit(self.pool, lambda: bt.mifare_keys(port=self.firmware_port()),
               on_result=lambda k: self.mifare_panel.show_keys(k),
               on_error=lambda m: self.notify.emit(f"mifare: {m}"))

    def _artifacts_dir(self):
        """Ruta artifacts/ del proyecto activo (la crea); None si no hay proyecto."""
        proj = store.active_project()
        if not proj:
            self.notify.emit("No hay proyecto activo (necesario para artifacts/).")
            return None
        d = proj.artifacts_dir
        d.mkdir(parents=True, exist_ok=True)
        return d

    def mifare_dump(self, sectors: int) -> None:
        from datetime import datetime
        from ..integrations import bombercat_tools as bt
        art = self._artifacts_dir()
        if art is None:
            return
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        keyfile = art / f"mifare-{ts}.keys"
        dumpfile = art / f"mifare-{ts}.json"
        p = self.firmware_port()
        self.mifare_panel.log(f"→ check → dump (sectores {sectors}) → {dumpfile.name}")

        def _do():
            bt.mifare_check(keyfile, sectors=sectors, port=p)
            return bt.mifare_dump(keyfile, dumpfile, sectors=sectors, port=p)

        submit(self.pool, _do,
               on_result=lambda d: (self.mifare_panel.show_dump(d),
                                    self.mifare_panel.log(f"✓ volcado en {dumpfile.name}"),
                                    self.mifare_reload_dumps()),
               on_error=lambda m: (self.mifare_panel.log(f"✗ {m}"),
                                   self.notify.emit(f"mifare: {m}")))

    def mifare_reload_dumps(self) -> None:
        art = self._artifacts_dir()
        names = sorted(p.name for p in art.glob("mifare-*.json")) if art else []
        self.mifare_panel.set_dumps(names)

    def mifare_restore(self, dump_name: str) -> None:
        from ..integrations import bombercat_tools as bt
        art = self._artifacts_dir()
        if art is None:
            return
        path = art / dump_name
        self.mifare_panel.log(f"→ restore {dump_name}…")
        submit(self.pool, lambda: bt.mifare_restore(path, port=self.firmware_port()),
               on_result=lambda r: self.mifare_panel.log_result(r),
               on_error=lambda m: (self.mifare_panel.log(f"✗ {m}"),
                                   self.notify.emit(f"mifare: {m}")))

    # -- relay NFCGate ------------------------------------------------------
    def relay_config_show(self) -> None:
        from ..integrations import bombercat_tools as bt
        submit(self.pool, lambda: bt.relay_config_show(port=self.firmware_port()),
               on_result=lambda d: self.relay_panel.show_config(d),
               on_error=lambda m: self.notify.emit(f"relay: {m}"))

    def relay_config_wifi(self, ssid: str, password: str, *, save: bool = True) -> None:
        from ..integrations import bombercat_tools as bt
        self.relay_panel.log(f"→ relay config wifi {ssid}…")
        submit(self.pool,
               lambda: bt.relay_config_wifi(ssid, password, save=save, port=self.firmware_port()),
               on_result=lambda r: self.relay_panel.log_result(r),
               on_error=lambda m: self.notify.emit(f"relay: {m}"))

    def relay_config_nfcgate(self, server: str, session: int, role: str, *, save: bool = True) -> None:
        from ..integrations import bombercat_tools as bt
        self.relay_panel.log(f"→ relay config nfcgate {server} s{session} {role}…")
        submit(self.pool,
               lambda: bt.relay_config_nfcgate(server, session, role, save=save,
                                               port=self.firmware_port()),
               on_result=lambda r: self.relay_panel.log_result(r),
               on_error=lambda m: self.notify.emit(f"relay: {m}"))

    def relay_run(self) -> None:
        from ..integrations import bombercat_tools as bt
        self.relay_panel.log("→ relay run (puede tardar ~45 s en llegar a 'relaying')…")
        submit(self.pool, lambda: bt.relay_run(port=self.firmware_port()),
               on_result=lambda r: (self.relay_panel.log_result(r), self.relay_status()),
               on_error=lambda m: (self.relay_panel.log(f"✗ {m}"),
                                   self.notify.emit(f"relay: {m}")))

    def relay_stop(self) -> None:
        from ..integrations import bombercat_tools as bt
        self.relay_panel.log("→ relay stop…")
        submit(self.pool, lambda: bt.relay_stop(port=self.firmware_port()),
               on_result=lambda r: (self.relay_panel.log_result(r), self.relay_status()),
               on_error=lambda m: self.notify.emit(f"relay: {m}"))

    def relay_status(self) -> None:
        from ..integrations import bombercat_tools as bt
        submit(self.pool, lambda: bt.relay_status(port=self.firmware_port()),
               on_result=lambda d: self.relay_panel.show_status(d),
               on_error=lambda m: self.notify.emit(f"relay: {m}"))

    def relay_capture(self, duration: int) -> None:
        from datetime import datetime
        from ..integrations import bombercat_tools as bt
        art = self._artifacts_dir()
        if art is None:
            return
        out = art / f"relay-{datetime.now().strftime('%Y%m%d-%H%M%S')}.pcap"
        p = self.firmware_port()
        self.relay_panel.log(f"→ capturando {duration}s → {out.name} (se desarma al terminar)…")

        def _do():
            cp, timed_out = bt.capture_run(out, duration=duration, port=p)
            return cp

        submit(self.pool, _do,
               on_result=lambda r: (self.relay_panel.log_result(r),
                                    self.relay_panel.log(f"✓ pcap en {out.name}")),
               on_error=lambda m: (self.relay_panel.log(f"✗ {m}"),
                                   self.notify.emit(f"captura: {m}")))


def _harden_qt_env() -> None:
    """Evita SIGSEGV al arrancar en Linux: PySide6 trae su **propio** Qt, y
    cargar plugins del **sistema** (tema de plataforma KDE/gtk, estilo, portal)
    compilados contra otra build de Qt provoca un mismatch de ABI que revienta
    el proceso. Neutraliza las variables que fuerzan esos plugins del sistema.
    Opt-out con `EMVY_GUI_KEEP_QT_ENV=1` (si tu Qt del sistema coincide).
    """
    import os
    if not sys.platform.startswith("linux") or os.environ.get("EMVY_GUI_KEEP_QT_ENV"):
        return
    os.environ["QT_QPA_PLATFORMTHEME"] = ""        # no cargar tema del sistema (KDE/gtk3…)
    os.environ.pop("QT_STYLE_OVERRIDE", None)       # ni un estilo del sistema
    # Deja que Qt elija plataforma (wayland;xcb ya trae fallback a xcb); se puede
    # forzar con QT_QPA_PLATFORM=xcb si el compositor Wayland da problemas.


def run_gui(argv=None) -> int:
    _harden_qt_env()
    # PC/SC: activar `pcscd.socket` si hace falta (igual que hace `cli.main`),
    # porque la GUI empaquetada (AppImage/.exe) NO pasa por la CLI. El daemon
    # `pcscd` y el driver CCID son del SISTEMA (no se empaquetan); esto solo
    # arranca su socket. `ensure_started` nunca lanza; devuelve True solo si lo
    # activó este proceso, para pararlo al salir.
    from ..integrations import pcscd
    started_pcscd = pcscd.ensure_started()

    # Ajustes globales (tema/idioma/carpeta de datos) antes de construir la UI.
    from .. import settings as settingsmod
    prefs = settingsmod.apply(settingsmod.load())

    app = QApplication.instance() or QApplication(argv or sys.argv)
    app.setApplicationName("EMVy Controller")
    app.setStyle("Fusion")     # base estable; encima va nuestro QSS (tema oscuro pro)
    from .brand import brand_icon
    from .theme import ACCENT, apply_theme
    apply_theme(app, prefs.theme)
    app.setWindowIcon(brand_icon("logo", ACCENT))
    win = MainWindow()
    win.show()
    try:
        return app.exec()
    finally:
        if started_pcscd:
            pcscd.stop()
