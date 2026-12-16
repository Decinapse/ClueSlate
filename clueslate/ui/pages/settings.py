"""Settings page: local LLM engine, case storage location, resolved paths."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QFormLayout, QGroupBox,
    QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton, QScrollArea,
    QSpinBox, QVBoxLayout, QWidget,
)

from clueslate.ai.client import LLMClient
from clueslate.config import AppConfig, LLMSettings
from clueslate.ui.app_context import AppContext
from clueslate.ui.workers import LLMTestWorker, ModelsWorker


class SettingsPage(QWidget):
    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self._worker: LLMTestWorker | ModelsWorker | None = None
        self._build()
        self.load()
        ctx.config_changed.connect(self.load)

    def _build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 20, 24, 20)
        outer.setSpacing(12)

        head = QHBoxLayout()
        title = QLabel("Settings")
        title.setObjectName("PageTitle")
        head.addWidget(title)
        head.addStretch(1)
        self.status = QLabel("")
        self.status.setObjectName("Muted")
        head.addWidget(self.status)
        outer.addLayout(head)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        inner = QWidget()
        col = QVBoxLayout(inner)
        col.setContentsMargins(0, 0, 12, 0)
        col.setSpacing(14)

        # -- LLM engine ----------------------------------------------------
        engine = QGroupBox("Assistant")
        engine_layout = QVBoxLayout(engine)
        self.engine = QComboBox()
        self.engine.addItems(["ClueSlate Core • built in, CPU only", "Model server • Qwen or OpenAI-compatible"])
        engine_layout.addWidget(self.engine)
        self.info = QLabel()
        self.info.setWordWrap(True)
        engine_layout.addWidget(self.info)
        col.addWidget(engine)
        g1 = self.server_options = QGroupBox("Model server")
        self.engine.currentIndexChanged.connect(self._engine_changed)
        f1 = QFormLayout(g1)
        f1.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        self.e_base_url = QLineEdit()
        self.e_base_url.setPlaceholderText("http://127.0.0.1:10100/inference/v1")
        f1.addRow("OpenAI-compatible base URL:", self.e_base_url)

        self.e_api_key = QLineEdit()
        self.e_api_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.e_api_key.setPlaceholderText("Optional · this session only")
        self.e_base_url.textEdited.connect(lambda _url: self.e_api_key.clear())
        f1.addRow("API key:", self.e_api_key)

        self.e_model = QComboBox()
        self.e_model.setEditable(True)
        self.e_model.setMinimumWidth(380)
        self.e_model.setInsertPolicy(QComboBox.InsertPolicy.InsertAtTop)
        f1.addRow("Model:", self.e_model)

        btn_row = QHBoxLayout()
        self.btn_refresh = QPushButton("↻ List models")
        self.btn_refresh.setObjectName("ToolBtn")
        self.btn_refresh.clicked.connect(self._list_models)
        btn_row.addWidget(self.btn_refresh)
        self.btn_test = QPushButton("Test connection")
        self.btn_test.setObjectName("ToolBtn")
        self.btn_test.clicked.connect(self._test)
        btn_row.addWidget(self.btn_test)
        self.conn_lbl = QLabel("")
        self.conn_lbl.setObjectName("Muted")
        self.conn_lbl.setWordWrap(True)
        btn_row.addWidget(self.conn_lbl, 1)
        f1.addRow("", btn_row)

        self.e_lite = QCheckBox("ClueSlate Lite  •  Compact case context")
        f1.addRow("Local AI:", self.e_lite)
        note = QLabel("Prioritizes relevant findings, keeps two history messages and caps replies at 512 tokens. Select a small model on your server separately.")
        note.setWordWrap(True)
        note.setObjectName("Muted")
        f1.addRow("", note)
        self.e_temp = QDoubleSpinBox()
        self.e_temp.setRange(0.0, 2.0)
        self.e_temp.setSingleStep(0.05)
        self.e_temp.setDecimals(2)
        f1.addRow("Temperature:", self.e_temp)

        self.e_max_tokens = QSpinBox()
        self.e_max_tokens.setRange(256, 32768)
        self.e_max_tokens.setSingleStep(256)
        f1.addRow("Max response tokens:", self.e_max_tokens)

        self.e_ctx_msgs = QSpinBox()
        self.e_ctx_msgs.setRange(2, 64)
        self.e_ctx_msgs.setSuffix(" messages")
        f1.addRow("Chat history window:", self.e_ctx_msgs)

        self.e_timeout = QSpinBox()
        self.e_timeout.setRange(30, 3600)
        self.e_timeout.setSingleStep(30)
        self.e_timeout.setSuffix(" seconds")
        f1.addRow("Request timeout:", self.e_timeout)
        col.addWidget(g1)

        # -- storage ----------------------------------------------------------
        g2 = QGroupBox("Case Storage")
        f2 = QFormLayout(g2)
        f2.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        dir_row = QWidget()
        dr_lay = QHBoxLayout(dir_row)
        dr_lay.setContentsMargins(0, 0, 0, 0)
        self.e_data_dir = QLineEdit()
        browse = QPushButton("…")
        browse.setFixedWidth(36)
        browse.clicked.connect(self._pick_dir)
        dr_lay.addWidget(self.e_data_dir, 1)
        dr_lay.addWidget(browse)
        f2.addRow("Data directory:", dir_row)
        f2.addRow("", QLabel(
            "Holds clueslate.db, evidence/ (read-only hashed copies of every "
            "import with chain-of-custody records), exports/ and config.json. "
            "Original sources are never modified."))
        col.addWidget(g2)

        # -- resolved paths ----------------------------------------------------
        g3 = QGroupBox("Resolved Paths")
        f3 = QFormLayout(g3)
        f3.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        self.path_lbls: dict[str, QLabel] = {}
        for label, attr in (("Database:", "db_path"),
                            ("Evidence store:", "evidence_dir"),
                            ("Exports:", "exports_dir"),
                            ("Rules:", "rules_dir"),
                            ("Config file:", "config_path")):
            lbl = QLabel("")
            lbl.setObjectName("Muted")
            lbl.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse)
            self.path_lbls[attr] = lbl
            f3.addRow(label, lbl)
        col.addWidget(g3)

        # -- save ---------------------------------------------------------------
        btns = QHBoxLayout()
        btns.addStretch(1)
        self.btn_save = QPushButton("Save Settings")
        self.btn_save.setObjectName("PrimaryBtn")
        self.btn_save.clicked.connect(self.save)
        btns.addWidget(self.btn_save)
        col.addLayout(btns)
        col.addStretch(1)

        scroll.setWidget(inner)
        outer.addWidget(scroll, 1)

    def _engine_changed(self, index):
        self.server_options.setVisible(index == 1)
        self.info.setText(
            "Core answers case questions using saved records. No network, GPU or model download. "
            "Try the shortcuts in Chat. Save to apply." if index == 0 else
            "Case text will be sent to this endpoint. Use a trusted local address. Save to apply.")

    def _pick_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(
            self, "Data directory", self.e_data_dir.text() or str(Path.cwd()))
        if d:
            self.e_data_dir.setText(Path(d).as_posix())

    # ------------------------------------------------------------------

    def load(self) -> None:
        cfg = self.ctx.config
        llm = cfg.llm
        self.engine.setCurrentIndex(0 if llm.builtin else 1)
        self._engine_changed(self.engine.currentIndex())
        self.e_base_url.setText(llm.base_url)
        self.e_api_key.setText(llm.api_key)
        if self.e_model.findText(llm.model) < 0:
            self.e_model.addItem(llm.model)
        self.e_model.setCurrentText(llm.model)
        self.e_lite.setChecked(llm.lite_mode)
        self.e_temp.setValue(llm.temperature)
        self.e_max_tokens.setValue(llm.max_tokens)
        self.e_ctx_msgs.setValue(llm.context_messages)
        self.e_timeout.setValue(int(llm.timeout_s))
        self.e_data_dir.setText(Path(cfg.data_dir).as_posix())
        for attr, lbl in self.path_lbls.items():
            lbl.setText(str(getattr(cfg, attr)))

    def save(self) -> None:
        if getattr(self.window(), "busy", lambda: False)():
            self.status.setText("Finish background tasks before saving settings.")
            return
        from copy import deepcopy
        cfg = deepcopy(self.ctx.config)
        cfg.llm = LLMSettings(
            base_url=self.e_base_url.text().strip().rstrip("/")
            or cfg.llm.base_url,
            api_key=self.e_api_key.text().strip() or "local",
            model=self.e_model.currentText().strip() or cfg.llm.model,
            builtin=self.engine.currentIndex() == 0,
            lite_mode=self.e_lite.isChecked(),
            temperature=self.e_temp.value(),
            max_tokens=self.e_max_tokens.value(),
            context_messages=self.e_ctx_msgs.value(),
            timeout_s=float(self.e_timeout.value()),
        )
        new_dir = Path(self.e_data_dir.text().strip() or cfg.data_dir)
        cfg.data_dir = new_dir
        try:
            cfg.save()
            if cfg.data_dir.resolve() != self.ctx.config.data_dir.resolve():
                cfg.remember_folder()
        except OSError as exc:
            QMessageBox.warning(self, "ClueSlate",
                                f"Could not write config:\n{exc}")
            return
        self.ctx.config = cfg
        self.ctx.reload_config()
        self.load()
        if cfg.llm.builtin:
            self.status.setText("Saved • Core runs inside ClueSlate")
            return
        short = cfg.llm.model.rsplit("/", 1)[-1][:44]
        self.status.setText(f"Saved — engine: {short} @ {cfg.llm.base_url}")

    # ------------------------------------------------------------------

    def _form_llm(self) -> LLMSettings:
        return LLMSettings(
            base_url=self.e_base_url.text().strip().rstrip("/")
            or self.ctx.config.llm.base_url,
            api_key=self.e_api_key.text().strip() or "local",
            model=self.e_model.currentText().strip()
            or self.ctx.config.llm.model,
            builtin=self.engine.currentIndex() == 0,
            lite_mode=self.e_lite.isChecked(),
            temperature=self.e_temp.value(),
            max_tokens=self.e_max_tokens.value(),
            context_messages=self.e_ctx_msgs.value(),
            timeout_s=float(self.e_timeout.value()),
        )

    def _list_models(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            return
        self.conn_lbl.setText("querying…")
        self._worker = ModelsWorker(LLMClient(self._form_llm()))
        self._worker.finished_ok.connect(self._models_loaded)
        self._worker.failed.connect(
            lambda m: self.conn_lbl.setText(f"✗ {str(m)[:140]}"))
        self._worker.setParent(self)
        self._worker.start()

    def _models_loaded(self, models: list[str]) -> None:
        if not models:
            self.conn_lbl.setText("No models returned. Check the server.")
            return
        self.e_model.blockSignals(True)
        current = self.e_model.currentText()
        self.e_model.clear()
        for m in models:
            self.e_model.addItem(m)
        if current and self.e_model.findText(current) >= 0:
            self.e_model.setCurrentText(current)
        self.e_model.blockSignals(False)
        self.conn_lbl.setText(f"✓ {len(models)} model(s) available")

    def _test(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            return
        self.conn_lbl.setText("testing…")
        self._worker = LLMTestWorker(LLMClient(self._form_llm()))
        self._worker.finished_ok.connect(
            lambda m: self.conn_lbl.setText(f"✓ connected — {m}"))
        self._worker.failed.connect(
            lambda m: self.conn_lbl.setText(f"✗ {str(m)[:140]}"))
        self._worker.setParent(self)
        self._worker.start()