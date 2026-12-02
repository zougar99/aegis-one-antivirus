import json

from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QFormLayout, QHBoxLayout, QLabel, QMessageBox,
    QPushButton, QSpinBox, QVBoxLayout, QWidget
)

from ..components.common import make_card
from ..services.backend import load_config, save_config


class SettingsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._cfg = {}
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 24, 24, 24)
        root.setSpacing(16)
        root.addWidget(QLabel("<span style='font-size:24px;font-weight:700'>Settings</span>"))

        card, cl = make_card()
        cl.addWidget(QLabel("General / Protection (supported backend keys only)"))
        form = QFormLayout()
        self.realtime = QCheckBox("Enable realtime monitor on startup (backend support partial)")
        self.local_only = QCheckBox("Local-only mode (no external uploads)")
        self.telemetry = QCheckBox("Telemetry (off by default; no active external pipeline)")
        self.ext_rep = QCheckBox("External reputation queries (requires explicit opt-in/integration)")
        self.max_size = QSpinBox(); self.max_size.setRange(1, 1024); self.max_size.setSuffix(" MB")
        self.theme = QComboBox(); self.theme.addItems(["Dark (default)"])  # only supported now
        form.addRow("Realtime enabled", self.realtime)
        form.addRow("Local-only mode", self.local_only)
        form.addRow("Telemetry", self.telemetry)
        form.addRow("External reputation", self.ext_rep)
        form.addRow("Max scan file size", self.max_size)
        form.addRow("Theme", self.theme)
        cl.addLayout(form)
        note = QLabel("No API keys/passwords/secrets are exposed here. Unsupported features are not shown as active.")
        note.setObjectName("Muted"); note.setWordWrap(True)
        cl.addWidget(note)

        btns = QHBoxLayout()
        self.save_btn = QPushButton("Save"); self.save_btn.setObjectName("Primary")
        self.reload_btn = QPushButton("Reload")
        self.reset_btn = QPushButton("Reset to Defaults")
        btns.addWidget(self.save_btn); btns.addWidget(self.reload_btn); btns.addWidget(self.reset_btn); btns.addStretch(1)
        cl.addLayout(btns)
        self.status = QLabel(""); self.status.setObjectName("Muted")
        cl.addWidget(self.status)
        root.addWidget(card)
        root.addStretch(1)

        self.save_btn.clicked.connect(self.save)
        self.reload_btn.clicked.connect(self.refresh)
        self.reset_btn.clicked.connect(self.reset_defaults)
        self.refresh()

    def refresh(self):
        cfg, err = load_config()
        self._cfg = cfg or {}
        self.realtime.setChecked(bool(self._cfg.get("realtime_enabled", False)))
        self.local_only.setChecked(bool(self._cfg.get("local_only_mode", True)))
        self.telemetry.setChecked(bool(self._cfg.get("telemetry_enabled", False)))
        self.ext_rep.setChecked(bool(self._cfg.get("external_reputation_enabled", False)))
        self.max_size.setValue(int(self._cfg.get("max_file_size_mb", 50) or 50))
        self.status.setText("Loaded." + (f" Error: {err}" if err else ""))

    def save(self):
        cfg = dict(self._cfg)
        cfg.update({
            "realtime_enabled": self.realtime.isChecked(),
            "local_only_mode": self.local_only.isChecked(),
            "telemetry_enabled": self.telemetry.isChecked(),
            "external_reputation_enabled": self.ext_rep.isChecked(),
            "max_file_size_mb": int(self.max_size.value()),
        })
        # safety: never persist secret-like keys from UI
        for k in list(cfg.keys()):
            if any(s in k.lower() for s in ["token", "secret", "password", "api_key"]):
                cfg.pop(k, None)
        ok, err = save_config(cfg)
        if ok:
            QMessageBox.information(self, "Aegis One", "Settings saved.")
        else:
            QMessageBox.warning(self, "Aegis One", f"Save failed: {err}")
        self.refresh()

    def reset_defaults(self):
        if QMessageBox.question(self, "Aegis One", "Reset supported settings to defaults?") != QMessageBox.Yes:
            return
        defaults = {
            "realtime_enabled": False, "local_only_mode": True, "telemetry_enabled": False,
            "external_reputation_enabled": False, "max_file_size_mb": 50
        }
        ok, err = save_config(defaults)
        if not ok:
            QMessageBox.warning(self, "Aegis One", f"Reset failed: {err}")
        self.refresh()
