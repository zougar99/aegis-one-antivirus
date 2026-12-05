"""File Integrity — hash baselines for files that should never change quietly.

A baseline stores a SHA-256 per file. Verification re-hashes everything and
reports what was modified, removed or newly added — including files edited
without changing their timestamp (timestomping).

Read-only: nothing is repaired or deleted. A changed file is information, not an
action; the page tells you what changed and lets you decide.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List

from PySide6.QtCore import QThread, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFrame,
    QHBoxLayout, QLineEdit, QMessageBox, QPushButton, QScrollArea, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..components.common import (
    SEMANTIC, EmptyState, PageHeader, Pill, StatTile, label, make_card, style_table,
)
from ..theme import icons
from ..theme import tokens as T


class _IntegrityWorker(QThread):
    """Hashing runs off the UI thread; a large baseline must not freeze the window."""

    done = Signal(dict)
    failed = Signal(str)

    def __init__(self, db, mode: str, name: str, targets=None, parent=None):
        super().__init__(parent)
        self._db = db
        self._mode = mode
        self._name = name
        self._targets = targets

    def run(self) -> None:
        try:
            import file_integrity

            if self._mode == "create":
                res = file_integrity.create_baseline(self._db, self._targets, name=self._name)
            else:
                res = file_integrity.verify(self._db, self._name)
                res["_risk"] = file_integrity.score_changes(res)
            self.done.emit(res)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))


def _fmt_ts(value: Any) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(float(value)))
    except Exception:
        return "—"


class DetailsDialog(QDialog):
    def __init__(self, title: str, lines: List[str], parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(720, 460)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(10)
        lay.addWidget(label(title, "H3"))
        table = QTableWidget(len(lines), 1)
        table.setHorizontalHeaderLabels(["Path"])
        table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        style_table(table)
        for i, line in enumerate(lines):
            table.setItem(i, 0, QTableWidgetItem(line))
        lay.addWidget(table)
        if not lines:
            lay.addWidget(label("Nothing in this category.", "Muted"))
        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.rejected.connect(self.reject)
        buttons.accepted.connect(self.accept)
        lay.addWidget(buttons)


class FileIntegrityPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._result: Dict[str, Any] = {}
        self._baselines: List[Dict[str, Any]] = []
        self._worker = None
        self._pending_name = "default"

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        outer.addWidget(scroll)
        content = QWidget()
        content.setObjectName("PageBody")
        scroll.setWidget(content)
        root = QVBoxLayout(content)
        root.setContentsMargins(28, 24, 28, 28)
        root.setSpacing(18)

        header = PageHeader(
            "File Integrity",
            "SHA-256 baselines for files that should never change quietly — read-only, nothing is repaired.",
        )
        self.verify_btn = QPushButton("  Verify now")
        self.verify_btn.setObjectName("Primary")
        self.verify_btn.setIcon(icons.icon("shield-check", T.ACCENT_FG, 15))
        self.verify_btn.clicked.connect(self.run_verify)
        header.add_action(self.verify_btn)
        root.addWidget(header)

        self.state_pill = Pill("no baseline", "neutral", dot=False)
        root.addWidget(self.state_pill, 0, Qt.AlignLeft)

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_changed = StatTile("Changed", "0", "modified or removed", tone="neutral", icon="threat")
        self.tile_added = StatTile("Added", "0", "new since baseline", tone="neutral", icon="plus")
        self.tile_files = StatTile("Files watched", "0", "in baseline", tone="info", icon="database")
        self.tile_risk = StatTile("Risk score", "0", "0–100 estimate", tone="neutral", icon="pulse")
        for t in (self.tile_changed, self.tile_added, self.tile_files, self.tile_risk):
            tiles.addWidget(t)
        root.addLayout(tiles)

        base_card, base_body = make_card("Baseline", "The reference snapshot to compare against", icon="lock")
        row = QHBoxLayout()
        row.setSpacing(10)
        self.baseline_combo = QComboBox()
        self.baseline_combo.setMinimumWidth(180)
        self.baseline_combo.currentTextChanged.connect(lambda _t: self._render())
        row.addWidget(self.baseline_combo)
        self.paths_input = QLineEdit()
        self.paths_input.setPlaceholderText(
            "Paths to watch, separated by ';' — leave empty for the defaults (~/.bashrc, ~/.ssh, ~/.config/autostart)"
        )
        row.addWidget(self.paths_input, 1)
        base_body.addLayout(row)

        btns = QHBoxLayout()
        btns.setSpacing(8)
        self.create_btn = QPushButton("  Create baseline")
        self.create_btn.setIcon(icons.icon("lock", T.TEXT, 15))
        self.create_btn.clicked.connect(self.create_baseline)
        btns.addWidget(self.create_btn)
        self.delete_btn = QPushButton("  Delete")
        self.delete_btn.setIcon(icons.icon("trash", T.TEXT, 15))
        self.delete_btn.clicked.connect(self.delete_baseline)
        btns.addWidget(self.delete_btn)
        self.export_btn = QPushButton("  Export report")
        self.export_btn.setIcon(icons.icon("download", T.TEXT, 15))
        self.export_btn.clicked.connect(self.export_json)
        btns.addWidget(self.export_btn)
        btns.addStretch(1)
        self.created_label = label("No baseline has been created yet.", "Caption")
        btns.addWidget(self.created_label)
        base_body.addLayout(btns)
        base_body.addWidget(label(
            "Creating a baseline reads every file once. Do it while the system is in a state "
            "you trust, and re-create it deliberately after an intentional change.",
            "Caption", True,
        ))
        root.addWidget(base_card)

        changes_card, changes_body = make_card("Changes since baseline", icon="shield-alert")
        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.modified_btn = QPushButton("Modified (0)")
        self.modified_btn.clicked.connect(lambda: self._show_category("modified"))
        self.removed_btn = QPushButton("Removed (0)")
        self.removed_btn.clicked.connect(lambda: self._show_category("removed"))
        self.added_btn = QPushButton("Added (0)")
        self.added_btn.clicked.connect(lambda: self._show_category("added"))
        self.errors_btn = QPushButton("Unreadable (0)")
        self.errors_btn.clicked.connect(lambda: self._show_category("errors"))
        for b in (self.modified_btn, self.removed_btn, self.added_btn, self.errors_btn):
            bar.addWidget(b)
        bar.addStretch(1)
        changes_body.addLayout(bar)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Kind", "Path", "Detail", "Changed"])
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setToolTip("Double-click a changed file to read it with syntax highlighting")
        self.table.doubleClicked.connect(lambda _i: self.inspect_selected())
        self.table.setMinimumHeight(300)
        style_table(self.table)
        changes_body.addWidget(self.table)

        self.empty = EmptyState(
            "check", "No verification has run yet",
            "Create a baseline first, then Verify now to compare the filesystem against it.",
            "neutral", compact=True,
        )
        changes_body.addWidget(self.empty)
        root.addWidget(changes_card)
        root.addStretch(1)

        self.refresh()

    # ---------------------------------------------------------------- helpers ---
    def _db(self):
        import database_manager

        database_manager.init_db()
        return database_manager

    def _current_baseline(self) -> str:
        name = self.baseline_combo.currentText().strip()
        return name or "default"

    # ---------------------------------------------------------------- actions ---
    def refresh(self) -> None:
        try:
            import file_integrity

            self._baselines = file_integrity.list_baselines(self._db())
        except Exception:
            self._baselines = []
        names = [b["baseline"] for b in self._baselines] or ["default"]
        current = self.baseline_combo.currentText()
        self.baseline_combo.blockSignals(True)
        self.baseline_combo.clear()
        self.baseline_combo.addItems(names)
        if current in names:
            self.baseline_combo.setCurrentText(current)
        self.baseline_combo.blockSignals(False)
        self.delete_btn.setEnabled(bool(self._baselines))
        self._render()

    def create_baseline(self) -> None:
        raw = self.paths_input.text().strip()
        targets = [p.strip() for p in raw.split(";") if p.strip()] if raw else None
        self._start_worker("create", self._current_baseline(), targets)

    def _start_worker(self, mode: str, name: str, targets=None) -> None:
        if self._worker is not None and self._worker.isRunning():
            return
        self._pending_name = name
        self.create_btn.setEnabled(False)
        self.verify_btn.setEnabled(False)
        if mode == "create":
            self.create_btn.setText("  Hashing…")
        else:
            self.verify_btn.setText("  Verifying…")
        self._worker = _IntegrityWorker(self._db(), mode, name, targets, self)
        self._worker.done.connect(self._on_worker_done)
        self._worker.failed.connect(self._on_worker_failed)
        self._worker.start()

    def _reset_buttons(self) -> None:
        self.create_btn.setEnabled(True)
        self.create_btn.setText("  Create baseline")
        self.verify_btn.setEnabled(True)
        self.verify_btn.setText("  Verify now")

    def _on_worker_failed(self, message: str) -> None:
        self._reset_buttons()
        QMessageBox.warning(self, "Aegis One", f"Integrity operation failed:\n{message}")

    def _on_worker_done(self, result: Dict[str, Any]) -> None:
        self._reset_buttons()
        name = self._pending_name
        if "_risk" in result:            # a verify() payload
            self._result = result
            self._risk = result.get("_risk", 0)
            self._render()
            changed = int(result.get("changed") or 0) + len(result.get("added") or [])
            win = self.window()
            if hasattr(win, "notify"):
                win.notify(
                    f"Integrity check: {changed} change(s) detected" if changed
                    else "Integrity check: all watched files unchanged",
                    "warning" if changed else "success",
                )
            return
        # a create_baseline() payload
        self.refresh()
        self._result = {}
        self._render()
        msg = f"Baseline '{name}' stored {result.get('files', 0)} file(s) in {result.get('duration', 0)}s."
        if result.get("errors"):
            msg += f"\n\n{len(result['errors'])} file(s) could not be read and are not protected."
        QMessageBox.information(self, "Aegis One", msg)
        win = self.window()
        if hasattr(win, "notify"):
            win.notify(f"Integrity baseline '{name}': {result.get('files', 0)} file(s)", "info")

    def run_verify(self) -> None:
        name = self._current_baseline()
        if not any(b["baseline"] == name for b in self._baselines):
            QMessageBox.information(self, "Aegis One", "Create a baseline first.")
            return
        self._start_worker("verify", name)

    def delete_baseline(self) -> None:
        name = self._current_baseline()
        if QMessageBox.question(
            self, "Delete baseline",
            f"Delete baseline '{name}'? The files stay untouched — only the reference hashes are removed.",
        ) != QMessageBox.Yes:
            return
        try:
            db = self._db()
            with db._conn() as conn:
                conn.execute("DELETE FROM fim_baseline WHERE baseline = ?", (name,))
                conn.commit()
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "Aegis One", f"Could not delete baseline:\n{exc}")
            return
        self._result = {}
        self.refresh()

    def export_json(self) -> None:
        if not self._result:
            QMessageBox.information(self, "Aegis One", "Run a verification first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export integrity report", "aegis-integrity.json", "JSON (*.json)")
        if not path:
            return
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"format": "aegis-integrity-v1", "result": self._result}, fh, indent=2)
        QMessageBox.information(self, "Aegis One", f"Exported to\n{path}")

    def inspect_selected(self) -> None:
        """Open the selected changed file in the code viewer.

        Removed files cannot be opened — the viewer explains that rather than
        showing a blank pane.
        """
        row = self.table.currentRow()
        if row < 0:
            return
        kind_item = self.table.item(row, 0)
        path_item = self.table.item(row, 1)
        if path_item is None:
            return
        kind = (kind_item.text() if kind_item else "").split(" ")[0]
        path = path_item.text()
        if not path:
            return
        from ..dialogs.code_dialog import open_code_dialog

        title = "Inspect — changed file" if kind != "removed" else "Removed file"
        open_code_dialog(self, path, title=title)

    def _show_category(self, key: str) -> None:
        items = self._result.get(key) or []
        lines: List[str] = []
        for item in items:
            if isinstance(item, dict):
                lines.append(str(item.get("path")) + (f" — {item['error']}" if item.get("error") else ""))
            else:
                lines.append(str(item))
        DetailsDialog(f"{key.title()} ({len(lines)})", lines, self).exec()

    # ----------------------------------------------------------------- render ---
    def _render(self) -> None:
        name = self._current_baseline()
        meta = next((b for b in self._baselines if b["baseline"] == name), None)
        if meta:
            self.state_pill.set(f"baseline '{name}' · {meta['files']} files · {_fmt_ts(meta['created_at'])}", "success")
            self.created_label.setText(f"Created {_fmt_ts(meta['created_at'])} · {meta['files']} file(s)")
            self.tile_files.set_value(meta["files"])
        else:
            self.state_pill.set("no baseline yet", "warning")
            self.created_label.setText("No baseline has been created yet.")
            self.tile_files.set_value(0)

        res = self._result
        mods = len(res.get("modified") or [])
        rems = len(res.get("removed") or [])
        adds = len(res.get("added") or [])
        errs = len(res.get("errors") or [])
        self.modified_btn.setText(f"Modified ({mods})")
        self.removed_btn.setText(f"Removed ({rems})")
        self.added_btn.setText(f"Added ({adds})")
        self.errors_btn.setText(f"Unreadable ({errs})")

        self.table.setRowCount(0)
        if res:
            for m in res.get("modified") or []:
                self._add_row(
                    "modified · timestomp" if m.get("timestomp") else "modified",
                    m.get("path", ""),
                    f"{str(m.get('old_sha256', ''))[:12]} → {str(m.get('new_sha256', ''))[:12]} · "
                    f"{m.get('old_size')} → {m.get('new_size')} bytes",
                    _fmt_ts(m.get("new_mtime")),
                    danger=bool(m.get("timestomp")),
                )
            for path in res.get("removed") or []:
                self._add_row("removed", str(path), "file no longer exists", "—", danger=True)
            for path in res.get("added") or []:
                self._add_row("added", str(path), "not present in baseline", "—", danger=False)
            for err in res.get("errors") or []:
                self._add_row("unreadable", str(err.get("path")), str(err.get("error")), "—", danger=False)

        self.tile_changed.set_value(mods + rems, "danger" if (mods + rems) else "success")
        self.tile_added.set_value(adds, "warning" if adds else "success")
        risk = int(getattr(self, "_risk", 0)) if res else 0
        tone = "danger" if risk >= 60 else "warning" if risk >= 25 else "success" if res else "neutral"
        self.tile_risk.set_value(risk, tone)

        has_rows = self.table.rowCount() > 0
        self.table.setVisible(has_rows)
        self.empty.setVisible(not has_rows)
        if not has_rows:
            if not meta:
                self.empty.set_state(
                    "No baseline yet",
                    "Pick the paths to watch and press 'Create baseline'. Defaults cover shell profiles, "
                    "~/.ssh and XDG autostart entries.",
                )
            elif res:
                self.empty.set_state(
                    "All watched files match the baseline",
                    f"{res.get('checked', 0)} file(s) re-hashed — no modifications, removals or additions.",
                )
            else:
                self.empty.set_state("Ready to verify", "Press 'Verify now' to re-hash the baseline files.")

    def _add_row(self, kind: str, path: str, detail: str, changed: str, *, danger: bool) -> None:
        r = self.table.rowCount()
        self.table.insertRow(r)
        k = QTableWidgetItem(kind)
        k.setForeground(QColor(SEMANTIC["danger" if danger else "info"][0]))
        self.table.setItem(r, 0, k)
        self.table.setItem(r, 1, QTableWidgetItem(path))
        self.table.setItem(r, 2, QTableWidgetItem(detail))
        self.table.setItem(r, 3, QTableWidgetItem(changed))
