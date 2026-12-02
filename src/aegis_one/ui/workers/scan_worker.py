from PySide6.QtCore import QObject, Signal, Slot


class ScanWorker(QObject):
    finished = Signal(dict)
    failed = Signal(str)
    progress = Signal(str)

    def __init__(self, target: str, scan_type: str = "file"):
        super().__init__()
        self.target = target
        self.scan_type = scan_type

    @Slot()
    def run(self):
        try:
            self.progress.emit(f"Scanning {self.target}...")
            from scan_orchestrator import ScanOrchestrator

            orch = ScanOrchestrator()
            if self.scan_type == "folder":
                result = orch.scan_folder(self.target) if hasattr(orch, "scan_folder") else {"error": "Folder scan not implemented in orchestrator"}
            else:
                result = orch.scan_file(self.target)
            self.finished.emit(result if isinstance(result, dict) else {"result": str(result)})
        except Exception as e:
            self.failed.emit(str(e))
