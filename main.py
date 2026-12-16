"""ClueSlate — desktop entry point.

Usage:  python main.py            (from the repo root)
        python -m clueslate       (installed / package layout)

Core runs locally. A separately configured model server receives case context.
"""

from __future__ import annotations

import sys


def main() -> int:
    from PySide6.QtWidgets import QApplication

    from clueslate.acquisition.evidence import EvidenceStore
    from clueslate.config import AppConfig
    from clueslate.core.database import Database
    from clueslate.ui.app_context import AppContext
    from clueslate.ui.main_window import MainWindow
    from clueslate.ui.theme import apply_theme

    app = QApplication(sys.argv)
    app.setApplicationName("ClueSlate")
    app.setOrganizationName("ClueSlate")
    apply_theme(app)

    try:
        config = AppConfig.startup()
    except OSError as exc:
        from PySide6.QtWidgets import QMessageBox
        QMessageBox.critical(None, "ClueSlate", str(exc))
        return 1
    db = Database(config.db_path)
    store = EvidenceStore(db, config.evidence_dir)
    ctx = AppContext(db, store, config)

    win = MainWindow(ctx)
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())