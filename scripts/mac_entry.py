"""Entry point for the macOS app and its isolated packaging test."""
import sys


def smoke():
    from pathlib import Path
    from tempfile import TemporaryDirectory

    import evtx
    import pefile
    from Registry import Registry
    from PySide6.QtWidgets import QApplication

    from clueslate.ai.core import weights
    from clueslate.ui.theme import apply_theme
    from scripts.check_lab import exercise

    assert weights()
    app = QApplication(["ClueSlate", "-platform", "cocoa"] if sys.platform == "darwin" else [])
    print("Testing Qt platform:", app.platformName(), flush=True)
    apply_theme(app)
    errors = []

    def on_error(*exc):
        errors.append(exc[0])
        sys.__excepthook__(*exc)

    sys.excepthook = on_error
    with TemporaryDirectory() as folder:
        for restart in (False, True):
            exercise(app, Path(folder), restart)
    if errors:
        raise RuntimeError(errors)
    print("ClueSlate bundle checks passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--check-bundle"]:
        smoke()
    else:
        from main import main
        sys.exit(main())
