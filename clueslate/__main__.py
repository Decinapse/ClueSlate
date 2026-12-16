"""``python -m clueslate`` — same entry point as ``python main.py``."""

from __future__ import annotations

import sys


def main() -> int:
    import main as _root_main  # noqa: PLC0415  (repo-root entry point)
    return _root_main.main()


if __name__ == "__main__":
    sys.exit(main())