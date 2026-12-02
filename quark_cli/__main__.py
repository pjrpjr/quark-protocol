"""Module entrypoint for `python3 -m quark_cli`."""

from __future__ import annotations

import sys
from pathlib import Path

if __package__ in (None, ""):
    _repo_root = str(Path(__file__).resolve().parent.parent)
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)

from quark_cli.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
