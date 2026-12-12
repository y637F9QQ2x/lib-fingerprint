"""``python -m lib_fingerprint FILE...``: the command-line scanner (see :mod:`.cli`)."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":  # pragma: no cover - exercised through cli.main()
    sys.exit(main())
