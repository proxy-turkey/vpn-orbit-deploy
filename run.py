#!/usr/bin/env python3
"""Ticari veri düzlemi başlatıcı giriş noktası (Orbit runCommand)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "gateway"))

from commercial.launch import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
