#!/usr/bin/env python3
"""Orbit uyumlu sarmalayıcı: kök `build.py` ile aynı doğrulanmış indirmeyi çalıştırır.

Mevcut `vpnorbit` Orbit uygulamasının `BUILD_COMMAND=python3 server/build.py`
ayarını değiştirmeden ticari veri düzlemine geçebilmek için aynı komut yolunu
korur."""

from __future__ import annotations

import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

if __name__ == "__main__":
    runpy.run_path(str(ROOT / "build.py"), run_name="__main__")
