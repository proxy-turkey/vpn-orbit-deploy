#!/usr/bin/env python3
"""Orbit uyumlu sarmalayıcı: ticari gateway başlatıcısını çalıştırır.

Mevcut `vpnorbit` Orbit uygulamasının
`RUN_COMMAND=python3 server/launch.py --bind 0.0.0.0 --allow-root --enable-udp`
ayarını değiştirmeden ticari veri düzlemine geçebilmek için aynı komut yolunu
korur."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gateway"))

from commercial.launch import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
