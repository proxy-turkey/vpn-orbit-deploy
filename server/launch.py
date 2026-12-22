#!/usr/bin/env python3
"""Flux Orbit sunucu başlatıcısı.

ORBIT_AUTH ortam değişkeninden UUID türetir, yapılandırmayı geçici ve yalnızca
sahibinin okuyabildiği bir dosyaya yazar ve doğrulanmış sing-box ikilisini
root olmayan kullanıcı olarak çalıştırır. TLS sonlandırma bu sürecin dışındadır.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import orbitlib  # noqa: E402


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_binary() -> Path:
    override = os.environ.get("ORBIT_SING_BOX")
    binary = Path(override) if override else ROOT / ".orbit" / "bin" / "sing-box"
    if not binary.exists():
        raise RuntimeError(
            f"sing-box ikilisi bulunamadı: {binary}. Önce 'python3 server/build.py' çalıştırın."
        )
    info = binary.lstat()
    if not stat.S_ISREG(info.st_mode) or binary.is_symlink():
        raise RuntimeError(f"sing-box ikilisi düzenli bir dosya olmalıdır: {binary}")
    if not os.access(binary, os.X_OK):
        raise RuntimeError(f"sing-box ikilisi çalıştırılabilir değil: {binary}")
    if sha256_file(binary) != orbitlib.BINARY_SHA256:
        raise RuntimeError("sing-box ikilisinin SHA-256 değeri sabitlenen sürümle eşleşmiyor")
    return binary


def fail(message: str) -> int:
    print(f"Hata: {message}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Flux Orbit sunucu (VMess AEAD/WS) başlatıcısı")
    parser.add_argument(
        "--bind",
        default=os.environ.get("ORBIT_BIND", "127.0.0.1"),
        help="dinleme adresi (varsayılan: ORBIT_BIND veya 127.0.0.1)",
    )
    args = parser.parse_args(argv)

    if os.geteuid() == 0:
        return fail("sunucu root olarak çalıştırılmamalıdır; root olmayan bir kullanıcı kullanın")

    try:
        listen = orbitlib.validate_bind(args.bind)
        port = orbitlib.resolve_port(os.environ)
    except ValueError as exc:
        return fail(str(exc))

    raw_auth = os.environ.get("ORBIT_AUTH", "")
    if not raw_auth:
        return fail("ORBIT_AUTH ortam değişkeni zorunludur (en az 32 hex karakter)")
    try:
        uuid = orbitlib.derive_uuid(raw_auth)
    except ValueError as exc:
        return fail(str(exc))

    try:
        binary = find_binary()
    except RuntimeError as exc:
        return fail(str(exc))

    config = orbitlib.build_server_config(uuid=uuid, listen=listen, port=port)
    tempdir = Path(tempfile.mkdtemp(prefix="orbit-server-"))
    os.chmod(tempdir, 0o700)
    config_path = tempdir / "config.json"

    # Alt sürece ORBIT_AUTH'u taşımayız; yalnızca türetilmiş UUID yapılandırmadadır.
    child_env = os.environ.copy()
    child_env.pop("ORBIT_AUTH", None)

    try:
        fd = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle, indent=2)
            handle.write("\n")

        check = subprocess.run(
            [str(binary), "check", "-c", str(config_path)],
            env=child_env,
            capture_output=True,
            text=True,
        )
        if check.returncode != 0:
            detail = (check.stderr or check.stdout).strip()
            return fail(f"sing-box yapılandırma doğrulaması başarısız: {detail}")

        print(
            f"Flux Orbit: WS {listen}:{port}{orbitlib.WS_PATH} "
            "(TLS sonlandırıcı arkasında) başlatılıyor.",
            flush=True,
        )
        process = subprocess.Popen(
            [str(binary), "run", "--disable-color", "-c", str(config_path)],
            env=child_env,
        )

        def forward_signal(signum: int, _frame: object) -> None:
            if process.poll() is None:
                process.send_signal(signum)

        signal.signal(signal.SIGTERM, forward_signal)
        signal.signal(signal.SIGINT, forward_signal)
        returncode = process.wait()
        if returncode < 0:
            return 128 + (-returncode)
        return returncode
    finally:
        shutil.rmtree(tempdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
