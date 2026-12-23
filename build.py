#!/usr/bin/env python3
"""Resmî sing-box 1.14.10 linux-amd64 sürümünü indirir, arşiv ve ikili SHA-256
değerlerini doğrular ve `.orbit/bin/sing-box` altına kurar. Yalnızca standart
kütüphane kullanır."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "gateway"))  # noqa: E402

from commercial import config as node_config  # noqa: E402

BIN_PATH = ROOT / ".orbit" / "bin" / "sing-box"
LICENSE_PATH = ROOT / ".orbit" / "LICENSE"
ARCHIVE_MEMBER = (
    f"sing-box-{node_config.SING_BOX_VERSION}/sing-box-{node_config.SING_BOX_VERSION}-linux-amd64/sing-box"
)
ARCHIVE_LICENSE_MEMBER = (
    f"sing-box-{node_config.SING_BOX_VERSION}/sing-box-{node_config.SING_BOX_VERSION}-linux-amd64/LICENSE"
)
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_BINARY_BYTES = 128 * 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, destination: Path) -> None:
    request = urllib.request.Request(
        url, headers={"User-Agent": f"hyaena-commercial-build/{node_config.SING_BOX_VERSION}"}
    )
    with urllib.request.urlopen(request, timeout=120) as response, destination.open("wb") as out:
        total = 0
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_ARCHIVE_BYTES:
                raise RuntimeError("Arşiv beklenenden büyük")
            out.write(chunk)


def extract_verified(archive: Path, workdir: Path) -> tuple[Path, Path | None]:
    binary_tmp = workdir / "sing-box"
    digest = hashlib.sha256()
    with tarfile.open(archive, "r:gz") as tar:
        member = tar.getmember(ARCHIVE_MEMBER)
        if not member.isfile() or member.size > MAX_BINARY_BYTES:
            raise RuntimeError("Arşivdeki sing-box girdisi beklenen düzenli dosya değil")
        source = tar.extractfile(member)
        if source is None:
            raise RuntimeError("Arşivdeki sing-box girdisi okunamadı")
        with source, binary_tmp.open("wb") as out:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
                out.write(chunk)
        if digest.hexdigest() != node_config.BINARY_SHA256:
            raise RuntimeError("Çıkarılan sing-box ikilisinin SHA-256 değeri eşleşmiyor")
        os.chmod(binary_tmp, 0o755)

        license_out: Path | None = None
        try:
            license_member = tar.getmember(ARCHIVE_LICENSE_MEMBER)
            if license_member.isfile() and license_member.size <= 65536:
                license_source = tar.extractfile(license_member)
                if license_source is not None:
                    license_out = workdir / "LICENSE"
                    with license_source, license_out.open("wb") as out:
                        shutil.copyfileobj(license_source, out)
        except KeyError:
            license_out = None
    return binary_tmp, license_out


def is_verified_binary(path: Path) -> bool:
    """Hızlı yol yalnızca sembolik bağlantı olmayan, çalıştırılabilir düzenli dosyayı kabul eder."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return False
    if not os.access(path, os.X_OK):
        return False
    return sha256_file(path) == node_config.BINARY_SHA256


def main() -> int:
    machine = platform.machine().lower()
    if not sys.platform.startswith("linux") or machine not in {"x86_64", "amd64"}:
        print("Hata: bu derleme yalnızca linux-amd64 (x86_64) içindir.", file=sys.stderr)
        return 1

    if is_verified_binary(BIN_PATH):
        print(f"Doğrulanmış sing-box {node_config.SING_BOX_VERSION} zaten mevcut: {BIN_PATH}")
        return 0

    workdir = Path(tempfile.mkdtemp(prefix="hyaena-build-"))
    try:
        archive = workdir / "sing-box.tar.gz"
        print(f"sing-box {node_config.SING_BOX_VERSION} indiriliyor...", flush=True)
        download(node_config.RELEASE_URL, archive)
        archive_hash = sha256_file(archive)
        if archive_hash != node_config.ARCHIVE_SHA256:
            raise RuntimeError(f"Arşiv SHA-256 eşleşmiyor: {archive_hash}")
        binary_tmp, license_tmp = extract_verified(archive, workdir)
        BIN_PATH.parent.mkdir(parents=True, exist_ok=True)
        staged = BIN_PATH.with_name(f".sing-box.{os.getpid()}.tmp")
        shutil.copyfile(binary_tmp, staged)
        os.chmod(staged, 0o755)
        os.replace(staged, BIN_PATH)
        if license_tmp is not None:
            shutil.copyfile(license_tmp, LICENSE_PATH)
            os.chmod(LICENSE_PATH, 0o644)
        print(f"Doğrulandı ve kuruldu: {BIN_PATH}")
        return 0
    except Exception as exc:  # noqa: BLE001 - kullanıcıya temiz hata dönmek için
        print(f"Hata: sing-box hazırlanamadı: {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
