#!/usr/bin/env python3
"""Flux Orbit sunucu başlatıcısı.

Doğrulanmış sing-box ikilisini sabit, gizli olmayan iç VMess kullanıcısıyla
yalnızca 127.0.0.1 üzerindeki boş bir portta başlatır; önüne imzalı belirteç
doğrulayan `server/gateway.py` ağ geçidini genel adrese koyar. Yapılandırma
geçici ve yalnızca sahibinin okuyabildiği bir dosyaya yazılır. Sunucu sırrı
yoktur; `ORBIT_AUTH` alt süreçlere taşınmaz. TLS sonlandırma bu sürecin dışındadır.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import orbit_auth  # noqa: E402
import orbitlib  # noqa: E402

DEFAULT_AUTH_KEYS = ROOT / "server" / "authorized_keys.json"
STARTUP_TIMEOUT = 10.0
RELEASE_UDP_RUN_COMMAND = (
    "python3 server/launch.py --bind 0.0.0.0 --allow-root --enable-udp"
)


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


def pick_free_loopback_port(
    exclude: int | Iterable[int] | None = None,
) -> int:
    """127.0.0.1 üzerinde geçici olarak boş bir TCP portu seçer."""
    if exclude is None:
        excluded: set[int] = set()
    elif isinstance(exclude, int):
        excluded = {exclude}
    else:
        excluded = set(exclude)
    for _ in range(32):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        if port not in excluded:
            return port
    raise RuntimeError("boş loopback portu bulunamadı")


def _connect_host(listen: str) -> str:
    if listen == "0.0.0.0":
        return "127.0.0.1"
    if listen == "::":
        return "::1"
    return listen


def wait_for_tcp(
    host: str,
    port: int,
    process: subprocess.Popen,
    timeout: float = STARTUP_TIMEOUT,
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            if sock.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.05)
    return False


def wait_for_healthz(
    host: str,
    port: int,
    process: subprocess.Popen,
    timeout: float = STARTUP_TIMEOUT,
) -> bool:
    deadline = time.monotonic() + timeout
    request = (
        f"GET /healthz HTTP/1.1\r\nHost: {host}:{port}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        response = b""
        try:
            with socket.create_connection((host, port), timeout=0.5) as sock:
                sock.settimeout(0.5)
                sock.sendall(request)
                while b"\r\n\r\n" not in response and len(response) < 4096:
                    chunk = sock.recv(1024)
                    if not chunk:
                        break
                    response += chunk
            status = response.split(b"\r\n", 1)[0].split()
            if len(status) >= 2 and status[0].startswith(b"HTTP/1.") and status[1] == b"200":
                return True
        except OSError:
            pass
        time.sleep(0.05)
    return False


def stop_child(process: subprocess.Popen | None, timeout: float = 5.0) -> None:
    if process is None or process.poll() is not None:
        return
    with contextlib.suppress(ProcessLookupError, OSError):
        process.terminate()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError, OSError):
            process.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=timeout)


def _exit_code(returncode: int) -> int:
    if returncode < 0:
        return 128 + (-returncode)
    return returncode if returncode else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Flux Orbit sunucu (imzalı ağ geçidi + VMess AEAD/WS arka uç)"
    )
    parser.add_argument(
        "--bind",
        default=os.environ.get("ORBIT_BIND", "127.0.0.1"),
        help="genel dinleme adresi (varsayılan: ORBIT_BIND veya 127.0.0.1)",
    )
    parser.add_argument(
        "--auth-keys",
        default=str(DEFAULT_AUTH_KEYS),
        help="public authorized_keys.json yolu (varsayılan: server/authorized_keys.json)",
    )
    parser.add_argument(
        "--allow-root",
        action="store_true",
        help="root (euid 0) çalışmayı açıkça kabul et (ör. Orbit konteyneri; varsayılan reddedilir)",
    )
    parser.add_argument(
        "--enable-udp",
        action="store_true",
        help=(
            "deneysel UDP pilotunu aç: tüm UDP'yi loopback udp-guard sürecine "
            "yönlendir (varsayılan kapalı; eski sabit Orbit çağrısı yalnızca "
            "bitişik flux.json runCommand'ı bu bayrağı içeriyorsa otomatik açılır)"
        ),
    )
    args = parser.parse_args(argv)

    if os.geteuid() == 0 and not args.allow_root:
        return fail(
            "sunucu root olarak çalıştırılmamalıdır; root olmayan bir kullanıcı kullanın "
            "veya --allow-root verin"
        )

    try:
        listen = orbitlib.validate_bind(args.bind)
        port = orbitlib.resolve_port(os.environ)
    except ValueError as exc:
        return fail(str(exc))

    keys_path = Path(args.auth_keys)
    if not keys_path.is_absolute():
        keys_path = (Path.cwd() / keys_path).resolve()
    try:
        orbit_auth.load_authorized_keys(keys_path)
    except ValueError as exc:
        return fail(f"yetkili anahtar dosyası geçersiz: {exc}")

    try:
        binary = find_binary()
    except RuntimeError as exc:
        return fail(str(exc))

    try:
        internal_port = pick_free_loopback_port(exclude=port)
        udp_guard_port = (
            pick_free_loopback_port(exclude={port, internal_port})
            if args.enable_udp
            else None
        )
    except RuntimeError as exc:
        return fail(str(exc))

    config = orbitlib.build_server_config(
        uuid=orbitlib.PUBLIC_VMESS_UUID,
        listen="127.0.0.1",
        port=internal_port,
        udp_guard_port=udp_guard_port,
    )
    tempdir = Path(tempfile.mkdtemp(prefix="orbit-server-"))
    os.chmod(tempdir, 0o700)
    config_path = tempdir / "config.json"

    # Sunucu sırrı yoktur; eski ORBIT_AUTH kalmışsa alt süreçlere taşınmaz.
    child_env = os.environ.copy()
    child_env.pop("ORBIT_AUTH", None)

    children: list[subprocess.Popen] = []
    stop_requested = False

    def forward_signal(signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True
        for child in children:
            if child.poll() is None:
                with contextlib.suppress(ProcessLookupError, OSError):
                    child.send_signal(signum)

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

        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, forward_signal)

        print(
            f"Flux Orbit: ağ geçidi {listen}:{port}{orbitlib.WS_PATH} "
            "(TLS sonlandırıcı arkasında) başlatılıyor.",
            flush=True,
        )
        udp_guard = None
        if udp_guard_port is not None:
            print(
                f"Flux Orbit: deneysel UDP pilotu etkin (udp-guard 127.0.0.1:{udp_guard_port}).",
                flush=True,
            )
            udp_guard = subprocess.Popen(
                [
                    sys.executable,
                    str(ROOT / "server" / "udp_guard.py"),
                    "--port",
                    str(udp_guard_port),
                ],
                env=child_env,
            )
            children.append(udp_guard)
            if stop_requested:
                return 0
            if not wait_for_tcp("127.0.0.1", udp_guard_port, udp_guard):
                if stop_requested:
                    return 0
                return fail("UDP koruma süreci zamanında yanıt vermedi")

        sing_box = subprocess.Popen(
            [str(binary), "run", "--disable-color", "-c", str(config_path)],
            env=child_env,
        )
        children.append(sing_box)
        if stop_requested:
            return 0
        if not wait_for_tcp("127.0.0.1", internal_port, sing_box):
            if stop_requested:
                return 0
            return fail("sing-box arka ucu zamanında yanıt vermedi")

        gateway = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "server" / "gateway.py"),
                "--listen",
                listen,
                "--port",
                str(port),
                "--upstream-port",
                str(internal_port),
                "--keys-file",
                str(keys_path),
            ],
            env=child_env,
        )
        children.append(gateway)
        if stop_requested:
            return 0
        if not wait_for_healthz(_connect_host(listen), port, gateway):
            if stop_requested:
                return 0
            return fail("yetkili ağ geçidi başlamadı veya healthz yanıtı alınamadı")

        while True:
            if stop_requested:
                return 0
            if udp_guard is not None:
                guard_rc = udp_guard.poll()
                if guard_rc is not None:
                    return _exit_code(guard_rc)
            sing_rc = sing_box.poll()
            if sing_rc is not None:
                return _exit_code(sing_rc)
            gateway_rc = gateway.poll()
            if gateway_rc is not None:
                return _exit_code(gateway_rc)
            time.sleep(0.05)
    finally:
        for child in reversed(children):
            stop_child(child)
        shutil.rmtree(tempdir, ignore_errors=True)


def release_manifest_enables_legacy_udp() -> bool:
    """Bitişik ROOT/flux.json güncel runCommand ile UDP pilotuna izin veriyor mu."""
    try:
        with (ROOT / "flux.json").open(encoding="utf-8") as handle:
            manifest = json.load(handle)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    return (
        isinstance(manifest, dict)
        and manifest.get("runCommand") == RELEASE_UDP_RUN_COMMAND
    )


if __name__ == "__main__":
    argv = list(sys.argv[1:])
    # Eski Orbit sabit çağrısı (--bind 0.0.0.0 --allow-root) tek başına UDP'yi
    # açmaz; bitişik ROOT/flux.json yalnızca bu bayrağı içeren güncel runCommand'ı
    # taşıyorsa açılır. Eksik/geçersiz/eski manifest TCP-only'ye kapalı kalır.
    # Diğer çağrılar yalnızca açık --enable-udp bayrağıyla UDP pilotunu açar.
    if argv == ["--bind", "0.0.0.0", "--allow-root"]:
        if release_manifest_enables_legacy_udp():
            argv.append("--enable-udp")
    raise SystemExit(main(argv))
