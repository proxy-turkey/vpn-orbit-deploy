#!/usr/bin/env python3
"""Ticari bulut veri düzlemi başlatıcısı: Gateway + Pool + üretim sing-box.

Bu modül yalnızca veri düzleminin bileşimini yapar: enjekte edilen ticari
`SessionStore` ile onaylı `commercial.gateway.Gateway`, yalnız `127.0.0.1`
düğümünü yoklayan `commercial.pool.Pool` ve `server/launch.py` tarafından
SHA-256'sı doğrulanan üretim sing-box ikilisi. sing-box yapılandırması
`orbitlib.build_server_config` ile değiştirilmeden üretilir; varsayılan
TCP-only çıkış kuralları korunur ve iç VMess portu yalnızca loopback'e
bağlanır. Açık `--enable-udp` ile deneysel UDP pilotu açılırsa tüm UDP yalnız
loopback'teki `server/udp_guard.py` sürecine yönlenir; koruma süreci de
yalnızca `127.0.0.1` dinler ve hedef doğrulamasını kendisi yapar. Yönetim
paneli hiçbir zaman başlatılmaz.

Ağ geçidi varsayılan olarak `127.0.0.1` üzerinde dinler; Orbit'in yönetilen
TLS kenarı için `--bind 0.0.0.0` açıkça verilmelidir. Alt süreç ortamı
allowlist ile kurulur; hiçbir sır (ör. bulut operatör belirteci, `ORBIT_AUTH`)
veya rastgele kod/yapılandırma ortam değişkeni sing-box'a taşınmaz. Depo
fabrikası bu modülde oluşturulmaz; CLI varsayılan olarak yalnız
`HYAENA_CONTROL_URL` ve `HYAENA_CONTROL_TOKEN` ortam değişkenlerinden beslenen
ve `CloudStore` modülünü çağrı anında içe aktaran eski (legacy) fabrikayı
kullanır. Açık `--store-mode device` ile bunun yerine yalnız public
`HYAENA_CONTROL_URL` değerini okuyan, global belirtece hiç dokunmayan ve
`DeviceStore(base_url=..., generation=<taze uuid4>)` oluşturan cihaz yetkisi
fabrikası seçilir; varsayılan değişmez. Testler açıkça fabrika enjekte
edebilir.

Hazırlık: başlatma sırasında check, TCP, havuz ve Gateway `/healthz` aynı
başlatma bütçesini paylaşır. Depo yerel ve bloklamayan `is_ready()` anlık
görüntüsünü sunduğunda `/healthz` bu anlık görüntüyle kapılanır: yetki
hazırlığı kaybolursa sağlıklı arka uca rağmen 503 döner. Üretim cloud CLI
yolu `is_ready()` sözleşmesini zorunlu tutar; doğrudan test enjeksiyonu yalnız
gerektiğinde bu yöntem olmadan uyumlulukla çalışabilir. Sağlık yanıtı dışa
ağ çağrısı yapmaz ve Gateway istek ayrıştırıcısı değiştirilmez.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import math
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Callable, Coroutine, Mapping
from pathlib import Path
from typing import Protocol, TextIO

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import orbitlib  # noqa: E402
from commercial.gateway import (  # noqa: E402
    MAX_CONNECTIONS,
    Gateway,
    NodePool,
    SessionStore,
)
from commercial.pool import Node, Pool  # noqa: E402
from server.launch import (  # noqa: E402
    STARTUP_TIMEOUT,
    _connect_host,
    _exit_code,
    find_binary,
    pick_free_loopback_port,
    stop_child,
)

LOOPBACK_HOST = "127.0.0.1"
DEFAULT_BIND = LOOPBACK_HOST
DEFAULT_PORT = orbitlib.DEFAULT_PORT
NODE_ID = "local"
NODE_REGION = "local"
POLL_INTERVAL_SECONDS = 0.02
SHUTDOWN_GRACE_SECONDS = 2.0
# Üretim CLI başlatma bütçesi: yeni UUID eski geçerli D1 kirasının 60 sn'ye
# kadar devrini bekleyebilir; sınırlı kira yeniden denemesi ve yerel
# check/TCP/hazırlık payı için 80 sn. serve() varsayılanı enjekte edilen
# provalarda hızlı kalır (STARTUP_TIMEOUT).
PRODUCTION_STARTUP_TIMEOUT = 80.0
CONTROL_URL_ENV = "HYAENA_CONTROL_URL"
CONTROL_TOKEN_ENV = "HYAENA_CONTROL_TOKEN"
# Alt süreç ortamı allowlist'tir: sırlar, belirteçler, yükleyici/kod
# enjeksiyonu ve rastgele sing-box yapılandırma değişkenleri taşınmaz.
CHILD_ENV_ALLOWLIST = ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ")

StoreFactory = Callable[[], SessionStore]


class StoreReadiness(Protocol):
    """Yerel ve bloklamayan depo hazırlık sözleşmesi (`CloudStore` sahibi).

    `is_ready()` ağ çağrısı veya uzun G/Ç yapmamalı, olay döngüsünü
    bloklamamalı ve yalnızca `True`/`False` döndürmelidir. Üretim cloud CLI
    yolu bu sözleşmeyi zorunlu tutar; doğrudan `serve()` test enjeksiyonu
    yalnızca gerektiğinde bu yöntem olmadan da kabul edilir.
    """

    def is_ready(self) -> bool: ...


class CloudLaunchError(RuntimeError):
    """Ticari veri düzlemi doğrulanamadı veya başlatılamadı."""


def sanitized_child_environment(
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Alt süreç için yalnızca güvenli allowlist ortam değişkenlerini döndürür."""
    source = os.environ if environ is None else environ
    return {name: source[name] for name in CHILD_ENV_ALLOWLIST if name in source}


def build_cloud_server_config(
    internal_port: int, udp_guard_port: int | None = None
) -> dict[str, object]:
    """Üretim sing-box yapılandırmasını değiştirmeden loopback'te üretir.

    Varsayılan TCP-only'dir. `udp_guard_port` verilirse (açık `--enable-udp`
    pilotu) UDP yalnızca loopback'teki koruma sürecine yönlenir; doğrudan UDP
    çıkışı yoktur ve TCP deny kuralları aynen korunur.
    """
    return orbitlib.build_server_config(
        uuid=orbitlib.PUBLIC_VMESS_UUID,
        listen=LOOPBACK_HOST,
        port=internal_port,
        udp_guard_port=udp_guard_port,
    )


def _read_control_url(source: Mapping[str, str]) -> str:
    """Ortamdan yalnız public kontrol URL'sini okur ve katı biçimde doğrular.

    Belirteç veya başka bir değer okunmaz. Boşluklu, boş ya da başlık/gövde
    ayırıcı içeren değerler reddedilir; hata değeri yansıtmaz.
    """
    control_url = source.get(CONTROL_URL_ENV)
    if (
        not isinstance(control_url, str)
        or not control_url
        or control_url != control_url.strip()
        or any(char in control_url for char in "\r\n\x00")
    ):
        raise CloudLaunchError(
            f"{CONTROL_URL_ENV} zorunlu ve geçerli olmalıdır"
        )
    return control_url


def _read_control_environment(
    environ: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Yalnızca iki kontrol ortam değişkenini okur; eksik/geçersizde kapanır."""
    source = os.environ if environ is None else environ
    control_url = _read_control_url(source)
    control_token = source.get(CONTROL_TOKEN_ENV)
    if (
        not isinstance(control_token, str)
        or not control_token
        or control_token != control_token.strip()
        or any(char in control_token for char in "\r\n\x00")
    ):
        raise CloudLaunchError(
            f"{CONTROL_TOKEN_ENV} zorunlu ve geçerli olmalıdır"
        )
    return control_url, control_token


def default_store_factory() -> SessionStore:
    """CloudStore'u yalnız çağrı anında içe aktarır ve taze kimlik üretir.

    Yalnızca `HYAENA_CONTROL_URL` ve `HYAENA_CONTROL_TOKEN` okunur; ortam
    değişkeni veya yapılandırma dosyası üretilmez. Her çağrı yeni bir
    `str(uuid.uuid4())` değeri üretir ve `CloudStore(base_url=...,
    token=..., generation=...)` çağrısına verir; adres, belirteç ve üretim
    kimliği çıktıya yazılmaz. Hatalar sır değerlerini yansıtmayan genel
    mesajlarla kapanır.
    """
    control_url, control_token = _read_control_environment()
    try:
        from commercial.cloud_store import CloudStore  # noqa: PLC0415
    except Exception:
        raise CloudLaunchError("CloudStore modülü yüklenemedi") from None
    generation = str(uuid.uuid4())
    try:
        return CloudStore(
            base_url=control_url,
            token=control_token,
            generation=generation,
        )
    except Exception:
        raise CloudLaunchError("CloudStore başlatılamadı") from None


def default_device_store_factory() -> SessionStore:
    """Cihaz yetkisi deposunu yalnız public URL ile açar; belirteç okumaz.

    `--store-mode device` için açık fabrikadır. Tek girdi
    `HYAENA_CONTROL_URL` değeridir; `HYAENA_CONTROL_TOKEN` veya başka bir
    ortam değişkeni okunmaz. Her çağrı taze bir `str(uuid.uuid4())` üretimi
    üretir ve `DeviceStore(base_url=..., generation=...)` çağrısına verir.
    `commercial.device_store` yalnız çağrı anında içe aktarılır; adres ve
    üretim kimliği çıktıya yazılmaz, hatalar sır yansıtmaz.
    """
    control_url = _read_control_url(os.environ)
    try:
        from commercial.device_store import DeviceStore  # noqa: PLC0415
    except Exception:
        raise CloudLaunchError("DeviceStore modülü yüklenemedi") from None
    generation = str(uuid.uuid4())
    try:
        return DeviceStore(base_url=control_url, generation=generation)
    except Exception:
        raise CloudLaunchError("DeviceStore başlatılamadı") from None


def _store_ready(store: object) -> bool:
    """İsteğe bağlı yerel `is_ready()` sözleşmesini bloklamadan yoklar."""
    probe = getattr(store, "is_ready", None)
    if probe is None:
        return True
    if not callable(probe):
        raise CloudLaunchError("depo is_ready çağrılabilir olmalıdır")
    try:
        return probe() is True
    except Exception:
        return False


def _validate_arguments(
    store: SessionStore,
    bind: str,
    port: int,
    startup_timeout: float,
    enable_udp: bool,
) -> str:
    for name in ("open_session", "debit", "session_active", "close_session"):
        if not callable(getattr(store, name, None)):
            raise CloudLaunchError(
                "enjekte edilen depo SessionStore arayüzünü sunmuyor"
            )
    readiness = getattr(store, "is_ready", None)
    if readiness is not None and not callable(readiness):
        raise CloudLaunchError("depo is_ready çağrılabilir olmalıdır")
    try:
        listen = orbitlib.validate_bind(bind)
    except ValueError as exc:
        raise CloudLaunchError(str(exc)) from None
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise CloudLaunchError("port 1-65535 arasında bir tam sayı olmalıdır")
    if (
        isinstance(startup_timeout, bool)
        or not isinstance(startup_timeout, (int, float))
        or not math.isfinite(startup_timeout)
        or startup_timeout <= 0
    ):
        raise CloudLaunchError("startup_timeout pozitif ve sonlu olmalıdır")
    if not isinstance(enable_udp, bool):
        raise CloudLaunchError("enable_udp mantıksal değer olmalıdır")
    return listen


def _write_config(path: Path, config: dict[str, object]) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2)
        handle.write("\n")


class _ReadinessGateway(Gateway):
    """Gateway `/healthz` yanıtını yerel depo hazırlık anlık görüntüsüne bağlar.

    İstek ayrıştırma ve aktarım davranışı değişmez; yalnızca `_handle_health`
    anlık görüntü `False` iken sağlıklı arka uca rağmen 503 döndürür. Sağlık
    yanıtı dışa ağ çağrısı yapmaz.
    """

    def __init__(
        self,
        store: SessionStore,
        pool: NodePool,
        *,
        readiness_snapshot: Callable[[], bool],
    ) -> None:
        super().__init__(store, pool, backend_host=LOOPBACK_HOST)
        self._readiness_snapshot = readiness_snapshot

    async def _handle_health(self, writer: asyncio.StreamWriter) -> None:
        if not self._readiness_snapshot():
            await self._send_response(
                writer,
                "503 Service Unavailable",
                b"unavailable\n",
            )
            return
        await super()._handle_health(writer)


async def _wait_for_check(
    process: subprocess.Popen,
    stop: asyncio.Event,
    deadline: float,
) -> str:
    """Yapılandırma doğrulamasını başlatma bütçesi içinde bekler."""
    loop = asyncio.get_running_loop()
    while True:
        if process.poll() is not None:
            return "exited"
        if stop.is_set():
            return "stopped"
        remaining = deadline - loop.time()
        if remaining <= 0:
            return "timeout"
        await asyncio.sleep(min(POLL_INTERVAL_SECONDS, remaining))


async def _wait_for_tcp(
    host: str,
    port: int,
    process: subprocess.Popen,
    stop: asyncio.Event,
    deadline: float,
) -> bool:
    loop = asyncio.get_running_loop()
    while True:
        if process.poll() is not None or stop.is_set():
            return False
        remaining = deadline - loop.time()
        if remaining <= 0:
            return False
        attempt = min(0.2, max(0.01, remaining))
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=attempt
            )
        except (OSError, asyncio.TimeoutError):
            await asyncio.sleep(
                min(
                    POLL_INTERVAL_SECONDS,
                    max(0.0, deadline - loop.time()),
                )
            )
            continue
        writer.close()
        with contextlib.suppress(OSError, asyncio.TimeoutError):
            await asyncio.wait_for(writer.wait_closed(), timeout=attempt)
        return True


async def _health_ok(host: str, port: int) -> bool:
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=0.5
        )
        request = (
            f"GET /healthz HTTP/1.1\r\nHost: {host}:{port}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(request)
        await asyncio.wait_for(writer.drain(), timeout=0.5)
        response = b""
        while b"\r\n\r\n" not in response and len(response) < 4096:
            chunk = await asyncio.wait_for(reader.read(1024), timeout=0.5)
            if not chunk:
                break
            response += chunk
        status = response.split(b"\r\n", 1)[0].split()
        return (
            len(status) >= 2
            and status[0].startswith(b"HTTP/1.")
            and status[1] == b"200"
        )
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        return False
    finally:
        if writer is not None:
            writer.close()
            with contextlib.suppress(OSError, asyncio.TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=0.2)


async def _wait_for_readiness(
    host: str,
    port: int,
    process: subprocess.Popen,
    stop: asyncio.Event,
    deadline: float,
    refresh_readiness: Callable[[], bool],
) -> str:
    """Gateway healthz ve yerel depo hazırlığını aynı bütçede bekler."""
    loop = asyncio.get_running_loop()
    while True:
        if process.poll() is not None:
            return "exited"
        if stop.is_set():
            return "stopped"
        remaining = deadline - loop.time()
        if remaining <= 0:
            return "timeout"
        if refresh_readiness():
            attempt = min(0.5, max(0.01, remaining))
            try:
                if await asyncio.wait_for(_health_ok(host, port), timeout=attempt):
                    return "ready"
            except asyncio.TimeoutError:
                pass
        await asyncio.sleep(
            min(POLL_INTERVAL_SECONDS, max(0.0, deadline - loop.time()))
        )


async def _drain_server(
    server: asyncio.AbstractServer,
    active_writers: set[asyncio.StreamWriter],
    active_tasks: set[asyncio.Task[None]],
) -> None:
    """Kabulü durdurulmuş sunucuyu sınırlı sürede boşaltır."""
    for writer in list(active_writers):
        writer.close()
    pending_tasks = set(active_tasks)
    if pending_tasks:
        _done, still_pending = await asyncio.wait(
            pending_tasks, timeout=SHUTDOWN_GRACE_SECONDS
        )
        for task in still_pending:
            task.cancel()
        if still_pending:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    asyncio.gather(*still_pending, return_exceptions=True),
                    timeout=SHUTDOWN_GRACE_SECONDS,
                )
    with contextlib.suppress(Exception):
        await asyncio.wait_for(
            server.wait_closed(), timeout=SHUTDOWN_GRACE_SECONDS
        )


async def _await_shielded_cleanup(
    cleanup: Coroutine[object, object, None],
) -> None:
    """Temizliği tek görevde tamamlar; tekrarlanan iptallerde bekleme sürer."""
    task = asyncio.create_task(cleanup)
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
            continue
        except Exception:
            break
    if not task.cancelled():
        with contextlib.suppress(Exception):
            task.result()
    if cancelled:
        raise asyncio.CancelledError


async def serve(
    store: SessionStore,
    *,
    bind: str = DEFAULT_BIND,
    port: int = DEFAULT_PORT,
    startup_timeout: float = STARTUP_TIMEOUT,
    stop_event: asyncio.Event | None = None,
    enable_udp: bool = False,
) -> int:
    """Onaylı Gateway+Pool ve üretim sing-box'ı çalıştırır; çıkış kodunu döndürür.

    `store` çağırana aittir ve bu fonksiyon tarafından kapatılmaz. `stop_event`
    verilmezse SIGINT/SIGTERM yakalanır. Temiz durdurma `0`, sing-box'ın
    beklenmeyen çıkışı çocuk süreç çıkış kodunun eşlenmesini döndürür; başlatma
    hataları `CloudLaunchError` yükseltir. `enable_udp` yalnızca açıkça
    verildiğinde deneysel UDP pilotunu açar: UDP loopback koruma sürecine
    yönlenir, TCP-only varsayılanı ve tüm deny kuralları korunur.
    """
    listen = _validate_arguments(store, bind, port, startup_timeout, enable_udp)
    if stop_event is not None and stop_event.is_set():
        return 0

    loop = asyncio.get_running_loop()
    stop = asyncio.Event() if stop_event is None else stop_event
    installed_signals: list[signal.Signals] = []
    tempdir: Path | None = None
    check_process: subprocess.Popen | None = None
    udp_guard: subprocess.Popen | None = None
    sing_box: subprocess.Popen | None = None
    pool: Pool | None = None
    gateway: Gateway | None = None
    server: asyncio.AbstractServer | None = None
    active_writers: set[asyncio.StreamWriter] = set()
    active_tasks: set[asyncio.Task[None]] = set()
    store_ready_snapshot = False

    def refresh_store_readiness() -> bool:
        nonlocal store_ready_snapshot
        store_ready_snapshot = _store_ready(store)
        return store_ready_snapshot

    async def cleanup() -> None:
        # Önce kabulü durdur; aktif bağlananları sonra sınırlı sürede boşalt.
        if server is not None:
            server.close()
            await _drain_server(server, active_writers, active_tasks)
        if gateway is not None:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(gateway.close)
        if pool is not None:
            with contextlib.suppress(Exception):
                await pool.close()
        for process in (sing_box, udp_guard, check_process):
            if process is not None:
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(stop_child, process)
        for sig in installed_signals:
            with contextlib.suppress(NotImplementedError, RuntimeError):
                loop.remove_signal_handler(sig)
        if tempdir is not None:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(shutil.rmtree, tempdir, True)

    try:
        # Sinyaller herhangi bir çocuk/tempfile oluşmadan önce kurulur.
        if stop_event is None:
            for sig in (signal.SIGTERM, signal.SIGINT):
                with contextlib.suppress(NotImplementedError, RuntimeError):
                    loop.add_signal_handler(sig, stop.set)
                    installed_signals.append(sig)
        if stop.is_set():
            return 0

        deadline = loop.time() + startup_timeout
        try:
            binary = find_binary()
        except RuntimeError as exc:
            raise CloudLaunchError(str(exc)) from None
        if stop.is_set():
            return 0
        try:
            internal_port = pick_free_loopback_port(exclude=port)
            # UDP pilotunda koruma süreci ayrı bir loopback TCP portu alır;
            # genel port ve iç VMess portuyla çakışması imkânsızdır.
            udp_guard_port = (
                pick_free_loopback_port(exclude={port, internal_port})
                if enable_udp
                else None
            )
        except RuntimeError as exc:
            raise CloudLaunchError(str(exc)) from None
        if stop.is_set():
            return 0

        config = build_cloud_server_config(internal_port, udp_guard_port)
        child_env = sanitized_child_environment()
        tempdir = Path(tempfile.mkdtemp(prefix="commercial-cloud-"))
        os.chmod(tempdir, 0o700)
        config_path = tempdir / "config.json"
        _write_config(config_path, config)

        # Doğrulama alt süreci de sahiplenilir ve bütçeyle/stop ile sınırlanır.
        try:
            check_process = subprocess.Popen(
                [str(binary), "check", "-c", str(config_path)],
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError as exc:
            raise CloudLaunchError(
                f"sing-box doğrulaması başlatılamadı: {exc}"
            ) from None
        check_status = await _wait_for_check(check_process, stop, deadline)
        if check_status == "stopped":
            return 0
        if check_status == "timeout":
            raise CloudLaunchError(
                "sing-box yapılandırma doğrulaması zaman aşımına uğradı"
            )
        if check_process.returncode != 0:
            raise CloudLaunchError(
                "sing-box yapılandırma doğrulaması başarısız"
            )
        if stop.is_set():
            return 0
        if loop.time() >= deadline:
            raise CloudLaunchError(
                "ticari veri düzlemi başlatma zaman aşımına uğradı"
            )

        # Popen senkron çağrılır ve hemen sahiplenilir; iptal arada çocuk
        # bırakamaz. Bekleme aşamaları aynı başlatma bütçesini paylaşır.
        if udp_guard_port is not None:
            # Deneysel UDP pilotu: koruma süreci yalnız loopback'te dinler ve
            # hedef doğrulamasını kendisi yapar. sing-box UDP'yi yalnız bu
            # sürece yönlendirir; doğrudan UDP çıkışı yoktur.
            try:
                udp_guard = subprocess.Popen(
                    [
                        sys.executable,
                        str(ROOT / "server" / "udp_guard.py"),
                        "--port",
                        str(udp_guard_port),
                    ],
                    env=child_env,
                    stdin=subprocess.DEVNULL,
                )
            except OSError as exc:
                raise CloudLaunchError(
                    f"UDP koruması başlatılamadı: {exc}"
                ) from None
            if not await _wait_for_tcp(
                LOOPBACK_HOST, udp_guard_port, udp_guard, stop, deadline
            ):
                if stop.is_set():
                    return 0
                returncode = udp_guard.poll()
                if returncode is not None:
                    return _exit_code(returncode)
                raise CloudLaunchError(
                    "UDP koruması zamanında yanıt vermedi"
                )
            if stop.is_set():
                return 0

        try:
            sing_box = subprocess.Popen(
                [str(binary), "run", "--disable-color", "-c", str(config_path)],
                env=child_env,
                stdin=subprocess.DEVNULL,
            )
        except OSError as exc:
            raise CloudLaunchError(f"sing-box başlatılamadı: {exc}") from None
        if not await _wait_for_tcp(
            LOOPBACK_HOST, internal_port, sing_box, stop, deadline
        ):
            if stop.is_set():
                return 0
            returncode = sing_box.poll()
            if returncode is not None:
                return _exit_code(returncode)
            raise CloudLaunchError("sing-box arka ucu zamanında yanıt vermedi")
        if stop.is_set():
            return 0

        pool = Pool(
            [
                Node(
                    NODE_ID,
                    NODE_REGION,
                    internal_port,
                    capacity=MAX_CONNECTIONS,
                )
            ]
        )
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise CloudLaunchError(
                "ticari veri düzlemi başlatma zaman aşımına uğradı"
            )
        try:
            await asyncio.wait_for(pool.start(), timeout=remaining)
        except asyncio.TimeoutError:
            raise CloudLaunchError(
                "ticari veri düzlemi başlatma zaman aşımına uğradı"
            ) from None
        if stop.is_set():
            return 0

        active_gateway = _ReadinessGateway(
            store,
            pool,
            readiness_snapshot=lambda: store_ready_snapshot,
        )
        gateway = active_gateway

        async def handle_connection(
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
        ) -> None:
            task = asyncio.current_task()
            if task is not None:
                active_tasks.add(task)
            active_writers.add(writer)
            try:
                await active_gateway.handle(reader, writer)
            finally:
                active_writers.discard(writer)
                if task is not None:
                    active_tasks.discard(task)

        try:
            server = await asyncio.start_server(handle_connection, listen, port)
        except OSError as exc:
            raise CloudLaunchError(f"ağ geçidi dinlenemedi: {exc}") from None

        readiness = await _wait_for_readiness(
            _connect_host(listen),
            port,
            sing_box,
            stop,
            deadline,
            refresh_store_readiness,
        )
        if readiness == "stopped":
            return 0
        if readiness == "exited":
            returncode = sing_box.poll()
            if returncode is not None:
                return _exit_code(returncode)
            raise CloudLaunchError("sing-box arka ucu beklenmedik şekilde çıktı")
        if readiness != "ready":
            raise CloudLaunchError(
                "ticari veri düzlemi hazır olmadı veya healthz yanıtı alınamadı"
            )

        while not stop.is_set():
            # Yerel yetki hazırlığı sürekli yenilenir; Gateway /healthz bu
            # anlık görüntüyü kapılar ve kayıp halinde 503 döner.
            refresh_store_readiness()
            if udp_guard is not None:
                guard_returncode = udp_guard.poll()
                if guard_returncode is not None:
                    return _exit_code(guard_returncode)
            returncode = sing_box.poll()
            if returncode is not None:
                return _exit_code(returncode)
            await asyncio.sleep(0.05)
        return 0
    finally:
        await _await_shielded_cleanup(cleanup())


def _fail(message: str, stderr: TextIO) -> int:
    print(f"Hata: {message}", file=stderr)
    return 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Hyaena ticari veri düzlemi (Gateway + Pool + sing-box)"
    )
    parser.add_argument(
        "--bind",
        default=DEFAULT_BIND,
        help=(
            "dinleme adresi (varsayılan: 127.0.0.1; Orbit yönetilen TLS için "
            "açıkça 0.0.0.0 verin)"
        ),
    )
    parser.add_argument(
        "--allow-root",
        action="store_true",
        help=(
            "root (euid 0) çalışmayı açıkça kabul et "
            "(ör. Orbit konteyneri; varsayılan reddedilir)"
        ),
    )
    parser.add_argument(
        "--enable-udp",
        action="store_true",
        help=(
            "deneysel UDP pilotunu aç: UDP'yi yalnız loopback udp-guard "
            "sürecine yönlendir (varsayılan kapalı, TCP-only)"
        ),
    )
    parser.add_argument(
        "--store-mode",
        choices=("cloud", "device"),
        default="cloud",
        help=(
            "yetki deposu: cloud (varsayılan; HYAENA_CONTROL_URL + "
            "HYAENA_CONTROL_TOKEN) veya device (yalnız public HYAENA_CONTROL_URL)"
        ),
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    store_factory: StoreFactory | None = None,
    stderr: TextIO | None = None,
) -> int:
    """CLI giriş noktası; moda göre varsayılan fabrika veya açık enjeksiyon.

    `--store-mode` verilmezse eski CloudStore davranışı (URL + global belirteç)
    aynen sürer; `device` yalnız açıkça seçildiğinde etkinleşir.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)
    err = sys.stderr if stderr is None else stderr

    if os.geteuid() == 0 and not args.allow_root:
        return _fail(
            "ticari veri düzlemi root olarak çalıştırılmamalıdır; root olmayan "
            "bir kullanıcı kullanın veya --allow-root verin",
            err,
        )
    try:
        listen = orbitlib.validate_bind(args.bind)
        port = orbitlib.resolve_port(os.environ)
    except ValueError as exc:
        return _fail(str(exc), err)

    if store_factory is not None:
        factory = store_factory
    elif args.store_mode == "device":
        factory = default_device_store_factory
    else:
        factory = default_store_factory
    try:
        store = factory()
    except CloudLaunchError as exc:
        return _fail(str(exc), err)
    except Exception:
        print("Hata: ticari depo açılamadı", file=err)
        return 1

    try:
        if not callable(getattr(store, "is_ready", None)):
            return _fail(
                "ticari depo yerel is_ready() hazırlık sözleşmesini sunmuyor",
                err,
            )
        try:
            return asyncio.run(
                serve(
                    store,
                    bind=listen,
                    port=port,
                    startup_timeout=PRODUCTION_STARTUP_TIMEOUT,
                    enable_udp=args.enable_udp,
                )
            )
        except CloudLaunchError as exc:
            return _fail(str(exc), err)
        except Exception:
            print("Hata: ticari veri düzlemi başlatılamadı", file=err)
            return 1
    finally:
        close = getattr(store, "close", None)
        if callable(close):
            with contextlib.suppress(Exception):
                close()


if __name__ == "__main__":
    raise SystemExit(main())
