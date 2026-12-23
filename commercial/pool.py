"""Süreç içi loopback arka uç düğüm havuzu.

Bu havuz yalnızca aynı makinedeki `127.0.0.1` arka uçlarını yönetir; dağıtık
yük dengeleme, HA veya uzak sağlayıcı iddiası yoktur. Sağlık durumu sınırlı
TCP bağlantı yoklamalarıyla güncellenir ve seçim saf `commercial.routing`
sıralamasına dayanır. Sağlık ve kapasite durumu tüm çağıranlarla paylaşılır;
`acquire()` sıralama ile kapasite artışı arasında `await` içermez. Havuz aynı
olay döngüsü içinde kullanılmalı ve `Reservation.release()` aynı döngüde
senkron çağrılmalıdır.
"""

from __future__ import annotations

import asyncio
import contextlib
import math
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from commercial.routing import (
    DEFAULT_STALE_AFTER_SECONDS,
    NodeSnapshot,
    rank_nodes,
)

LOOPBACK_HOST = "127.0.0.1"
DEFAULT_PROBE_INTERVAL_SECONDS = 5.0
DEFAULT_PROBE_TIMEOUT_SECONDS = 0.5


def _require_nonempty_str(value: object, name: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if not value:
        raise ValueError(f"{name} must be non-empty")


def _require_int(value: object, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")


def _require_finite_number(value: object, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"{name} must be finite")


@dataclass(frozen=True)
class Node:
    """Loopback arka uç düğümü; adres her zaman literal `127.0.0.1`'dir."""

    node_id: str
    region: str
    port: int
    capacity: int

    def __post_init__(self) -> None:
        _require_nonempty_str(self.node_id, "node_id")
        _require_nonempty_str(self.region, "region")
        _require_int(self.port, "port")
        if not 1 <= self.port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        _require_int(self.capacity, "capacity")
        if self.capacity <= 0:
            raise ValueError("capacity must be positive")


@dataclass(frozen=True)
class NodeStatus:
    """Havuzun dışarıya açtığı asgari güvenli düğüm anlık görüntüsü."""

    node_id: str
    region: str
    healthy: bool
    capacity: int
    active_sessions: int


@dataclass
class _NodeState:
    node: Node
    active_sessions: int = 0
    healthy: bool = False
    draining: bool = False
    last_seen: float = 0.0


class Reservation:
    """Tek bir düğüm için kapasite rezervasyonu.

    `release()` aynı olay döngüsünde senkron ve idempotenttir.
    """

    __slots__ = ("node_id", "port", "_release")

    def __init__(
        self,
        node_id: str,
        port: int,
        release: Callable[[], None],
    ) -> None:
        self.node_id = node_id
        self.port = port
        self._release: Callable[[], None] | None = release

    def release(self) -> None:
        callback = self._release
        if callback is None:
            return
        self._release = None
        callback()


class Pool:
    """Aynı süreçteki loopback backend düğümlerini yöneten küçük havuz.

    Düğümler başlangıçta güvenli tarafta kalır (`healthy=False`); `start()`
    ilk yoklamayı tamamladıktan sonra periyodik yoklama döngüsünü başlatır.
    `start()` veya `async with` öncesinde `acquire()` `None` döner.
    """

    def __init__(
        self,
        nodes: Iterable[Node],
        *,
        probe_interval: float = DEFAULT_PROBE_INTERVAL_SECONDS,
        probe_timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
        stale_after_seconds: float = DEFAULT_STALE_AFTER_SECONDS,
    ) -> None:
        _require_finite_number(probe_interval, "probe_interval")
        if probe_interval <= 0:
            raise ValueError("probe_interval must be positive")
        _require_finite_number(probe_timeout, "probe_timeout")
        if probe_timeout <= 0:
            raise ValueError("probe_timeout must be positive")
        _require_finite_number(stale_after_seconds, "stale_after_seconds")
        if stale_after_seconds < 0:
            raise ValueError("stale_after_seconds must be non-negative")

        states: dict[str, _NodeState] = {}
        for node in nodes:
            if not isinstance(node, Node):
                raise TypeError("nodes must contain Node values")
            if node.node_id in states:
                raise ValueError("duplicate node_id in pool")
            states[node.node_id] = _NodeState(node=node)

        self._states = states
        self._probe_interval = probe_interval
        self._probe_timeout = probe_timeout
        self._stale_after_seconds = stale_after_seconds
        self._probe_task: asyncio.Task[None] | None = None
        self._closed = False

    def snapshot(self) -> tuple[NodeStatus, ...]:
        """Düğümlerin asgari güvenli durumunu değişmez demet olarak döndürür."""
        return tuple(
            NodeStatus(
                node_id=state.node.node_id,
                region=state.node.region,
                healthy=state.healthy,
                capacity=state.node.capacity,
                active_sessions=state.active_sessions,
            )
            for state in self._states.values()
        )

    async def start(self) -> None:
        """İlk yoklamayı yapar ve periyodik yoklama döngüsünü başlatır."""
        if self._closed:
            raise RuntimeError("pool is closed")
        if self._probe_task is not None:
            return
        await self.probe_once()
        if self._closed:
            return
        self._probe_task = asyncio.create_task(
            self._probe_loop(),
            name="commercial-pool-probe",
        )

    async def close(self) -> None:
        """Periyodik yoklamayı durdurur; sonraki `acquire()` çağrıları `None`."""
        if self._closed:
            return
        self._closed = True
        task = self._probe_task
        self._probe_task = None
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    async def __aenter__(self) -> Pool:
        await self.start()
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.close()

    async def probe_once(self) -> None:
        """Tüm düğümlere paralel, sınırlı TCP yoklaması yapar."""
        if self._closed or not self._states:
            return
        await asyncio.gather(
            *(self._probe_node(state) for state in self._states.values())
        )

    async def acquire(
        self,
        *,
        requested_region: str | None = None,
    ) -> Reservation | None:
        """Kapasiteyi atomik olarak ayırır; uygun düğüm yoksa `None` döner.

        Sıralama ile `active_sessions` artışı arasında `await` yoktur. Aynı
        bölge yoksa veya tüm düğümler dolu/sağlıksız/tahliye/eski ise başka
        düğüme geri düşülmez.
        """
        if self._closed:
            return None
        now = time.monotonic()
        snapshots = [
            NodeSnapshot(
                node_id=state.node.node_id,
                region=state.node.region,
                active_sessions=state.active_sessions,
                capacity=state.node.capacity,
                healthy=state.healthy,
                draining=state.draining,
                last_seen=state.last_seen,
            )
            for state in self._states.values()
        ]
        ranked = rank_nodes(
            snapshots,
            now=now,
            stale_after_seconds=self._stale_after_seconds,
            requested_region=requested_region,
        )
        if not ranked:
            return None
        state = self._states[ranked[0].node_id]
        state.active_sessions += 1
        return Reservation(
            node_id=state.node.node_id,
            port=state.node.port,
            release=lambda: self._release(state),
        )

    def mark_failed(self, node_id: str) -> None:
        """Bağlantı hatası sonrası düğümü anında sağlıksız işaretler."""
        self._state_for(node_id).healthy = False

    def set_draining(self, node_id: str, draining: bool = True) -> None:
        """Düğümü tahliye durumuna alır veya tahliyeden çıkarır."""
        if not isinstance(draining, bool):
            raise TypeError("draining must be a bool")
        self._state_for(node_id).draining = draining

    def _state_for(self, node_id: str) -> _NodeState:
        if not isinstance(node_id, str):
            raise TypeError("node_id must be a string")
        try:
            return self._states[node_id]
        except KeyError:
            raise KeyError("unknown node_id") from None

    def _release(self, state: _NodeState) -> None:
        if state.active_sessions > 0:
            state.active_sessions -= 1

    async def _probe_loop(self) -> None:
        while True:
            await asyncio.sleep(self._probe_interval)
            await self.probe_once()

    async def _probe_node(self, state: _NodeState) -> None:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(LOOPBACK_HOST, state.node.port),
                timeout=self._probe_timeout,
            )
        except (OSError, TimeoutError):
            state.healthy = False
            return
        state.healthy = True
        state.last_seen = time.monotonic()
        writer.close()
        with contextlib.suppress(OSError, TimeoutError):
            await asyncio.wait_for(
                writer.wait_closed(),
                timeout=self._probe_timeout,
            )
