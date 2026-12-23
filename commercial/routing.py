"""Sunucu yetkili düğüm anlık görüntüsü için saf, kapasite duyarlı seçim.

Bu modül yalnızca standart kütüphaneyi kullanır; ağ, kimlik doğrulama, DNS,
taşıma veya saat okuyucu çağrısı yapmaz. Girdi, sunucu tarafından yetkilendirilmiş
ve uygun bulunmuş düğümlerin anlık görüntüsü olmalıdır; yetki ve uygunluk kararı
çağıranın güvenilir katmanına aittir. Modül yalnızca sağlık, tazelik, istenen
bölge ve kapasite durumuna göre adayları sıralar.

`now` ve düğümlerin `last_seen` değerleri aynı monotonik saat kaynağından
alınmış saniye değerleri olmalıdır ve açıkça enjekte edilir; modül saat okumaz.
Duvar saati (`time.time()`) değerleriyle karıştırılmamalıdır. Seçim bir kapasite
rezervasyonu değildir: eşzamanlı çağıranlar aynı düğümü seçebilir. Kapasite
rezervasyonu çağıran tarafından atomik olarak yapılmalıdır.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass
from fractions import Fraction

DEFAULT_STALE_AFTER_SECONDS = 30.0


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
class NodeSnapshot:
    """Sunucunun yetkilendirdiği aday düğümün değişmez anlık durumu.

    `last_seen`, seçimdeki `now` ile aynı monotonik saat kaynağından gelen
    saniyedir. Düğüm yalnızca seçim alanlarını taşır; uç nokta, kimlik bilgisi
    veya taşıma ayrıntısı içermez.
    """

    node_id: str
    region: str
    active_sessions: int
    capacity: int
    healthy: bool
    draining: bool
    last_seen: int | float

    def __post_init__(self) -> None:
        _require_nonempty_str(self.node_id, "node_id")
        _require_nonempty_str(self.region, "region")
        _require_int(self.active_sessions, "active_sessions")
        if self.active_sessions < 0:
            raise ValueError("active_sessions must be non-negative")
        _require_int(self.capacity, "capacity")
        if self.capacity <= 0:
            raise ValueError("capacity must be positive")
        if not isinstance(self.healthy, bool):
            raise TypeError("healthy must be a bool")
        if not isinstance(self.draining, bool):
            raise TypeError("draining must be a bool")
        _require_finite_number(self.last_seen, "last_seen")


def rank_nodes(
    nodes: Iterable[NodeSnapshot],
    *,
    now: int | float,
    stale_after_seconds: int | float = DEFAULT_STALE_AFTER_SECONDS,
    requested_region: str | None = None,
) -> tuple[NodeSnapshot, ...]:
    """Uygun düğümleri kesin kapasite oranına göre artan sırada döndürür.

    Oran `active_sessions / capacity` olarak `Fraction` ile kesin hesaplanır;
    eşit oranlar `node_id` sırasına göre deterministik biçimde sıralanır. Girdi
    sırası sonucu etkilemez. Sağlıksız, tahliye edilen (`draining`), dolu
    (`active_sessions >= capacity`), eski (`last_seen` yaşı `stale_after_seconds`
    değerini aşan) veya gelecekteki `last_seen` değerine sahip adaylar dışarıda
    kalır. `requested_region` verilmişse yalnızca tam eşleşen bölge adayları
    kullanılır; uygun aday yoksa boş demet döner ve başka bölgeye geri düşülmez.

    `now` ve `last_seen` aynı monotonik saat kaynağından, saniye cinsinden
    olmalıdır. Döngü girdiyi değiştirmez. Bu bir rezervasyon değildir; çağıran
    seçilen düğüm için kapasiteyi atomik olarak ayırmalıdır.
    """
    _require_finite_number(now, "now")
    _require_finite_number(stale_after_seconds, "stale_after_seconds")
    if stale_after_seconds < 0:
        raise ValueError("stale_after_seconds must be non-negative")
    if requested_region is not None:
        _require_nonempty_str(requested_region, "requested_region")

    seen_ids: set[str] = set()
    eligible: list[NodeSnapshot] = []
    for node in nodes:
        if not isinstance(node, NodeSnapshot):
            raise TypeError("nodes must contain NodeSnapshot values")
        if node.node_id in seen_ids:
            raise ValueError("duplicate node_id in snapshot")
        seen_ids.add(node.node_id)

        if requested_region is not None and node.region != requested_region:
            continue
        if not node.healthy or node.draining:
            continue
        if node.active_sessions >= node.capacity:
            continue
        if node.last_seen > now or now - node.last_seen > stale_after_seconds:
            continue
        eligible.append(node)

    eligible.sort(
        key=lambda node: (
            Fraction(node.active_sessions, node.capacity),
            node.node_id,
        )
    )
    return tuple(eligible)


def select_node(
    nodes: Iterable[NodeSnapshot],
    *,
    now: int | float,
    stale_after_seconds: int | float = DEFAULT_STALE_AFTER_SECONDS,
    requested_region: str | None = None,
) -> NodeSnapshot | None:
    """Sıralamadaki ilk uygun düğümü döndürür; uygun aday yoksa `None` döner.

    `requested_region` eşleşmiyorsa veya tüm adaylar dışlanmışsa `None` döner;
    başka bölgeye ya da sağlıksız düğüme geri düşülmez. Dönüş bir kapasite
    rezervasyonu değildir; çağıran rezervasyonu atomik olarak yapmalıdır.
    """
    ranked = rank_nodes(
        nodes,
        now=now,
        stale_after_seconds=stale_after_seconds,
        requested_region=requested_region,
    )
    return ranked[0] if ranked else None
