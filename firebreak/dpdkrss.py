"""DPDK RSS hash configuration programming plan (Phase 4).

``firebreak.dpdkinit`` sets the initial RSS key and hash functions inside
``rte_eth_dev_configure``, and ``firebreak.dpdkreta`` plans the
``rte_eth_dev_rss_reta_update`` redirection-table call. A live port also
needs the standalone ``rte_eth_dev_rss_hash_update`` control-plane call to
rotate its RSS key or change the enabled hash functions after bring-up, and
``rte_eth_dev_rss_hash_conf_get`` to read the current configuration back.

This module plans those calls without calling DPDK:

- ``pack_rss_conf`` / ``unpack_rss_conf`` model the 64-bit
  ``struct rte_eth_rss_conf`` (``rss_key`` pointer, ``rss_key_len``,
  ``rss_hf``; 24 bytes little-endian).
- ``derive_rss_key`` deterministically expands a seed into a 40-byte RSS
  key (SHA-256 counter mode) for reproducible rotation tests, and
  ``random_rss_key`` draws a key from ``secrets.token_bytes`` for a real
  rotation.
- ``DpdkRssHashPlan`` validates the port id, the key length, the hash
  function mask, and optional port ``rss_hash_caps`` (bits outside the
  caps are rejected, mirroring the ethdev ``-EOPNOTSUPP`` check), and
  renders the ordered update and read-back steps with their argument
  records. ``build_rss`` returns the ``DpdkRss`` selector configured with
  the same key so offline steering matches the programmed key.

``firebreak dpdk-rss`` prints the plan as text or ``--json``. See
docs/dpdk-rss.md.
"""

from __future__ import annotations

import hashlib
import secrets
import struct
from dataclasses import dataclass
from typing import Any, Sequence

from .dpdkinit import (
    RTE_ETH_RSS_KEY_SIZE,
    RTE_MAX_PORTS,
    RSS_HASH_NAMES,
    DpdkInitStep,
    format_offload_flags,
)
from .dpdkqueue import DEFAULT_RSS_KEY, DpdkRss

RTE_ETH_RSS_CONF_SIZE = 24
RSS_KEY_LENGTH = RTE_ETH_RSS_KEY_SIZE
DEFAULT_RSS_HF = RSS_HASH_NAMES["tcp-ipv4"] | RSS_HASH_NAMES["udp-ipv4"]
_KNOWN_RSS_HF = sum(RSS_HASH_NAMES.values())
_U64_MAX = (1 << 64) - 1
_U8_MAX = 0xFF
_RSS_CONF_STRUCT = struct.Struct("<QB7xQ")


def _check_int(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")


def _check_uint(name: str, value: int, maximum: int) -> None:
    _check_int(name, value)
    if not 0 <= value <= maximum:
        raise ValueError(
            f"{name} must fit in 0..{maximum}, got {value}"
        )


def _validate_port(port_id: int) -> int:
    _check_int("port_id", port_id)
    if not 0 <= port_id < RTE_MAX_PORTS:
        raise ValueError(
            f"port_id must be below {RTE_MAX_PORTS}, got {port_id}"
        )
    return port_id


def _validate_key(rss_key: bytes | bytearray) -> bytes:
    if not isinstance(rss_key, (bytes, bytearray)):
        raise ValueError(
            "rss_key must be bytes, got "
            f"{type(rss_key).__name__}"
        )
    key = bytes(rss_key)
    if len(key) != RSS_KEY_LENGTH:
        raise ValueError(
            f"rss_key must be {RSS_KEY_LENGTH} bytes, got {len(key)}"
        )
    return key


def _validate_rss_hf(rss_hf: int) -> int:
    _check_uint("rss_hf", rss_hf, _U64_MAX)
    if rss_hf == 0:
        raise ValueError("rss_hf must select at least one hash function")
    unknown = rss_hf & ~_KNOWN_RSS_HF
    if unknown:
        raise ValueError(f"unknown rss_hf bits 0x{unknown:x}")
    return rss_hf


def _validate_caps(rss_hash_caps: int | None) -> int | None:
    if rss_hash_caps is None:
        return None
    _check_uint("rss_hash_caps", rss_hash_caps, _U64_MAX)
    return rss_hash_caps


def pack_rss_conf(
    rss_key_addr: int = 0,
    rss_key_len: int = RSS_KEY_LENGTH,
    rss_hf: int = DEFAULT_RSS_HF,
) -> bytes:
    """Encode the 24-byte 64-bit ``struct rte_eth_rss_conf``."""
    _check_uint("rss_key_addr", rss_key_addr, _U64_MAX)
    _check_uint("rss_key_len", rss_key_len, _U8_MAX)
    if rss_key_len > RSS_KEY_LENGTH:
        raise ValueError(
            f"rss_key_len must be at most {RSS_KEY_LENGTH}, "
            f"got {rss_key_len}"
        )
    _validate_rss_hf(rss_hf)
    return _RSS_CONF_STRUCT.pack(rss_key_addr, rss_key_len, rss_hf)


def unpack_rss_conf(data: bytes) -> tuple[int, int, int]:
    """Decode ``rte_eth_rss_conf`` into (key_addr, key_len, hf)."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError(
            f"rss_conf payload must be bytes, got {type(data).__name__}"
        )
    raw = bytes(data)
    if len(raw) != RTE_ETH_RSS_CONF_SIZE:
        raise ValueError(
            f"rss_conf payload must be {RTE_ETH_RSS_CONF_SIZE} bytes, "
            f"got {len(raw)}"
        )
    key_addr, key_len, rss_hf = _RSS_CONF_STRUCT.unpack(raw)
    if key_len > RSS_KEY_LENGTH:
        raise ValueError(
            f"rss_key_len must be at most {RSS_KEY_LENGTH}, got {key_len}"
        )
    _validate_rss_hf(rss_hf)
    return key_addr, key_len, rss_hf


def derive_rss_key(seed: str, length: int = RSS_KEY_LENGTH) -> bytes:
    """Deterministically expand ``seed`` into an RSS key.

    Uses SHA-256 in counter mode (``sha256(counter || seed)``) so the same
    seed always yields the same key; this is meant for reproducible tests
    and rotation plans, not as a secret source. Use :func:`random_rss_key`
    when programming a real port.
    """
    if not isinstance(seed, str) or not seed:
        raise ValueError("seed must be a non-empty string")
    _check_int("length", length)
    if not 1 <= length <= RSS_KEY_LENGTH:
        raise ValueError(
            f"length must be between 1 and {RSS_KEY_LENGTH}, got {length}"
        )
    seed_bytes = seed.encode("utf-8")
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(
            counter.to_bytes(4, "little") + seed_bytes
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def random_rss_key(length: int = RSS_KEY_LENGTH) -> bytes:
    """Return ``length`` random bytes from the OS entropy source."""
    _check_int("length", length)
    if not 1 <= length <= RSS_KEY_LENGTH:
        raise ValueError(
            f"length must be between 1 and {RSS_KEY_LENGTH}, got {length}"
        )
    return secrets.token_bytes(length)


@dataclass(frozen=True)
class DpdkRssHashPlan:
    """Validated RSS hash configuration update for one DPDK port.

    ``rss_key`` is the 40-byte Toeplitz key to program, ``rss_hf`` the
    non-zero mask of enabled hash functions, and ``rss_hash_caps`` the
    optional hash-function mask the port reports as supported; bits in
    ``rss_hf`` outside the caps are rejected before any ethdev call.
    """

    port_id: int = 0
    rss_key: bytes = DEFAULT_RSS_KEY
    rss_hf: int = DEFAULT_RSS_HF
    rss_hash_caps: int | None = None

    def __post_init__(self) -> None:
        _validate_port(self.port_id)
        key = _validate_key(self.rss_key)
        object.__setattr__(self, "rss_key", key)
        rss_hf = _validate_rss_hf(self.rss_hf)
        caps = _validate_caps(self.rss_hash_caps)
        if caps is not None:
            unsupported = rss_hf & ~caps
            if unsupported:
                raise ValueError(
                    f"rss_hf bits 0x{unsupported:x} are not supported by "
                    f"the port (rss_hash_caps 0x{caps:x})"
                )
        object.__setattr__(self, "rss_hash_caps", caps)

    @property
    def rss_key_hex(self) -> str:
        return self.rss_key.hex()

    @property
    def rss_key_len(self) -> int:
        return len(self.rss_key)

    @property
    def rss_hash_names(self) -> list[str]:
        return format_offload_flags(self.rss_hf, RSS_HASH_NAMES)

    def conf_bytes(self, key_addr: int = 0) -> bytes:
        """Pack the ``rte_eth_rss_conf`` payload with a key pointer."""
        return pack_rss_conf(key_addr, self.rss_key_len, self.rss_hf)

    def step(self) -> DpdkInitStep:
        return DpdkInitStep(
            function="rte_eth_dev_rss_hash_update",
            arguments={
                "port_id": self.port_id,
                "rss_key_hex": self.rss_key_hex,
                "rss_key_len": self.rss_key_len,
                "rss_hf": self.rss_hf,
                "rss_hash_names": self.rss_hash_names,
                "rss_conf_bytes": RTE_ETH_RSS_CONF_SIZE,
            },
            description=(
                f"update the RSS hash key and {len(self.rss_hash_names)} "
                f"hash function(s) on port {self.port_id}"
            ),
        )

    def get_step(self) -> DpdkInitStep:
        return DpdkInitStep(
            function="rte_eth_dev_rss_hash_conf_get",
            arguments={
                "port_id": self.port_id,
                "rss_key_len": self.rss_key_len,
                "rss_conf_bytes": RTE_ETH_RSS_CONF_SIZE,
            },
            description=(
                f"read back the RSS hash key and hash functions from "
                f"port {self.port_id}"
            ),
        )

    def steps(self) -> tuple[DpdkInitStep, DpdkInitStep]:
        return (self.step(), self.get_step())

    def build_rss(
        self,
        rx_queues: int = 2,
        reta: Sequence[int] | None = None,
    ) -> DpdkRss:
        """Return a ``DpdkRss`` selector using this plan's key."""
        return DpdkRss(rx_queues, key=self.rss_key, reta=reta)

    def to_dict(self) -> dict[str, Any]:
        conf = self.conf_bytes()
        return {
            "port_id": self.port_id,
            "rss_key_hex": self.rss_key_hex,
            "rss_key_len": self.rss_key_len,
            "rss_hf": self.rss_hf,
            "rss_hash_names": self.rss_hash_names,
            "rss_hash_caps": self.rss_hash_caps,
            "rss_conf_bytes": RTE_ETH_RSS_CONF_SIZE,
            "rss_conf_hex": conf.hex(),
            "step": self.step().to_dict(),
            "steps": [step.to_dict() for step in self.steps()],
            "summary": {
                "port_id": self.port_id,
                "rss_key_len": self.rss_key_len,
                "rss_hf": self.rss_hf,
                "hash_functions": len(self.rss_hash_names),
                "rss_conf_bytes": RTE_ETH_RSS_CONF_SIZE,
            },
        }


def describe_dpdk_rss(plan: DpdkRssHashPlan) -> dict[str, Any]:
    if not isinstance(plan, DpdkRssHashPlan):
        raise ValueError(
            f"expected DpdkRssHashPlan, got {type(plan).__name__}"
        )
    return plan.to_dict()
