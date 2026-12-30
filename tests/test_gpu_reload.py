"""Real RTX 3090 differential tests for double-buffered GPU rule tables."""

from __future__ import annotations

import pytest

np = pytest.importorskip("numpy")

import firebreak.gpu as gpu_module  # noqa: E402
from firebreak.classifier import Classifier  # noqa: E402
from firebreak.gpu import (  # noqa: E402
    GpuRuleBuffers,
    GpuUnavailableError,
    gpu_available,
)
from firebreak.pcap import parse_frame  # noqa: E402
from firebreak.rules import parse_rules_text  # noqa: E402
from tests import pcapgen  # noqa: E402

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(not gpu_available(), reason=GPU_REASON)

RULES_A = """
version: 1
default_action: drop
rules:
  - name: allow-web-a
    action: accept
    protocol: tcp
    dst_port: 443
  - name: dns-a
    action: log
    protocol: udp
    dst_port: 53
"""

RULES_B = """
version: 1
default_action: mark
rules:
  - name: allow-web-b
    action: accept
    protocol: tcp
    dst_port: 80
  - name: dns-b
    action: mark
    protocol: udp
    dst_port: 53
  - name: allow-icmp-b
    action: log
    protocol: icmp
"""


def _tcp_frame(src, dst, sport, dport, flags=pcapgen.TCP_SYN):
    return pcapgen.ethernet(
        pcapgen.ipv4(
            src, dst, 6, pcapgen.tcp(sport, dport, flags=flags)
        )
    )


def _fixture_frames() -> list[bytes]:
    return [
        _tcp_frame("10.0.0.1", "10.0.0.2", 40000, 443),
        _tcp_frame("10.0.0.1", "10.0.0.2", 40000, 80),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(5353, 53))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 1, pcapgen.icmp())
        ),
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806),
    ]


def _assert_matches_cpu(batch, frames, ruleset):
    classifier = Classifier(ruleset)
    assert batch.count == len(frames)
    assert batch.rule_names == ruleset.rule_names()
    for index, frame in enumerate(frames):
        packet = parse_frame(frame, index=index)
        verdict = classifier.classify_packet(packet)
        assert batch.rule_name(index) == verdict.rule, f"frame {index}: rule"
        assert batch.action_name(index) == verdict.action, (
            f"frame {index}: action"
        )
    summary = classifier.summary()
    assert batch.default_hits == summary["default_hits"]
    assert batch.rule_hits.tolist() == [
        rule["hits"] for rule in summary["rules"]
    ]


@requires_gpu
def test_gpu_rule_buffers_stage_does_not_change_active():
    rules_a = parse_rules_text(RULES_A)
    rules_b = parse_rules_text(RULES_B)
    frames = _fixture_frames()
    buffers = GpuRuleBuffers(rules_a, source="a.yaml")

    assert buffers.generation == 1
    assert buffers.active_buffer == 0
    assert buffers.active_table.rule_names == rules_a.rule_names()
    active_payload = buffers.active_payload
    _assert_matches_cpu(buffers.classify_frames(frames), frames, rules_a)

    staged = buffers.stage(rules_b, source="b.yaml")
    assert staged.generation == 2
    assert buffers.generation == 1
    assert buffers.staged is staged
    assert buffers.active_payload is active_payload
    assert buffers.active_table.rule_names == rules_a.rule_names()
    assert buffers.active_buffer == 0
    _assert_matches_cpu(buffers.classify_frames(frames), frames, rules_a)

    activated = buffers.activate(at=1)
    assert activated == staged
    assert buffers.generation == 2
    assert buffers.active_buffer == 1
    assert buffers.active_table.rule_names == rules_b.rule_names()
    assert buffers.staged is None
    _assert_matches_cpu(buffers.classify_frames(frames), frames, rules_b)

    event = buffers.reloads[0]
    assert event.generation == 2
    assert event.previous_generation == 1
    assert event.rule_count == 3
    assert event.default_action == "mark"
    assert event.source == "b.yaml"
    assert event.activated_at == 1


@requires_gpu
def test_gpu_rule_buffers_reload_multiple_generations():
    rules_a = parse_rules_text(RULES_A)
    rules_b = parse_rules_text(RULES_B)
    frames = _fixture_frames()
    buffers = GpuRuleBuffers(rules_a)
    for generation, ruleset in ((2, rules_b), (3, rules_a), (4, rules_b)):
        buffers.reload(ruleset, source=f"g{generation}.yaml", at=generation)
        assert buffers.generation == generation
        assert buffers.active_buffer == (generation - 1) % 2
        _assert_matches_cpu(
            buffers.classify_frames(frames), frames, ruleset
        )
    many = frames * 20
    _assert_matches_cpu(
        buffers.classify_frames(many, threads_per_block=64), many, rules_b
    )


@requires_gpu
def test_gpu_rule_buffers_replace_pending_and_empty_batch():
    rules_a = parse_rules_text(RULES_A)
    rules_b = parse_rules_text(RULES_B)
    frames = _fixture_frames()
    buffers = GpuRuleBuffers(rules_a)

    buffers.stage(rules_b, source="b.yaml")
    buffers.stage(rules_a, source="a2.yaml")
    assert buffers.discarded_pending == 1
    assert buffers.generation == 1
    _assert_matches_cpu(buffers.classify_frames(frames), frames, rules_a)

    activated = buffers.activate()
    assert activated is not None
    assert activated.source == "a2.yaml"
    assert buffers.generation == 2

    empty = buffers.classify_frames([])
    assert empty.count == 0
    assert empty.rule_names == rules_a.rule_names()
    with pytest.raises(ValueError):
        buffers.classify_frames([], threads_per_block=0)


def test_gpu_rule_buffers_require_cuda(monkeypatch):
    rules_a = parse_rules_text(RULES_A)
    monkeypatch.setattr(gpu_module, "gpu_available", lambda: False)
    with pytest.raises(GpuUnavailableError):
        GpuRuleBuffers(rules_a)
