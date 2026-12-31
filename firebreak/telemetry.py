"""Telemetry exporters for live-path metrics (Phase 5).

Phase 5 adds optional dashboards and telemetry exporters. This module turns
the ``LivePath.metrics()`` dictionary into a small, stable metric model and
renders it two ways:

- Prometheus text exposition format (``render_prometheus`` /
  ``write_prometheus``), for Prometheus or any OpenMetrics-compatible
  collector;
- a self-contained static HTML dashboard (``render_dashboard`` /
  ``write_dashboard``) with inline CSS and no external assets.

``firebreak live-apply --prometheus FILE`` and ``--dashboard FILE`` write
these exports for a replay run. Exact metric names, types, labels, and
escaping rules are in docs/telemetry.md.
"""

from __future__ import annotations

import html
import json
import math
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urlsplit

from . import __version__

COUNTER = "counter"
GAUGE = "gauge"
METRIC_KINDS = (COUNTER, GAUGE)

DEFAULT_ENGINE = "cpu-live"

METRIC_NAME_PATTERN = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")
LABEL_NAME_PATTERN = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")

# (LivePath.metrics() key, Prometheus metric name, kind, help text)
LIVE_PATH_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    (
        "batches",
        "firebreak_live_batches_total",
        COUNTER,
        "Batches processed by the live path.",
    ),
    (
        "packets",
        "firebreak_live_packets_total",
        COUNTER,
        "Frames submitted to the live path.",
    ),
    (
        "passed",
        "firebreak_live_passed_total",
        COUNTER,
        "Decisions that passed the frame.",
    ),
    (
        "dropped",
        "firebreak_live_dropped_total",
        COUNTER,
        "Decisions that dropped the frame, including fail-closed drops.",
    ),
    (
        "logged",
        "firebreak_live_logged_total",
        COUNTER,
        "Decisions with the log flag set, including fail-closed drops.",
    ),
    (
        "marked",
        "firebreak_live_marked_total",
        COUNTER,
        "Decisions with the mark flag set.",
    ),
    (
        "fault_batches",
        "firebreak_live_fault_batches_total",
        COUNTER,
        "Batches dropped because the classifier raised.",
    ),
    (
        "fault_packets",
        "firebreak_live_fault_packets_total",
        COUNTER,
        "Frames dropped because the classifier raised.",
    ),
    (
        "recovered_batches",
        "firebreak_live_recovered_batches_total",
        COUNTER,
        "Successful batches processed after the first classifier fault.",
    ),
    (
        "consecutive_faults",
        "firebreak_live_consecutive_faults",
        GAUGE,
        "Consecutive classifier faults since the last successful batch.",
    ),
    (
        "max_consecutive_faults",
        "firebreak_live_max_consecutive_faults",
        GAUGE,
        "Consecutive classifier faults that trigger quarantine (0 = disabled).",
    ),
    (
        "quarantined",
        "firebreak_live_quarantined",
        GAUGE,
        "Whether the live path is latched in fail-closed quarantine (1 = yes, 0 = no).",
    ),
    (
        "quarantine_events",
        "firebreak_live_quarantine_events_total",
        COUNTER,
        "Times the live path latched into classifier-fault quarantine.",
    ),
    (
        "quarantine_batches",
        "firebreak_live_quarantine_batches_total",
        COUNTER,
        "Batches dropped because the live path was quarantined.",
    ),
    (
        "quarantine_packets",
        "firebreak_live_quarantine_packets_total",
        COUNTER,
        "Frames dropped because the live path was quarantined.",
    ),
    (
        "quarantine_resets",
        "firebreak_live_quarantine_resets_total",
        COUNTER,
        "Times the live path quarantine latch was cleared.",
    ),
    (
        "invalid_action_packets",
        "firebreak_live_invalid_action_packets_total",
        COUNTER,
        "Fail-closed drops from unknown or missing verdict actions.",
    ),
    (
        "unparsed_frames",
        "firebreak_live_unparsed_frames_total",
        COUNTER,
        "Fail-closed drops from frames that did not parse as IPv4.",
    ),
    (
        "missing_verdict_packets",
        "firebreak_live_missing_verdict_packets_total",
        COUNTER,
        "Fail-closed drops from frames with no verdict.",
    ),
    (
        "mismatched_verdict_packets",
        "firebreak_live_mismatched_verdict_packets_total",
        COUNTER,
        "Fail-closed drops from verdicts whose index did not match the frame.",
    ),
    (
        "extra_verdicts",
        "firebreak_live_extra_verdicts_total",
        COUNTER,
        "Verdicts beyond the frame count (counted and ignored).",
    ),
    (
        "backpressure_events",
        "firebreak_live_backpressure_events_total",
        COUNTER,
        "Submit calls rejected because the queue was full.",
    ),
    (
        "pending_batches",
        "firebreak_live_pending_batches",
        GAUGE,
        "Batches currently queued in the live path.",
    ),
    (
        "max_inflight_batches",
        "firebreak_live_max_inflight_batches",
        GAUGE,
        "Maximum queued batches before backpressure.",
    ),
    (
        "policy_generation",
        "firebreak_live_policy_generation",
        GAUGE,
        "Active rule policy generation (0 = not reported).",
    ),
    (
        "policy_reloads",
        "firebreak_live_policy_reloads_total",
        COUNTER,
        "Rule policy activations performed through the live path.",
    ),
    (
        "policy_rollbacks",
        "firebreak_live_policy_rollbacks_total",
        COUNTER,
        "Rule policy rollbacks to the previous generation.",
    ),
    (
        "staged_policy",
        "firebreak_live_staged_policy",
        GAUGE,
        "Whether a staged rule policy is waiting for activation (1 = yes, 0 = no).",
    ),
)

LIVE_PATH_METRIC_KEYS = tuple(spec[0] for spec in LIVE_PATH_METRIC_SPECS)

BUILD_INFO_NAME = "firebreak_build_info"
GPU_INFO_NAME = "firebreak_live_gpu_info"


@dataclass(frozen=True)
class Metric:
    """One exporter metric sample.

    ``labels`` is an ordered tuple of ``(name, value)`` pairs so rendered
    output is deterministic. ``kind`` is ``counter`` or ``gauge``.
    """

    name: str
    value: int | float
    kind: str
    help_text: str
    labels: tuple[tuple[str, str], ...] = ()

    def label_dict(self) -> dict[str, str]:
        return {key: value for key, value in self.labels}


def format_metric_value(value: int | float) -> str:
    """Format a metric value for the Prometheus text exposition format."""
    if isinstance(value, bool):
        raise ValueError("boolean metric values are not supported")
    if isinstance(value, int):
        return str(value)
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"metric value must be finite, got {value!r}")
    if number.is_integer():
        return str(int(number))
    return repr(number)


def escape_label_value(value: str) -> str:
    """Escape a label value per the Prometheus exposition format."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace('"', '\\"')
    )


def escape_help_text(text: str) -> str:
    """Escape HELP text per the Prometheus exposition format."""
    return str(text).replace("\\", "\\\\").replace("\n", "\\n")


def _validate_metric(metric: Metric) -> None:
    if not METRIC_NAME_PATTERN.match(metric.name):
        raise ValueError(f"invalid metric name {metric.name!r}")
    if metric.kind not in METRIC_KINDS:
        raise ValueError(
            f"unknown metric kind {metric.kind!r} for {metric.name!r}; "
            f"expected one of {', '.join(METRIC_KINDS)}"
        )
    seen: set[str] = set()
    for key, _ in metric.labels:
        if not LABEL_NAME_PATTERN.match(key):
            raise ValueError(
                f"invalid label name {key!r} on metric {metric.name!r}"
            )
        if key in seen:
            raise ValueError(
                f"duplicate label {key!r} on metric {metric.name!r}"
            )
        seen.add(key)
    format_metric_value(metric.value)


def live_path_metrics(
    metrics: Mapping[str, Any],
    *,
    engine: str = DEFAULT_ENGINE,
    gpu: str | None = None,
    version: str | None = None,
) -> list[Metric]:
    """Build labeled exporter metrics from a ``LivePath.metrics()`` mapping.

    Every live-path sample carries an ``engine`` label (``cpu-live`` or
    ``gpu-live``). A ``firebreak_build_info{version=...}`` gauge is always
    included, and a ``firebreak_live_gpu_info{engine=...,gpu=...}`` gauge is
    added when ``gpu`` names the device. The per-fault and per-reload record
    lists are not numeric metrics and are not exported; ``fault_batches``,
    ``fault_packets``, and the policy metrics carry the counts.
    """
    missing = [key for key in LIVE_PATH_METRIC_KEYS if key not in metrics]
    if missing:
        raise ValueError("missing live-path metrics: " + ", ".join(missing))
    labels = (("engine", engine),)
    samples = [
        Metric(
            name=name,
            value=metrics[key],
            kind=kind,
            help_text=help_text,
            labels=labels,
        )
        for key, name, kind, help_text in LIVE_PATH_METRIC_SPECS
    ]
    samples.append(
        Metric(
            name=BUILD_INFO_NAME,
            value=1,
            kind=GAUGE,
            help_text="Firebreak build information.",
            labels=(("version", version or __version__),),
        )
    )
    if gpu:
        samples.append(
            Metric(
                name=GPU_INFO_NAME,
                value=1,
                kind=GAUGE,
                help_text="GPU device backing the live path.",
                labels=(("engine", engine), ("gpu", gpu)),
            )
        )
    return samples


# Stage metric families -----------------------------------------------------
#
# The flow table, NAT, signature, and stream stages publish flat summary
# dictionaries. Each spec below maps a summary key (dotted keys read nested
# mappings) to a Prometheus family, mirroring LIVE_PATH_METRIC_SPECS:
# counters end in _total and every sample carries an engine label.

DEFAULT_FLOW_TABLE_ENGINE = "cpu-flow-table"
DEFAULT_NAT_ENGINE = "cpu-nat"
DEFAULT_SIGNATURE_ENGINE = "cpu-signatures"
DEFAULT_STREAM_ENGINE = "cpu-stream-signatures"

FLOW_TABLE_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    (
        "packets",
        "firebreak_flow_packets_total",
        COUNTER,
        "Packets processed by the flow table.",
    ),
    (
        "unparsed",
        "firebreak_flow_unparsed_total",
        COUNTER,
        "Packets the flow table could not parse.",
    ),
    (
        "flows_created",
        "firebreak_flow_created_total",
        COUNTER,
        "Flows created by the flow table.",
    ),
    (
        "flows_expired",
        "firebreak_flow_expired_total",
        COUNTER,
        "Flows expired by idle timeout.",
    ),
    (
        "flows_closed",
        "firebreak_flow_closed_total",
        COUNTER,
        "Flows closed by TCP teardown.",
    ),
    (
        "flows_active",
        "firebreak_flow_active",
        GAUGE,
        "Flows currently active in the flow table.",
    ),
)

FLOW_STATE_METRIC_NAME = "firebreak_flow_state_active"
FLOW_STATE_HELP_TEXT = "Active flows in each flow state."

NAT_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    (
        "packets",
        "firebreak_nat_packets_total",
        COUNTER,
        "Packets processed by the NAT stage.",
    ),
    (
        "unparsed",
        "firebreak_nat_unparsed_total",
        COUNTER,
        "Packets the NAT stage could not parse.",
    ),
    (
        "translated",
        "firebreak_nat_translated_total",
        COUNTER,
        "Packets translated by the NAT stage.",
    ),
    (
        "forward",
        "firebreak_nat_forward_total",
        COUNTER,
        "Forward packets translated by the NAT stage.",
    ),
    (
        "reverse",
        "firebreak_nat_reverse_total",
        COUNTER,
        "Return packets reverse-translated by the NAT stage.",
    ),
    (
        "passthrough",
        "firebreak_nat_passthrough_total",
        COUNTER,
        "Packets left unchanged because no NAT rule matched.",
    ),
    (
        "exhausted",
        "firebreak_nat_exhausted_total",
        COUNTER,
        "Packets left unchanged because no mapping could be allocated.",
    ),
    (
        "mappings_created",
        "firebreak_nat_mappings_created_total",
        COUNTER,
        "NAT mappings created.",
    ),
    (
        "mappings_active",
        "firebreak_nat_mappings_active",
        GAUGE,
        "NAT mappings currently active.",
    ),
    (
        "mappings_expired",
        "firebreak_nat_mappings_expired_total",
        COUNTER,
        "NAT mappings expired by idle timeout.",
    ),
)

NAT_RULE_METRIC_NAME = "firebreak_nat_rule_translations_total"
NAT_RULE_HELP_TEXT = "Translations performed by each NAT rule."

SIGNATURE_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    (
        "packets",
        "firebreak_ids_packets_total",
        COUNTER,
        "Packets scanned for payload signatures.",
    ),
    (
        "unparsed",
        "firebreak_ids_unparsed_total",
        COUNTER,
        "Packets the signature scanner could not parse.",
    ),
    (
        "packets_with_matches",
        "firebreak_ids_packets_with_matches_total",
        COUNTER,
        "Packets with at least one signature match.",
    ),
    (
        "total_matches",
        "firebreak_ids_matches_total",
        COUNTER,
        "Signature matches across all packets.",
    ),
)

SIGNATURE_MATCH_METRIC_NAME = "firebreak_ids_signature_matches_total"
SIGNATURE_MATCH_HELP_TEXT = "Matches reported for each signature."
SIGNATURE_ALERT_METRIC_NAME = "firebreak_ids_alerts_total"
SIGNATURE_ALERT_HELP_TEXT = "Alert records emitted per severity."

STREAM_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    (
        "packets",
        "firebreak_stream_packets_total",
        COUNTER,
        "Packets submitted to the stream scanner.",
    ),
    (
        "unparsed",
        "firebreak_stream_unparsed_total",
        COUNTER,
        "Packets the stream scanner could not parse.",
    ),
    (
        "ignored",
        "firebreak_stream_ignored_total",
        COUNTER,
        "Packets ignored by stream reassembly.",
    ),
    (
        "tracked_packets",
        "firebreak_stream_tracked_packets_total",
        COUNTER,
        "TCP packets tracked by stream reassembly.",
    ),
    (
        "streams",
        "firebreak_stream_streams",
        GAUGE,
        "TCP streams tracked by reassembly.",
    ),
    (
        "streams_with_matches",
        "firebreak_stream_streams_with_matches",
        GAUGE,
        "Streams with at least one signature match.",
    ),
    (
        "total_matches",
        "firebreak_stream_matches_total",
        COUNTER,
        "Signature matches across all streams.",
    ),
    (
        "reassembly.payload_packets",
        "firebreak_stream_payload_packets_total",
        COUNTER,
        "Packets that delivered stream payload.",
    ),
    (
        "reassembly.out_of_order_segments",
        "firebreak_stream_out_of_order_segments_total",
        COUNTER,
        "Out-of-order TCP segments buffered.",
    ),
    (
        "reassembly.retransmitted_segments",
        "firebreak_stream_retransmitted_segments_total",
        COUNTER,
        "Retransmitted TCP segments merged.",
    ),
    (
        "reassembly.overlap_bytes",
        "firebreak_stream_overlap_bytes_total",
        COUNTER,
        "Overlapping stream bytes dropped.",
    ),
    (
        "reassembly.duplicate_bytes",
        "firebreak_stream_duplicate_bytes_total",
        COUNTER,
        "Duplicate stream bytes dropped.",
    ),
    (
        "reassembly.reassembled_bytes",
        "firebreak_stream_reassembled_bytes_total",
        COUNTER,
        "Contiguous stream bytes reassembled.",
    ),
    (
        "reassembly.buffered_bytes",
        "firebreak_stream_buffered_bytes",
        GAUGE,
        "Stream bytes waiting in the reassembly buffer.",
    ),
    (
        "reassembly.buffered_segments",
        "firebreak_stream_buffered_segments",
        GAUGE,
        "Segments waiting in the reassembly buffer.",
    ),
    (
        "reassembly.streams_with_gaps",
        "firebreak_stream_streams_with_gaps",
        GAUGE,
        "Streams with an unresolved sequence gap.",
    ),
)

STREAM_MATCH_METRIC_NAME = "firebreak_stream_signature_matches_total"
STREAM_ALERT_METRIC_NAME = "firebreak_stream_alerts_total"

_MISSING = object()


def _lookup_summary(summary: Mapping[str, Any], key: str) -> Any:
    current: Any = summary
    for part in key.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return _MISSING
        current = current[part]
    return current


def _require_summary_keys(
    source: str, summary: Mapping[str, Any], keys: Iterable[str]
) -> None:
    missing = [key for key in keys if _lookup_summary(summary, key) is _MISSING]
    if missing:
        raise ValueError(f"missing {source} metrics: " + ", ".join(missing))


def _check_number(source: str, key: str, value: Any) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"{source} metric {key!r} must be a number, got {value!r}"
        )
    return value


def _summary_samples(
    summary: Mapping[str, Any],
    specs: tuple[tuple[str, str, str, str], ...],
    labels: tuple[tuple[str, str], ...],
    source: str,
) -> list[Metric]:
    samples = []
    for key, name, kind, help_text in specs:
        value = _check_number(source, key, _lookup_summary(summary, key))
        samples.append(
            Metric(
                name=name,
                value=value,
                kind=kind,
                help_text=help_text,
                labels=labels,
            )
        )
    return samples


def _build_info_sample(version: str | None = None) -> Metric:
    return Metric(
        name=BUILD_INFO_NAME,
        value=1,
        kind=GAUGE,
        help_text="Firebreak build information.",
        labels=(("version", version or __version__),),
    )


def flow_table_metrics(
    summary: Mapping[str, Any],
    *,
    engine: str = DEFAULT_FLOW_TABLE_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from a ``FlowTable.summary()`` mapping.

    Every sample carries an ``engine`` label; each state in
    ``summary["active_states"]`` becomes a
    ``firebreak_flow_state_active{engine=...,state=...}`` gauge. Pass
    ``include_build_info=False`` when combining families into one scrape.
    """
    keys = tuple(spec[0] for spec in FLOW_TABLE_METRIC_SPECS) + (
        "active_states",
    )
    _require_summary_keys("flow-table", summary, keys)
    labels = (("engine", engine),)
    samples = _summary_samples(summary, FLOW_TABLE_METRIC_SPECS, labels, "flow-table")
    states = summary["active_states"]
    if not isinstance(states, Mapping):
        raise ValueError(
            "flow-table active_states must be a mapping of state counts"
        )
    for state, count in states.items():
        value = _check_number(
            "flow-table", f"active_states[{state!r}]", count
        )
        samples.append(
            Metric(
                name=FLOW_STATE_METRIC_NAME,
                value=value,
                kind=GAUGE,
                help_text=FLOW_STATE_HELP_TEXT,
                labels=labels + (("state", str(state)),),
            )
        )
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


def nat_metrics(
    summary: Mapping[str, Any],
    *,
    engine: str = DEFAULT_NAT_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from a ``NatTable.summary()`` mapping.

    Counter and gauge families cover packets, translations, and mappings;
    each entry in ``summary["rules"]`` becomes a
    ``firebreak_nat_rule_translations_total{engine=...,rule=...,action=...}``
    sample. Pass ``include_build_info=False`` when combining families.
    """
    keys = tuple(spec[0] for spec in NAT_METRIC_SPECS) + ("rules",)
    _require_summary_keys("NAT", summary, keys)
    labels = (("engine", engine),)
    samples = _summary_samples(summary, NAT_METRIC_SPECS, labels, "NAT")
    rules = summary["rules"]
    if isinstance(rules, (str, bytes)) or not isinstance(rules, Iterable):
        raise ValueError("NAT rules summary must be a list of rule entries")
    for index, entry in enumerate(rules):
        if not isinstance(entry, Mapping):
            raise ValueError(f"NAT rule entry {index} must be a mapping")
        for field in ("name", "action", "translations"):
            if field not in entry:
                raise ValueError(f"NAT rule entry {index} is missing {field!r}")
        translations = _check_number(
            "NAT", f"rule {entry['name']!r} translations", entry["translations"]
        )
        samples.append(
            Metric(
                name=NAT_RULE_METRIC_NAME,
                value=translations,
                kind=COUNTER,
                help_text=NAT_RULE_HELP_TEXT,
                labels=labels
                + (("rule", str(entry["name"])), ("action", str(entry["action"]))),
            )
        )
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


def _signature_entry_samples(
    summary: Mapping[str, Any],
    *,
    metric_name: str,
    help_text: str,
    engine: str,
    source: str,
) -> list[Metric]:
    items = summary["signatures"]
    if isinstance(items, (str, bytes)) or not isinstance(items, Iterable):
        raise ValueError(
            f"{source} signatures summary must be a list of signature entries"
        )
    labels = (("engine", engine),)
    samples = []
    for index, entry in enumerate(items):
        if not isinstance(entry, Mapping):
            raise ValueError(f"{source} signature entry {index} must be a mapping")
        for field in ("name", "kind", "severity", "matches"):
            if field not in entry:
                raise ValueError(
                    f"{source} signature entry {index} is missing {field!r}"
                )
        matches = _check_number(
            source,
            f"signature {entry['name']!r} matches",
            entry["matches"],
        )
        samples.append(
            Metric(
                name=metric_name,
                value=matches,
                kind=COUNTER,
                help_text=help_text,
                labels=labels
                + (
                    ("signature", str(entry["name"])),
                    ("kind", str(entry["kind"])),
                    ("severity", str(entry["severity"])),
                ),
            )
        )
    return samples


def _alert_samples(
    alerts: Mapping[str, Any] | None,
    *,
    metric_name: str,
    help_text: str,
    engine: str,
    source: str,
) -> list[Metric]:
    if alerts is None:
        return []
    if not isinstance(alerts, Mapping):
        raise ValueError(f"{source} alerts summary must be a mapping")
    for field in ("alerts", "severities"):
        if field not in alerts:
            raise ValueError(f"missing {source} alerts metric {field!r}")
    severities = alerts["severities"]
    if not isinstance(severities, Mapping):
        raise ValueError(
            f"{source} alert severities must be a mapping of counts"
        )
    labels = (("engine", engine),)
    samples = []
    for level, count in severities.items():
        value = _check_number(source, f"alert severity {level!r}", count)
        samples.append(
            Metric(
                name=metric_name,
                value=value,
                kind=COUNTER,
                help_text=help_text,
                labels=labels + (("severity", str(level)),),
            )
        )
    return samples


def signature_metrics(
    summary: Mapping[str, Any],
    *,
    alerts: Mapping[str, Any] | None = None,
    engine: str = DEFAULT_SIGNATURE_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from a ``SignatureScanner.summary()`` mapping.

    Per-signature hits become
    ``firebreak_ids_signature_matches_total{engine=...,signature=...,kind=...,severity=...}``
    samples. When ``alerts`` is an ``AlertLog.summary()`` mapping, per-severity
    ``firebreak_ids_alerts_total{engine=...,severity=...}`` samples are added.
    Pass ``include_build_info=False`` when combining families into one scrape.
    """
    keys = tuple(spec[0] for spec in SIGNATURE_METRIC_SPECS) + ("signatures",)
    _require_summary_keys("signature", summary, keys)
    labels = (("engine", engine),)
    samples = _summary_samples(
        summary, SIGNATURE_METRIC_SPECS, labels, "signature"
    )
    samples.extend(
        _signature_entry_samples(
            summary,
            metric_name=SIGNATURE_MATCH_METRIC_NAME,
            help_text=SIGNATURE_MATCH_HELP_TEXT,
            engine=engine,
            source="signature",
        )
    )
    samples.extend(
        _alert_samples(
            alerts,
            metric_name=SIGNATURE_ALERT_METRIC_NAME,
            help_text=SIGNATURE_ALERT_HELP_TEXT,
            engine=engine,
            source="signature",
        )
    )
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


def stream_metrics(
    summary: Mapping[str, Any],
    *,
    alerts: Mapping[str, Any] | None = None,
    engine: str = DEFAULT_STREAM_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from a ``StreamScanner.summary()`` mapping.

    Stream, match, and nested ``reassembly`` counters and gauges all carry an
    ``engine`` label, per-stream-signature hits become
    ``firebreak_stream_signature_matches_total{engine=...,signature=...,kind=...,severity=...}``
    samples, and an ``AlertLog.summary()`` mapping adds per-severity
    ``firebreak_stream_alerts_total{engine=...,severity=...}`` samples. Pass
    ``include_build_info=False`` when combining families into one scrape.
    """
    reassembly = summary.get("reassembly")
    if reassembly is not None and not isinstance(reassembly, Mapping):
        raise ValueError("stream reassembly summary must be a mapping")
    keys = tuple(spec[0] for spec in STREAM_METRIC_SPECS) + ("signatures",)
    _require_summary_keys("stream", summary, keys)
    labels = (("engine", engine),)
    samples = _summary_samples(summary, STREAM_METRIC_SPECS, labels, "stream")
    samples.extend(
        _signature_entry_samples(
            summary,
            metric_name=STREAM_MATCH_METRIC_NAME,
            help_text=SIGNATURE_MATCH_HELP_TEXT,
            engine=engine,
            source="stream",
        )
    )
    samples.extend(
        _alert_samples(
            alerts,
            metric_name=STREAM_ALERT_METRIC_NAME,
            help_text=SIGNATURE_ALERT_HELP_TEXT,
            engine=engine,
            source="stream",
        )
    )
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


# Phase 4 pipeline metric families ------------------------------------------
#
# The bounded ingress ring, threaded producer/consumer pipeline, AF_XDP
# UMEM/ring model, and DPDK mbuf/port model publish flat counter dictionaries
# from ``metrics()``.  These specs map each key to a Prometheus family so the
# same samples flow through the Prometheus, dashboard, and OTLP writers.
# Every sample carries an ``engine`` label naming the classifier backing the
# pipeline.

DEFAULT_INGEST_ENGINE = "cpu-live"
DEFAULT_XDP_ENGINE = "cpu-live"
DEFAULT_XDP_ACTION_ENGINE = "cpu-live"
DEFAULT_DPDK_ENGINE = "cpu-live"

INGEST_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("ring_capacity", "firebreak_ingest_ring_capacity", GAUGE,
     "Configured ingress ring capacity in frames."),
    ("ring_enqueued", "firebreak_ingest_ring_enqueued_total", COUNTER,
     "Frames enqueued into the ingress ring."),
    ("ring_dequeued", "firebreak_ingest_ring_dequeued_total", COUNTER,
     "Frames dequeued from the ingress ring."),
    ("ring_occupancy", "firebreak_ingest_ring_occupancy", GAUGE,
     "Frames currently queued in the ingress ring."),
    ("ring_peak_occupancy", "firebreak_ingest_ring_peak_occupancy", GAUGE,
     "Peak frames queued in the ingress ring."),
    ("ring_full_events", "firebreak_ingest_ring_full_events_total", COUNTER,
     "Times the ingress ring was full while frames were waiting."),
    ("source_frames", "firebreak_ingest_source_frames_total", COUNTER,
     "Frames received from the ingest source."),
    ("batches_submitted", "firebreak_ingest_batches_submitted_total", COUNTER,
     "Batches submitted to the live path."),
    ("frames_submitted", "firebreak_ingest_frames_submitted_total", COUNTER,
     "Frames submitted to the live path."),
    ("live_backpressure_retries",
     "firebreak_ingest_live_backpressure_retries_total", COUNTER,
     "Batch submissions retried after live-path backpressure."),
)

THREADED_INGEST_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("producer_waits", "firebreak_ingest_producer_waits_total", COUNTER,
     "Producer waits for free ingress ring space."),
    ("consumer_waits", "firebreak_ingest_consumer_waits_total", COUNTER,
     "Consumer waits for ingress ring data."),
    ("idle_polls", "firebreak_ingest_idle_polls_total", COUNTER,
     "Consumer idle polls while the producer was running."),
    ("stopped_early", "firebreak_ingest_stopped_early", GAUGE,
     "Whether the pipeline stopped before the source was exhausted "
     "(1 = yes, 0 = no)."),
    ("remaining_ring", "firebreak_ingest_remaining_ring", GAUGE,
     "Frames left in the ingress ring when the pipeline stopped."),
)

XDP_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("xdp_chunk_size", "firebreak_xdp_chunk_size", GAUGE,
     "UMEM chunk size in bytes."),
    ("xdp_chunk_count", "firebreak_xdp_chunk_count", GAUGE,
     "UMEM chunk count."),
    ("xdp_fill_ring_size", "firebreak_xdp_fill_ring_size", GAUGE,
     "FILL ring size in descriptors."),
    ("xdp_rx_ring_size", "firebreak_xdp_rx_ring_size", GAUGE,
     "RX ring size in descriptors."),
    ("xdp_tx_ring_size", "firebreak_xdp_tx_ring_size", GAUGE,
     "TX ring size in descriptors."),
    ("xdp_completion_ring_size", "firebreak_xdp_completion_ring_size", GAUGE,
     "COMPLETION ring size in descriptors."),
    ("xdp_frames_received", "firebreak_xdp_frames_received_total", COUNTER,
     "Frames received from the AF_XDP RX ring."),
    ("xdp_frames_in_flight", "firebreak_xdp_frames_in_flight", GAUGE,
     "Frames classified but not yet enforced."),
    ("xdp_synthetic_metadata", "firebreak_xdp_synthetic_metadata_total",
     COUNTER,
     "Frames given synthetic metadata because no RX metadata matched."),
    ("xdp_umem_chunks_in_use", "firebreak_xdp_umem_chunks_in_use", GAUGE,
     "UMEM chunks currently in use."),
    ("xdp_umem_free_chunks", "firebreak_xdp_umem_free_chunks", GAUGE,
     "UMEM chunks currently free."),
    ("xdp_umem_allocated", "firebreak_xdp_umem_allocated_total", COUNTER,
     "UMEM chunks allocated."),
    ("xdp_umem_freed", "firebreak_xdp_umem_freed_total", COUNTER,
     "UMEM chunks freed."),
    ("xdp_umem_alloc_failures", "firebreak_xdp_umem_alloc_failures_total",
     COUNTER, "UMEM chunk allocation failures."),
    ("xdp_fill_posted", "firebreak_xdp_fill_posted_total", COUNTER,
     "Descriptors posted to the FILL ring."),
    ("xdp_rx_consumed", "firebreak_xdp_rx_consumed_total", COUNTER,
     "Descriptors consumed from the RX ring."),
    ("xdp_tx_submitted", "firebreak_xdp_tx_submitted_total", COUNTER,
     "Descriptors submitted to the TX ring."),
    ("xdp_completions_recycled", "firebreak_xdp_completions_recycled_total",
     COUNTER, "TX completions recycled back into the UMEM pool."),
    ("xdp_fill_reserve_failures",
     "firebreak_xdp_fill_reserve_failures_total", COUNTER,
     "FILL ring reserve failures."),
    ("xdp_rx_reserve_failures",
     "firebreak_xdp_rx_reserve_failures_total", COUNTER,
     "RX ring reserve failures."),
    ("xdp_tx_reserve_failures",
     "firebreak_xdp_tx_reserve_failures_total", COUNTER,
     "TX ring reserve failures."),
    ("xdp_completion_reserve_failures",
     "firebreak_xdp_completion_reserve_failures_total", COUNTER,
     "COMPLETION ring reserve failures."),
    ("xdp_peer_offered", "firebreak_xdp_peer_offered_total", COUNTER,
     "Frames offered to the simulated AF_XDP peer."),
    ("xdp_peer_delivered", "firebreak_xdp_peer_delivered_total", COUNTER,
     "Frames delivered into the RX ring."),
    ("xdp_peer_pending", "firebreak_xdp_peer_pending", GAUGE,
     "Frames the peer still holds."),
    ("xdp_peer_tx_consumed", "firebreak_xdp_peer_tx_consumed_total", COUNTER,
     "TX descriptors consumed by the peer."),
    ("xdp_peer_tx_bytes", "firebreak_xdp_peer_tx_bytes_total", COUNTER,
     "Bytes transmitted through the TX ring."),
    ("xdp_peer_completions_posted",
     "firebreak_xdp_peer_completions_posted_total", COUNTER,
     "TX completions posted by the peer."),
    ("xdp_peer_pending_completions",
     "firebreak_xdp_peer_pending_completions", GAUGE,
     "TX completions not yet recycled."),
    ("xdp_enforced_passed", "firebreak_xdp_enforced_passed_total", COUNTER,
     "Passed frames queued for TX reinjection."),
    ("xdp_enforced_dropped", "firebreak_xdp_enforced_dropped_total", COUNTER,
     "Dropped frames whose UMEM chunk was freed."),
    ("xdp_tx_full_drops", "firebreak_xdp_tx_full_drops_total", COUNTER,
     "Fail-closed drops caused by a full TX ring."),
    ("xdp_unmatched_decisions", "firebreak_xdp_unmatched_decisions_total",
     COUNTER, "Decisions with no in-flight frame to enforce."),
    ("xdp_logged", "firebreak_xdp_logged_total", COUNTER,
     "Enforced decisions with the log flag set."),
    ("xdp_marked", "firebreak_xdp_marked_total", COUNTER,
     "Enforced decisions with the mark flag set."),
    ("xdp_verdict_map_slots", "firebreak_xdp_verdict_map_slots", GAUGE,
     "XDP verdict map slots used by the pump kernel-shim path "
     "(0 when disabled)."),
    ("xdp_verdict_published",
     "firebreak_xdp_verdict_published_total", COUNTER,
     "Decisions published into the verdict map by the verdict sink."),
    ("xdp_verdict_map_overwrites",
     "firebreak_xdp_verdict_map_overwrites_total", COUNTER,
     "Verdict map writes that replaced an occupied slot."),
    ("xdp_verdict_invalid_decisions",
     "firebreak_xdp_verdict_invalid_decisions_total", COUNTER,
     "Decisions with an unknown enforcement action mapped fail-closed."),
    ("xdp_verdict_fail_closed_drops",
     "firebreak_xdp_verdict_fail_closed_drops_total", COUNTER,
     "Frames the verdict shim dropped fail-closed."),
    ("xdp_verdict_missing_verdicts",
     "firebreak_xdp_verdict_missing_verdicts_total", COUNTER,
     "Fail-closed drops for frames with no verdict map entry."),
    ("xdp_verdict_stale_verdicts",
     "firebreak_xdp_verdict_stale_verdicts_total", COUNTER,
     "Fail-closed drops for entries from another policy generation."),
    ("xdp_verdict_mismatched_verdicts",
     "firebreak_xdp_verdict_mismatched_verdicts_total", COUNTER,
     "Fail-closed drops for slots holding another frame's entry."),
    ("xdp_verdict_invalid_actions",
     "firebreak_xdp_verdict_invalid_actions_total", COUNTER,
     "Fail-closed drops for entries whose action is not "
     "XDP_PASS/XDP_DROP."),
)

XDP_ACTION_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("xdp_action_map_slots", "firebreak_xdp_action_map_slots", GAUGE,
     "XDP verdict map slots."),
    ("xdp_action_map_occupied", "firebreak_xdp_action_map_occupied", GAUGE,
     "XDP verdict map slots currently holding an entry."),
    ("xdp_action_map_published", "firebreak_xdp_action_map_published_total",
     COUNTER, "Live decisions published into the XDP verdict map."),
    ("xdp_action_map_overwrites",
     "firebreak_xdp_action_map_overwrites_total", COUNTER,
     "XDP verdict map writes that replaced an occupied slot."),
    ("xdp_action_invalid_decisions",
     "firebreak_xdp_action_invalid_decisions_total", COUNTER,
     "Decisions with an unknown enforcement action mapped fail-closed."),
    ("xdp_action_applied", "firebreak_xdp_action_applied_total", COUNTER,
     "Frame actions applied by the XDP action shim."),
    ("xdp_action_passed", "firebreak_xdp_action_passed_total", COUNTER,
     "Frames the XDP action shim returned XDP_PASS for."),
    ("xdp_action_dropped", "firebreak_xdp_action_dropped_total", COUNTER,
     "Frames the XDP action shim returned XDP_DROP for."),
    ("xdp_action_verdict_drops",
     "firebreak_xdp_action_verdict_drops_total", COUNTER,
     "XDP_DROP results from explicit drop verdicts."),
    ("xdp_action_fail_closed_drops",
     "firebreak_xdp_action_fail_closed_drops_total", COUNTER,
     "XDP_DROP results from fail-closed verdict checks."),
    ("xdp_action_missing_verdicts",
     "firebreak_xdp_action_missing_verdicts_total", COUNTER,
     "Fail-closed drops for frames with no verdict map entry."),
    ("xdp_action_stale_verdicts",
     "firebreak_xdp_action_stale_verdicts_total", COUNTER,
     "Fail-closed drops for entries from another policy generation."),
    ("xdp_action_mismatched_verdicts",
     "firebreak_xdp_action_mismatched_verdicts_total", COUNTER,
     "Fail-closed drops for slots holding another frame's entry."),
    ("xdp_action_invalid_actions",
     "firebreak_xdp_action_invalid_actions_total", COUNTER,
     "Fail-closed drops for entries whose action is not XDP_PASS/XDP_DROP."),
    ("xdp_action_logged", "firebreak_xdp_action_logged_total", COUNTER,
     "Applied actions with the log flag set."),
    ("xdp_action_marked", "firebreak_xdp_action_marked_total", COUNTER,
     "Applied actions with the mark flag set."),
    ("xdp_action_mark_ignored",
     "firebreak_xdp_action_mark_ignored_total", COUNTER,
     "Drop verdicts whose mark flag was ignored."),
)

XDP_ADAPTER_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("pump.chunk_size", "firebreak_xdp_adapter_chunk_size", GAUGE,
     "UMEM chunk size in bytes."),
    ("pump.chunk_count", "firebreak_xdp_adapter_chunk_count", GAUGE,
     "UMEM chunk count."),
    ("pump.free_chunks", "firebreak_xdp_adapter_umem_free_chunks", GAUGE,
     "UMEM chunks currently free."),
    ("pump.owned_chunks", "firebreak_xdp_adapter_umem_owned_chunks", GAUGE,
     "UMEM chunks currently owned by the pump."),
    ("source.receives", "firebreak_xdp_adapter_source_receives_total",
     COUNTER, "Adapter receives."),
    ("source.frames_received",
     "firebreak_xdp_adapter_frames_received_total", COUNTER,
     "Frames received from the AF_XDP pump source."),
    ("source.segments_received",
     "firebreak_xdp_adapter_source_segments_received_total", COUNTER,
     "UMEM chunk segments received from the AF_XDP pump source."),
    ("source.segmented_frames",
     "firebreak_xdp_adapter_source_segmented_frames_total", COUNTER,
     "Frames received as multi-buffer UMEM chains."),
    ("source.empty_receives",
     "firebreak_xdp_adapter_source_empty_receives_total", COUNTER,
     "Adapter receives that returned no frames."),
    ("source.poll_ready", "firebreak_xdp_adapter_source_poll_ready_total",
     COUNTER, "Source polls that found the RX ring ready."),
    ("source.fill_posted",
     "firebreak_xdp_adapter_source_fill_posted_total", COUNTER,
     "FILL ring entries posted by the source."),
    ("source.completions_recycled",
     "firebreak_xdp_adapter_source_completions_recycled_total", COUNTER,
     "Completion entries recycled by the source."),
    ("source.in_flight", "firebreak_xdp_adapter_frames_in_flight", GAUGE,
     "Frames received by the source but not yet consumed."),
    ("source.exhausted", "firebreak_xdp_adapter_source_exhausted", GAUGE,
     "Whether the source has exhausted its idle polls (0 or 1)."),
    ("source.closed", "firebreak_xdp_adapter_source_closed", GAUGE,
     "Whether the source's socket session is closed (0 or 1)."),
    ("sink.adapter_transmitted",
     "firebreak_xdp_adapter_transmitted_total", COUNTER,
     "Frames transmitted through the AF_XDP pump sink."),
    ("sink.adapter_dropped_freed",
     "firebreak_xdp_adapter_dropped_freed_total", COUNTER,
     "Frames dropped and freed by the pump sink."),
    ("sink.adapter_tx_full_drops",
     "firebreak_xdp_adapter_tx_full_drops_total", COUNTER,
     "Frames dropped because the TX ring was full."),
    ("sink.adapter_unmatched_decisions",
     "firebreak_xdp_adapter_unmatched_decisions_total", COUNTER,
     "Decisions that did not match a queued frame."),
    ("sink.adapter_segmented_frames",
     "firebreak_xdp_adapter_segmented_frames_total", COUNTER,
     "Matched decisions whose frame spanned multiple UMEM chunks."),
    ("sink.adapter_logged", "firebreak_xdp_adapter_logged_total", COUNTER,
     "Frames transmitted with the log flag set."),
    ("sink.adapter_marked", "firebreak_xdp_adapter_marked_total", COUNTER,
     "Frames transmitted with the mark flag set."),
    ("sink.adapter_verdict_map_slots",
     "firebreak_xdp_adapter_verdict_map_slots", GAUGE,
     "Adapter verdict map slots (0 when disabled)."),
    ("sink.adapter_verdict_published",
     "firebreak_xdp_adapter_verdict_published_total", COUNTER,
     "Adapter decisions published into the verdict map."),
    ("sink.adapter_verdict_map_overwrites",
     "firebreak_xdp_adapter_verdict_map_overwrites_total", COUNTER,
     "Adapter verdict map writes that replaced an occupied slot."),
    ("sink.adapter_verdict_invalid_decisions",
     "firebreak_xdp_adapter_verdict_invalid_decisions_total", COUNTER,
     "Adapter decisions mapped fail-closed because of an unknown action."),
    ("sink.adapter_verdict_fail_closed_drops",
     "firebreak_xdp_adapter_verdict_fail_closed_drops_total", COUNTER,
     "Adapter fail-closed drops from verdict checks."),
    ("sink.adapter_verdict_missing_verdicts",
     "firebreak_xdp_adapter_verdict_missing_verdicts_total", COUNTER,
     "Adapter fail-closed drops for frames with no verdict map entry."),
    ("sink.adapter_verdict_stale_verdicts",
     "firebreak_xdp_adapter_verdict_stale_verdicts_total", COUNTER,
     "Adapter fail-closed drops for entries from another generation."),
    ("sink.adapter_verdict_mismatched_verdicts",
     "firebreak_xdp_adapter_verdict_mismatched_verdicts_total", COUNTER,
     "Adapter fail-closed drops for mismatched verdict map entries."),
    ("sink.adapter_verdict_invalid_actions",
     "firebreak_xdp_adapter_verdict_invalid_actions_total", COUNTER,
     "Adapter fail-closed drops for invalid verdict map actions."),
    ("pump.fill_posted",
     "firebreak_xdp_adapter_pump_fill_posted_total", COUNTER,
     "FILL ring entries posted by the pump."),
    ("pump.rx_consumed",
     "firebreak_xdp_adapter_pump_rx_consumed_total", COUNTER,
     "RX ring descriptors consumed by the pump."),
    ("pump.rx_frames",
     "firebreak_xdp_adapter_pump_rx_frames_total", COUNTER,
     "RX frames assembled by the pump."),
    ("pump.rx_segmented_frames",
     "firebreak_xdp_adapter_pump_rx_segmented_frames_total", COUNTER,
     "RX frames assembled from multiple UMEM chunks."),
    ("pump.rx_bytes", "firebreak_xdp_adapter_pump_rx_bytes_total",
     COUNTER, "Frame bytes consumed from the RX ring."),
    ("pump.tx_submitted",
     "firebreak_xdp_adapter_pump_tx_submitted_total", COUNTER,
     "TX descriptors submitted by the pump."),
    ("pump.tx_frames",
     "firebreak_xdp_adapter_pump_tx_frames_total", COUNTER,
     "TX frames submitted by the pump."),
    ("pump.tx_segmented_frames",
     "firebreak_xdp_adapter_pump_tx_segmented_frames_total", COUNTER,
     "TX frames submitted across multiple UMEM chunks."),
    ("pump.tx_bytes", "firebreak_xdp_adapter_pump_tx_bytes_total",
     COUNTER, "Frame bytes submitted to the TX ring."),
    ("pump.completions_recycled",
     "firebreak_xdp_adapter_pump_completions_recycled_total", COUNTER,
     "Completion descriptors recycled by the pump."),
    ("pump.chunks_freed",
     "firebreak_xdp_adapter_pump_chunks_freed_total", COUNTER,
     "UMEM chunks freed by the pump."),
    ("pump.alloc_failures",
     "firebreak_xdp_adapter_pump_alloc_failures_total", COUNTER,
     "Frames dropped by the pump because no UMEM chunk was free."),
    ("pump.kicks", "firebreak_xdp_adapter_pump_kicks_total", COUNTER,
     "Socket kicks issued by the pump."),
    ("pump.polls", "firebreak_xdp_adapter_pump_polls_total", COUNTER,
     "Socket polls issued by the pump."),
    ("pump.timed_out_polls",
     "firebreak_xdp_adapter_pump_timed_out_polls_total", COUNTER,
     "Pump polls that timed out."),
    ("pump.poll_ready",
     "firebreak_xdp_adapter_pump_poll_ready_total", COUNTER,
     "Pump polls that found the RX ring ready."),
    ("kernel.frames_queued",
     "firebreak_xdp_adapter_kernel_frames_queued_total", COUNTER,
     "Frames queued into the simulated kernel RX ring."),
    ("kernel.frames_pending",
     "firebreak_xdp_adapter_kernel_frames_pending", GAUGE,
     "Frames still pending in the simulated kernel."),
    ("kernel.delivered",
     "firebreak_xdp_adapter_kernel_delivered_total", COUNTER,
     "Frames delivered by the simulated kernel."),
    ("kernel.rx_segments_delivered",
     "firebreak_xdp_adapter_kernel_rx_segments_delivered_total", COUNTER,
     "RX descriptors delivered by the simulated kernel."),
    ("kernel.segmented_frames",
     "firebreak_xdp_adapter_kernel_segmented_frames_total", COUNTER,
     "Frames delivered by the simulated kernel as multi-buffer chains."),
    ("kernel.tx_consumed",
     "firebreak_xdp_adapter_kernel_tx_consumed_total", COUNTER,
     "TX descriptors consumed by the simulated kernel."),
    ("kernel.tx_segmented_frames",
     "firebreak_xdp_adapter_kernel_tx_segmented_frames_total", COUNTER,
     "TX frames reassembled by the simulated kernel from multi-buffer chains."),
    ("kernel.completions_posted",
     "firebreak_xdp_adapter_kernel_completions_posted_total", COUNTER,
     "Completion descriptors posted by the simulated kernel."),
    ("kernel.captured_tx_frames",
     "firebreak_xdp_adapter_kernel_captured_tx_frames", GAUGE,
     "Frames captured from the TX ring by the simulated kernel."),
    ("kernel.captured_tx_bytes",
     "firebreak_xdp_adapter_kernel_captured_tx_bytes", GAUGE,
     "Bytes captured from the TX ring by the simulated kernel."),
    ("kernel.kicks", "firebreak_xdp_adapter_kernel_kicks_total", COUNTER,
     "Socket kicks seen by the simulated kernel."),
    ("kernel.polls", "firebreak_xdp_adapter_kernel_polls_total", COUNTER,
     "Socket polls seen by the simulated kernel."),
    ("kernel.poll_timeouts",
     "firebreak_xdp_adapter_kernel_poll_timeouts_total", COUNTER,
     "Poll timeouts recorded by the simulated kernel."),
    ("kernel.closed", "firebreak_xdp_adapter_kernel_closed", GAUGE,
     "Whether the simulated kernel socket is closed (0 or 1)."),
)

_XDP_ADAPTER_BOOL_KEYS = frozenset(
    {"source.exhausted", "source.closed", "kernel.closed"}
)

DPDK_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("dpdk_mbuf_size", "firebreak_dpdk_mbuf_size", GAUGE,
     "Mbuf data size in bytes."),
    ("dpdk_mbuf_segments", "firebreak_dpdk_mbuf_segments", GAUGE,
     "Maximum mbuf segments chained per frame."),
    ("dpdk_pool_size", "firebreak_dpdk_pool_size", GAUGE,
     "Mbuf pool size."),
    ("dpdk_rx_desc_size", "firebreak_dpdk_rx_desc_size", GAUGE,
     "RX descriptor ring size."),
    ("dpdk_tx_desc_size", "firebreak_dpdk_tx_desc_size", GAUGE,
     "TX descriptor ring size."),
    ("dpdk_frames_received", "firebreak_dpdk_frames_received_total", COUNTER,
     "Frames received from the DPDK RX burst port."),
    ("dpdk_segmented_frames",
     "firebreak_dpdk_segmented_frames_total", COUNTER,
     "Frames delivered as multi-segment mbuf chains."),
    ("dpdk_frames_in_flight", "firebreak_dpdk_frames_in_flight", GAUGE,
     "Frames classified but not yet enforced."),
    ("dpdk_synthetic_metadata", "firebreak_dpdk_synthetic_metadata_total",
     COUNTER,
     "Frames given synthetic metadata because no RX metadata matched."),
    ("dpdk_mbufs_in_use", "firebreak_dpdk_mbufs_in_use", GAUGE,
     "Mbufs currently in use."),
    ("dpdk_mbufs_free", "firebreak_dpdk_mbufs_free", GAUGE,
     "Mbufs currently free."),
    ("dpdk_mbufs_allocated", "firebreak_dpdk_mbufs_allocated_total", COUNTER,
     "Mbufs allocated."),
    ("dpdk_mbufs_freed", "firebreak_dpdk_mbufs_freed_total", COUNTER,
     "Mbufs freed."),
    ("dpdk_mbuf_alloc_failures",
     "firebreak_dpdk_mbuf_alloc_failures_total", COUNTER,
     "Mbuf allocation failures."),
    ("dpdk_rx_refilled", "firebreak_dpdk_rx_refilled_total", COUNTER,
     "RX descriptors refilled from the mbuf pool."),
    ("dpdk_rx_consumed", "firebreak_dpdk_rx_consumed_total", COUNTER,
     "RX descriptors consumed from the burst port."),
    ("dpdk_tx_enqueued", "firebreak_dpdk_tx_enqueued_total", COUNTER,
     "TX descriptors enqueued."),
    ("dpdk_tx_dequeued", "firebreak_dpdk_tx_dequeued_total", COUNTER,
     "TX descriptors dequeued."),
    ("dpdk_tx_short_bursts", "firebreak_dpdk_tx_short_bursts_total", COUNTER,
     "Partial TX bursts accepted by the TX ring."),
    ("dpdk_tx_full_events", "firebreak_dpdk_tx_full_events_total", COUNTER,
     "TX enqueue attempts that found the ring full."),
    ("dpdk_refill_shortfalls", "firebreak_dpdk_refill_shortfalls_total",
     COUNTER, "RX refills limited by free mbufs."),
    ("dpdk_rx_burst_packets", "firebreak_dpdk_rx_burst_packets_total",
     COUNTER, "Packets returned by RX bursts."),
    ("dpdk_tx_burst_packets", "firebreak_dpdk_tx_burst_packets_total",
     COUNTER, "Packets accepted by TX bursts."),
    ("dpdk_peer_offered", "firebreak_dpdk_peer_offered_total", COUNTER,
     "Frames offered to the simulated DPDK peer."),
    ("dpdk_peer_delivered", "firebreak_dpdk_peer_delivered_total", COUNTER,
     "Frames delivered into the RX ring."),
    ("dpdk_peer_pending", "firebreak_dpdk_peer_pending", GAUGE,
     "Frames the peer still holds."),
    ("dpdk_peer_tx_consumed", "firebreak_dpdk_peer_tx_consumed_total",
     COUNTER, "TX descriptors consumed by the peer."),
    ("dpdk_peer_tx_bytes", "firebreak_dpdk_peer_tx_bytes_total", COUNTER,
     "Bytes transmitted through the TX port."),
    ("dpdk_peer_rx_missed", "firebreak_dpdk_peer_rx_missed_total", COUNTER,
     "RX descriptors missed because the RX ring was empty."),
    ("dpdk_peer_rx_nombuf", "firebreak_dpdk_peer_rx_nombuf_total", COUNTER,
     "RX delivery stalls caused by an empty mbuf pool."),
    ("dpdk_enforced_passed", "firebreak_dpdk_enforced_passed_total", COUNTER,
     "Passed frames queued for TX."),
    ("dpdk_enforced_dropped", "firebreak_dpdk_enforced_dropped_total",
     COUNTER, "Dropped frames whose mbuf was freed."),
    ("dpdk_tx_full_drops", "firebreak_dpdk_tx_full_drops_total", COUNTER,
     "Fail-closed drops caused by a full TX ring."),
    ("dpdk_tx_headroom_drains",
     "firebreak_dpdk_tx_headroom_drains_total", COUNTER,
     "Passed frames that drained TX headroom before enqueueing."),
    ("dpdk_unmatched_decisions",
     "firebreak_dpdk_unmatched_decisions_total", COUNTER,
     "Decisions with no in-flight frame to enforce."),
    ("dpdk_logged", "firebreak_dpdk_logged_total", COUNTER,
     "Enforced decisions with the log flag set."),
    ("dpdk_marked", "firebreak_dpdk_marked_total", COUNTER,
     "Enforced decisions with the mark flag set."),
    ("dpdk_verdict_map_slots", "firebreak_dpdk_verdict_map_slots", GAUGE,
     "DPDK verdict map slots used by the pump kernel-shim path "
     "(0 when disabled)."),
    ("dpdk_verdict_published",
     "firebreak_dpdk_verdict_published_total", COUNTER,
     "Decisions published into the verdict map by the verdict sink."),
    ("dpdk_verdict_map_overwrites",
     "firebreak_dpdk_verdict_map_overwrites_total", COUNTER,
     "Verdict map writes that replaced an occupied slot."),
    ("dpdk_verdict_invalid_decisions",
     "firebreak_dpdk_verdict_invalid_decisions_total", COUNTER,
     "Decisions with an unknown enforcement action mapped fail-closed."),
    ("dpdk_verdict_fail_closed_drops",
     "firebreak_dpdk_verdict_fail_closed_drops_total", COUNTER,
     "Frames the verdict shim dropped fail-closed."),
    ("dpdk_verdict_missing_verdicts",
     "firebreak_dpdk_verdict_missing_verdicts_total", COUNTER,
     "Fail-closed drops for frames with no verdict map entry."),
    ("dpdk_verdict_stale_verdicts",
     "firebreak_dpdk_verdict_stale_verdicts_total", COUNTER,
     "Fail-closed drops for entries from another policy generation."),
    ("dpdk_verdict_mismatched_verdicts",
     "firebreak_dpdk_verdict_mismatched_verdicts_total", COUNTER,
     "Fail-closed drops for slots holding another frame's entry."),
    ("dpdk_verdict_invalid_actions",
     "firebreak_dpdk_verdict_invalid_actions_total", COUNTER,
     "Fail-closed drops for entries whose action is not "
     "XDP_PASS/XDP_DROP."),
)

DPDK_QUEUE_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("dpdk_mq_mbuf_size", "firebreak_dpdk_mq_mbuf_size", GAUGE,
     "Mbuf data size in bytes."),
    ("dpdk_mq_mbuf_segments", "firebreak_dpdk_mq_mbuf_segments", GAUGE,
     "Maximum mbuf segments chained per frame."),
    ("dpdk_mq_pool_size", "firebreak_dpdk_mq_pool_size", GAUGE,
     "Shared mbuf pool size."),
    ("dpdk_mq_rx_queues", "firebreak_dpdk_mq_rx_queues", GAUGE,
     "RX queues on the multi-queue port."),
    ("dpdk_mq_tx_queues", "firebreak_dpdk_mq_tx_queues", GAUGE,
     "TX queues on the multi-queue port."),
    ("dpdk_mq_rx_desc_size", "firebreak_dpdk_mq_rx_desc_size", GAUGE,
     "RX descriptor ring size per queue."),
    ("dpdk_mq_tx_desc_size", "firebreak_dpdk_mq_tx_desc_size", GAUGE,
     "TX descriptor ring size per queue."),
    ("dpdk_mq_reta_size", "firebreak_dpdk_mq_reta_size", GAUGE,
     "RSS redirection table (RETA) entries."),
    ("dpdk_mq_rss_steered", "firebreak_dpdk_mq_rss_steered_total", COUNTER,
     "Frames steered to an RX queue by RSS."),
    ("dpdk_mq_rss_fallbacks", "firebreak_dpdk_mq_rss_fallbacks_total", COUNTER,
     "Non-IPv4 or unparsed frames falling back to RX queue 0."),
    ("dpdk_mq_peer_offered", "firebreak_dpdk_mq_peer_offered_total", COUNTER,
     "Frames offered to the simulated multi-queue peer."),
    ("dpdk_mq_peer_delivered", "firebreak_dpdk_mq_peer_delivered_total",
     COUNTER, "Frames delivered into per-queue RX rings."),
    ("dpdk_mq_segmented_frames",
     "firebreak_dpdk_mq_segmented_frames_total", COUNTER,
     "Frames delivered as multi-segment mbuf chains."),
    ("dpdk_mq_peer_pending", "firebreak_dpdk_mq_peer_pending", GAUGE,
     "Frames the peer still holds."),
    ("dpdk_mq_peer_tx_consumed", "firebreak_dpdk_mq_peer_tx_consumed_total",
     COUNTER, "TX descriptors consumed by the peer."),
    ("dpdk_mq_peer_tx_bytes", "firebreak_dpdk_mq_peer_tx_bytes_total",
     COUNTER, "Bytes transmitted through the multi-queue TX port."),
    ("dpdk_mq_peer_rx_missed", "firebreak_dpdk_mq_peer_rx_missed_total",
     COUNTER, "RX delivery stalls caused by full RX rings."),
    ("dpdk_mq_peer_rx_nombuf", "firebreak_dpdk_mq_peer_rx_nombuf_total",
     COUNTER, "RX delivery stalls caused by an empty shared mbuf pool."),
    ("dpdk_mq_frames_received", "firebreak_dpdk_mq_frames_received_total",
     COUNTER, "Frames received from the multi-queue RX bursts."),
    ("dpdk_mq_frames_in_flight", "firebreak_dpdk_mq_frames_in_flight", GAUGE,
     "Frames classified but not yet enforced."),
    ("dpdk_mq_synthetic_metadata",
     "firebreak_dpdk_mq_synthetic_metadata_total", COUNTER,
     "Frames given synthetic metadata because no RX metadata matched."),
    ("dpdk_mq_mbufs_in_use", "firebreak_dpdk_mq_mbufs_in_use", GAUGE,
     "Mbufs currently in use."),
    ("dpdk_mq_mbufs_free", "firebreak_dpdk_mq_mbufs_free", GAUGE,
     "Mbufs currently free."),
    ("dpdk_mq_mbufs_allocated", "firebreak_dpdk_mq_mbufs_allocated_total",
     COUNTER, "Mbufs allocated from the shared pool."),
    ("dpdk_mq_mbufs_freed", "firebreak_dpdk_mq_mbufs_freed_total", COUNTER,
     "Mbufs freed back to the shared pool."),
    ("dpdk_mq_mbuf_alloc_failures",
     "firebreak_dpdk_mq_mbuf_alloc_failures_total", COUNTER,
     "Mbuf allocation failures."),
    ("dpdk_mq_rx_refilled", "firebreak_dpdk_mq_rx_refilled_total", COUNTER,
     "RX descriptors refilled from the shared mbuf pool."),
    ("dpdk_mq_rx_consumed", "firebreak_dpdk_mq_rx_consumed_total", COUNTER,
     "RX descriptors consumed from the burst port."),
    ("dpdk_mq_tx_enqueued", "firebreak_dpdk_mq_tx_enqueued_total", COUNTER,
     "TX descriptors enqueued across all TX queues."),
    ("dpdk_mq_tx_dequeued", "firebreak_dpdk_mq_tx_dequeued_total", COUNTER,
     "TX descriptors dequeued across all TX queues."),
    ("dpdk_mq_tx_short_bursts", "firebreak_dpdk_mq_tx_short_bursts_total",
     COUNTER, "Partial TX bursts accepted by TX rings."),
    ("dpdk_mq_tx_full_events", "firebreak_dpdk_mq_tx_full_events_total",
     COUNTER, "TX enqueue attempts that found the mapped ring full."),
    ("dpdk_mq_refill_shortfalls", "firebreak_dpdk_mq_refill_shortfalls_total",
     COUNTER, "RX refills limited by free mbufs."),
    ("dpdk_mq_rx_burst_packets", "firebreak_dpdk_mq_rx_burst_packets_total",
     COUNTER, "Packets returned by RX bursts."),
    ("dpdk_mq_tx_burst_packets", "firebreak_dpdk_mq_tx_burst_packets_total",
     COUNTER, "Packets accepted by TX bursts."),
    ("dpdk_mq_enforced_passed", "firebreak_dpdk_mq_enforced_passed_total",
     COUNTER, "Passed frames queued on their queue-affine TX queue."),
    ("dpdk_mq_enforced_dropped", "firebreak_dpdk_mq_enforced_dropped_total",
     COUNTER, "Dropped frames whose mbuf was freed."),
    ("dpdk_mq_tx_full_drops", "firebreak_dpdk_mq_tx_full_drops_total", COUNTER,
     "Fail-closed drops caused by a full queue-affine TX ring."),
    ("dpdk_mq_tx_headroom_drains",
     "firebreak_dpdk_mq_tx_headroom_drains_total", COUNTER,
     "Passed frames that drained TX headroom before enqueueing."),
    ("dpdk_mq_unmatched_decisions",
     "firebreak_dpdk_mq_unmatched_decisions_total", COUNTER,
     "Decisions with no in-flight frame to enforce."),
    ("dpdk_mq_logged", "firebreak_dpdk_mq_logged_total", COUNTER,
     "Enforced decisions with the log flag set."),
    ("dpdk_mq_marked", "firebreak_dpdk_mq_marked_total", COUNTER,
     "Enforced decisions with the mark flag set."),
    ("dpdk_mq_verdict_shards", "firebreak_dpdk_mq_verdict_shards", GAUGE,
     "RX-queue shards in the sharded verdict map (0 when disabled)."),
    ("dpdk_mq_verdict_slots_per_shard",
     "firebreak_dpdk_mq_verdict_slots_per_shard", GAUGE,
     "Verdict map slots per RX-queue shard (0 when disabled)."),
    ("dpdk_mq_verdict_map_slots",
     "firebreak_dpdk_mq_verdict_map_slots", GAUGE,
     "Total sharded verdict map slots across RX queues."),
    ("dpdk_mq_verdict_published",
     "firebreak_dpdk_mq_verdict_published_total", COUNTER,
     "Decisions published into their RX queue's verdict map shard."),
    ("dpdk_mq_verdict_map_overwrites",
     "firebreak_dpdk_mq_verdict_map_overwrites_total", COUNTER,
     "Shard verdict map writes that replaced an occupied slot."),
    ("dpdk_mq_verdict_invalid_decisions",
     "firebreak_dpdk_mq_verdict_invalid_decisions_total", COUNTER,
     "Decisions mapped fail-closed by the sharded verdict publisher."),
    ("dpdk_mq_verdict_fail_closed_drops",
     "firebreak_dpdk_mq_verdict_fail_closed_drops_total", COUNTER,
     "Frames the sharded verdict shim dropped fail-closed."),
    ("dpdk_mq_verdict_missing_verdicts",
     "firebreak_dpdk_mq_verdict_missing_verdicts_total", COUNTER,
     "Fail-closed drops for frames with no entry in their shard."),
    ("dpdk_mq_verdict_stale_verdicts",
     "firebreak_dpdk_mq_verdict_stale_verdicts_total", COUNTER,
     "Fail-closed drops for shard entries from another generation."),
    ("dpdk_mq_verdict_mismatched_verdicts",
     "firebreak_dpdk_mq_verdict_mismatched_verdicts_total", COUNTER,
     "Fail-closed drops for shard entries made for another frame."),
    ("dpdk_mq_verdict_invalid_actions",
     "firebreak_dpdk_mq_verdict_invalid_actions_total", COUNTER,
     "Fail-closed drops for shard entries whose action is not "
     "XDP_PASS/XDP_DROP."),
    ("dpdk_mq_verdict_missing_shards",
     "firebreak_dpdk_mq_verdict_missing_shards_total", COUNTER,
     "Fail-closed drops for an invalid or out-of-range RX queue shard."),
)


DPDK_ADAPTER_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("dpdk_adapter_batch_size", "firebreak_dpdk_adapter_batch_size", GAUGE,
     "Frames per DPDK adapter receive."),
    ("dpdk_adapter_receives", "firebreak_dpdk_adapter_receives_total",
     COUNTER, "Adapter receives from the DPDK queue source."),
    ("dpdk_adapter_frames_received",
     "firebreak_dpdk_adapter_frames_received_total", COUNTER,
     "Frames received by the DPDK adapter."),
    ("dpdk_adapter_empty_receives",
     "firebreak_dpdk_adapter_empty_receives_total", COUNTER,
     "Adapter receives that returned no frames."),
    ("dpdk_adapter_batches", "firebreak_dpdk_adapter_batches_total", COUNTER,
     "Batches submitted to the live path by the adapter."),
    ("dpdk_adapter_submit_retries",
     "firebreak_dpdk_adapter_submit_retries_total", COUNTER,
     "Live-path submits that drained and retried under backpressure."),
    ("dpdk_adapter_reloads_applied",
     "firebreak_dpdk_adapter_reloads_applied_total", COUNTER,
     "Staged rule reloads activated at adapter batch boundaries."),
    ("dpdk_adapter_decisions", "firebreak_dpdk_adapter_decisions_total",
     COUNTER, "Decisions drained to the DPDK verdict sink."),
    ("dpdk_adapter_tx_drained", "firebreak_dpdk_adapter_tx_drained_total",
     COUNTER,
     "TX descriptors drained through the simulated peer at shutdown."),
    ("dpdk_adapter_frames_in_flight",
     "firebreak_dpdk_adapter_frames_in_flight", GAUGE,
     "Frames received but not yet enforced when the adapter stopped."),
    ("dpdk_adapter_mbufs_in_use", "firebreak_dpdk_adapter_mbufs_in_use",
     GAUGE, "Mbufs still in use when the adapter stopped."),
    ("dpdk_adapter_exhausted", "firebreak_dpdk_adapter_exhausted", GAUGE,
     "Whether the source was exhausted (0 or 1)."),
    ("dpdk_adapter_stalled", "firebreak_dpdk_adapter_stalled", GAUGE,
     "Whether the adapter stopped on a stalled receive (0 or 1)."),
)

_DPDK_ADAPTER_BOOL_KEYS = frozenset(
    {"dpdk_adapter_exhausted", "dpdk_adapter_stalled"}
)


DPDK_BURST_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("dpdk_burst_port_id", "firebreak_dpdk_burst_port_id", GAUGE,
     "Ethdev port id used by the runtime burst path."),
    ("dpdk_burst_mbuf_size", "firebreak_dpdk_burst_mbuf_size", GAUGE,
     "Mbuf payload size in bytes (data room minus headroom)."),
    ("dpdk_burst_mbuf_segments", "firebreak_dpdk_burst_mbuf_segments", GAUGE,
     "Maximum mbuf segments chained per frame."),
    ("dpdk_burst_pool_size", "firebreak_dpdk_burst_pool_size", GAUGE,
     "Mbuf pool size created by the bring-up plan."),
    ("dpdk_burst_rx_queues", "firebreak_dpdk_burst_rx_queues", GAUGE,
     "RX queues on the burst port."),
    ("dpdk_burst_tx_queues", "firebreak_dpdk_burst_tx_queues", GAUGE,
     "TX queues on the burst port."),
    ("dpdk_burst_rx_desc_size", "firebreak_dpdk_burst_rx_desc_size", GAUGE,
     "RX descriptor ring size per queue."),
    ("dpdk_burst_tx_desc_size", "firebreak_dpdk_burst_tx_desc_size", GAUGE,
     "TX descriptor ring size per queue."),
    ("dpdk_burst_reta_size", "firebreak_dpdk_burst_reta_size", GAUGE,
     "RSS redirection table (RETA) entries."),
    ("dpdk_burst_rss_steered",
     "firebreak_dpdk_burst_rss_steered_total", COUNTER,
     "Frames steered to an RX queue by RSS."),
    ("dpdk_burst_rss_fallbacks",
     "firebreak_dpdk_burst_rss_fallbacks_total", COUNTER,
     "Non-IPv4 or unparsed frames falling back to RX queue 0."),
    ("dpdk_burst_peer_offered",
     "firebreak_dpdk_burst_peer_offered_total", COUNTER,
     "Frames offered into the simulated runtime RX path."),
    ("dpdk_burst_peer_delivered",
     "firebreak_dpdk_burst_peer_delivered_total", COUNTER,
     "Frames delivered into RX descriptors."),
    ("dpdk_burst_peer_pending", "firebreak_dpdk_burst_peer_pending", GAUGE,
     "Frames still waiting for delivery into RX descriptors."),
    ("dpdk_burst_peer_tx_consumed",
     "firebreak_dpdk_burst_peer_tx_consumed_total", COUNTER,
     "TX frames completed and freed by the runtime."),
    ("dpdk_burst_peer_tx_bytes",
     "firebreak_dpdk_burst_peer_tx_bytes_total", COUNTER,
     "Bytes transmitted through the runtime TX path."),
    ("dpdk_burst_peer_rx_missed",
     "firebreak_dpdk_burst_peer_rx_missed_total", COUNTER,
     "RX delivery stalls caused by full RX rings."),
    ("dpdk_burst_peer_rx_nombuf",
     "firebreak_dpdk_burst_peer_rx_nombuf_total", COUNTER,
     "RX delivery stalls caused by an empty mbuf pool."),
    ("dpdk_burst_segmented_frames",
     "firebreak_dpdk_burst_segmented_frames_total", COUNTER,
     "Frames delivered as multi-segment mbuf chains."),
    ("dpdk_burst_synthetic_metadata",
     "firebreak_dpdk_burst_synthetic_metadata_total", COUNTER,
     "RX frames given synthetic metadata (no offered frame)."),
    ("dpdk_burst_pool_in_use", "firebreak_dpdk_burst_pool_in_use", GAUGE,
     "Mbufs currently in use."),
    ("dpdk_burst_pool_free", "firebreak_dpdk_burst_pool_free", GAUGE,
     "Mbufs currently free."),
    ("dpdk_burst_pool_allocated",
     "firebreak_dpdk_burst_pool_allocated_total", COUNTER,
     "Mbufs allocated from the burst pool."),
    ("dpdk_burst_pool_freed",
     "firebreak_dpdk_burst_pool_freed_total", COUNTER,
     "Mbufs freed back to the burst pool."),
    ("dpdk_burst_pool_alloc_failures",
     "firebreak_dpdk_burst_pool_alloc_failures_total", COUNTER,
     "Mbuf allocation failures."),
    ("dpdk_burst_rx_bursts", "firebreak_dpdk_burst_rx_bursts_total",
     COUNTER, "rte_eth_rx_burst calls issued by the source."),
    ("dpdk_burst_rx_burst_packets",
     "firebreak_dpdk_burst_rx_burst_packets_total", COUNTER,
     "Packets returned by rte_eth_rx_burst calls."),
    ("dpdk_burst_rx_pending", "firebreak_dpdk_burst_rx_pending", GAUGE,
     "Frames pending or ready in the simulated RX path."),
    ("dpdk_burst_tx_bursts", "firebreak_dpdk_burst_tx_bursts_total",
     COUNTER, "rte_eth_tx_burst calls issued by the sink."),
    ("dpdk_burst_tx_burst_requests",
     "firebreak_dpdk_burst_tx_burst_requests_total", COUNTER,
     "Mbuf handles submitted to rte_eth_tx_burst."),
    ("dpdk_burst_tx_burst_accepted",
     "firebreak_dpdk_burst_tx_burst_accepted_total", COUNTER,
     "Mbuf handles accepted by rte_eth_tx_burst."),
    ("dpdk_burst_tx_short_bursts",
     "firebreak_dpdk_burst_tx_short_bursts_total", COUNTER,
     "TX bursts that accepted fewer handles than requested."),
    ("dpdk_burst_tx_full_events",
     "firebreak_dpdk_burst_tx_full_events_total", COUNTER,
     "TX bursts that accepted no handles because the ring was full."),
    ("dpdk_burst_tx_drains", "firebreak_dpdk_burst_tx_drains_total",
     COUNTER, "TX completion drains requested through the runtime."),
    ("dpdk_burst_tx_drained", "firebreak_dpdk_burst_tx_drained_total",
     COUNTER, "Completed TX frames consumed by drains."),
    ("dpdk_burst_handles_in_flight",
     "firebreak_dpdk_burst_handles_in_flight", GAUGE,
     "Runtime mbuf handles not yet transmitted or freed."),
    ("dpdk_burst_freed_handles",
     "firebreak_dpdk_burst_freed_handles_total", COUNTER,
     "Mbuf handles released with rte_pktmbuf_free."),
    ("dpdk_burst_stale_handles",
     "firebreak_dpdk_burst_stale_handles_total", COUNTER,
     "In-flight handles invalidated by stopping the port."),
    ("dpdk_burst_frames_received",
     "firebreak_dpdk_burst_frames_received_total", COUNTER,
     "Frames received by the burst source."),
    ("dpdk_burst_frames_in_flight",
     "firebreak_dpdk_burst_frames_in_flight", GAUGE,
     "Frames classified but not yet enforced."),
    ("dpdk_burst_enforced_passed",
     "firebreak_dpdk_burst_enforced_passed_total", COUNTER,
     "Passed frames accepted by rte_eth_tx_burst."),
    ("dpdk_burst_transmitted_bytes",
     "firebreak_dpdk_burst_transmitted_bytes_total", COUNTER,
     "Frame bytes accepted by rte_eth_tx_burst."),
    ("dpdk_burst_enforced_dropped",
     "firebreak_dpdk_burst_enforced_dropped_total", COUNTER,
     "Dropped frames whose handle was freed."),
    ("dpdk_burst_tx_full_drops",
     "firebreak_dpdk_burst_tx_full_drops_total", COUNTER,
     "Fail-closed drops after a TX ring stayed full after a drain."),
    ("dpdk_burst_tx_error_drops",
     "firebreak_dpdk_burst_tx_error_drops_total", COUNTER,
     "Fail-closed drops after a runtime TX error."),
    ("dpdk_burst_unmatched_decisions",
     "firebreak_dpdk_burst_unmatched_decisions_total", COUNTER,
     "Decisions with no in-flight frame to enforce."),
    ("dpdk_burst_runtime_errors",
     "firebreak_dpdk_burst_runtime_errors_total", COUNTER,
     "Runtime call failures handled fail-closed by the sink."),
    ("dpdk_burst_free_errors",
     "firebreak_dpdk_burst_free_errors_total", COUNTER,
     "rte_pktmbuf_free failures or unexpected free counts."),
    ("dpdk_burst_logged", "firebreak_dpdk_burst_logged_total", COUNTER,
     "Enforced decisions with the log flag set."),
    ("dpdk_burst_marked", "firebreak_dpdk_burst_marked_total", COUNTER,
     "Enforced decisions with the mark flag set."),
)


def ingest_metrics(
    summary: Mapping[str, Any],
    *,
    engine: str = DEFAULT_INGEST_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from an ``IngestLoop.metrics()`` mapping.

    Ring, source, and submission counters all carry an ``engine`` label. A
    ``ThreadedIngest.metrics()`` mapping (``summary["threaded"]`` is true)
    also adds the threaded producer/consumer families
    (``firebreak_ingest_producer_waits_total``, ``..._consumer_waits_total``,
    ``..._idle_polls_total``, ``..._stopped_early``, ``..._remaining_ring``).
    Pass ``include_build_info=False`` when combining families into one scrape.
    """
    keys = tuple(spec[0] for spec in INGEST_METRIC_SPECS)
    _require_summary_keys("ingest", summary, keys)
    labels = (("engine", engine),)
    samples = _summary_samples(summary, INGEST_METRIC_SPECS, labels, "ingest")
    if summary.get("threaded"):
        threaded_keys = tuple(spec[0] for spec in THREADED_INGEST_METRIC_SPECS)
        _require_summary_keys("threaded ingest", summary, threaded_keys)
        for key, name, kind, help_text in THREADED_INGEST_METRIC_SPECS:
            raw = _lookup_summary(summary, key)
            if key == "stopped_early":
                if not isinstance(raw, bool):
                    raise ValueError(
                        "threaded ingest metric 'stopped_early' must be a "
                        f"boolean, got {raw!r}"
                    )
                value: int | float = 1 if raw else 0
            else:
                value = _check_number("threaded ingest", key, raw)
            samples.append(
                Metric(
                    name=name,
                    value=value,
                    kind=kind,
                    help_text=help_text,
                    labels=labels,
                )
            )
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


def xdp_model_metrics(
    summary: Mapping[str, Any],
    *,
    engine: str = DEFAULT_XDP_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from an ``xdp_metrics()`` mapping.

    UMEM/ring configuration gauges plus the source, simulated peer, and
    fail-closed verdict sink counters all carry an ``engine`` label. Pass
    ``include_build_info=False`` when combining families into one scrape.
    """
    keys = tuple(spec[0] for spec in XDP_METRIC_SPECS)
    _require_summary_keys("AF_XDP", summary, keys)
    labels = (("engine", engine),)
    samples = _summary_samples(summary, XDP_METRIC_SPECS, labels, "AF_XDP")
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


def xdp_action_model_metrics(
    summary: Mapping[str, Any],
    *,
    engine: str = DEFAULT_XDP_ACTION_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from an ``xdp_action_metrics()`` mapping.

    Verdict map configuration gauges plus the userspace publish and
    kernel-side action shim counters all carry an ``engine`` label. Pass
    ``include_build_info=False`` when combining families into one scrape.
    """
    keys = tuple(spec[0] for spec in XDP_ACTION_METRIC_SPECS)
    _require_summary_keys("XDP action shim", summary, keys)
    labels = (("engine", engine),)
    samples = _summary_samples(
        summary, XDP_ACTION_METRIC_SPECS, labels, "XDP action shim"
    )
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


def xdp_adapter_metrics(
    source: Mapping[str, Any],
    sink: Mapping[str, Any],
    pump: Mapping[str, Any],
    kernel: Mapping[str, Any],
    *,
    engine: str = DEFAULT_XDP_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from the AF_XDP pump adapter stats.

    Takes the mappings from ``XdpPumpSource.stats()``, ``XdpPumpSink.metrics()``,
    ``XdpRingPump.stats()``, and ``SimulatedXdpKernel.to_dict()``. Configuration
    gauges plus source, sink, pump, verdict shim, and simulated-kernel counters
    all carry an ``engine`` label. Boolean source/kernel flags are exported as
    0/1 gauges. Pass ``include_build_info=False`` when combining families into
    one scrape.
    """
    sections = {
        "source": source,
        "sink": sink,
        "pump": pump,
        "kernel": kernel,
    }
    for name, section in sections.items():
        if not isinstance(section, Mapping):
            raise ValueError(
                f"xdp-adapter {name} metrics must be a mapping, "
                f"got {type(section).__name__}"
            )
    keys = tuple(spec[0] for spec in XDP_ADAPTER_METRIC_SPECS)
    _require_summary_keys("xdp-adapter", sections, keys)
    labels = (("engine", engine),)
    samples: list[Metric] = []
    for key, name, kind, help_text in XDP_ADAPTER_METRIC_SPECS:
        raw = _lookup_summary(sections, key)
        if key in _XDP_ADAPTER_BOOL_KEYS:
            if not isinstance(raw, bool):
                raise ValueError(
                    f"xdp-adapter metric {key!r} must be a boolean, "
                    f"got {raw!r}"
                )
            value: int | float = 1 if raw else 0
        else:
            value = _check_number("xdp-adapter", key, raw)
        samples.append(
            Metric(
                name=name,
                value=value,
                kind=kind,
                help_text=help_text,
                labels=labels,
            )
        )
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


def dpdk_model_metrics(
    summary: Mapping[str, Any],
    *,
    engine: str = DEFAULT_DPDK_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from a ``dpdk_metrics()`` mapping.

    Mbuf-pool/ring configuration gauges plus the source, simulated peer, and
    fail-closed verdict sink counters all carry an ``engine`` label. Pass
    ``include_build_info=False`` when combining families into one scrape.
    """
    keys = tuple(spec[0] for spec in DPDK_METRIC_SPECS)
    _require_summary_keys("DPDK", summary, keys)
    labels = (("engine", engine),)
    samples = _summary_samples(summary, DPDK_METRIC_SPECS, labels, "DPDK")
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


def dpdk_queue_model_metrics(
    summary: Mapping[str, Any],
    *,
    engine: str = DEFAULT_DPDK_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from a ``dpdk_queue_metrics()`` mapping.

    Shared-pool/queue configuration gauges plus the RSS, source, simulated
    multi-queue peer, queue-affine fail-closed verdict sink, and sharded
    verdict map/shim counters all carry an ``engine`` label. Pass
    ``include_build_info=False`` when
    combining families into one scrape.
    """
    keys = tuple(spec[0] for spec in DPDK_QUEUE_METRIC_SPECS)
    _require_summary_keys("DPDK multi-queue", summary, keys)
    labels = (("engine", engine),)
    samples = _summary_samples(
        summary, DPDK_QUEUE_METRIC_SPECS, labels, "DPDK multi-queue"
    )
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


def dpdk_adapter_metrics(
    summary: Mapping[str, Any],
    *,
    engine: str = DEFAULT_DPDK_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from a ``DpdkPumpAdapter.stats()`` mapping.

    Adapter configuration gauges plus the receive, batch, backpressure,
    reload, decision, TX-drain, in-flight, and mbuf counters all carry an
    ``engine`` label. Boolean exhausted/stalled flags are exported as 0/1
    gauges. Pass ``include_build_info=False`` when combining families into
    one scrape.
    """
    keys = tuple(spec[0] for spec in DPDK_ADAPTER_METRIC_SPECS)
    _require_summary_keys("DPDK adapter", summary, keys)
    labels = (("engine", engine),)
    samples: list[Metric] = []
    for key, name, kind, help_text in DPDK_ADAPTER_METRIC_SPECS:
        raw = _lookup_summary(summary, key)
        if key in _DPDK_ADAPTER_BOOL_KEYS:
            if not isinstance(raw, bool):
                raise ValueError(
                    f"DPDK adapter metric {key!r} must be a boolean, "
                    f"got {raw!r}"
                )
            value: int | float = 1 if raw else 0
        else:
            value = _check_number("DPDK adapter", key, raw)
        samples.append(
            Metric(
                name=name,
                value=value,
                kind=kind,
                help_text=help_text,
                labels=labels,
            )
        )
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


def dpdk_burst_model_metrics(
    summary: Mapping[str, Any],
    *,
    engine: str = DEFAULT_DPDK_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from a ``dpdk_burst_metrics()`` mapping.

    Runtime burst-path configuration gauges plus the source, fail-closed
    sink, and simulated runtime counters all carry an ``engine`` label.
    Pass ``include_build_info=False`` when combining families into one scrape.
    """
    keys = tuple(spec[0] for spec in DPDK_BURST_METRIC_SPECS)
    _require_summary_keys("DPDK burst", summary, keys)
    labels = (("engine", engine),)
    samples = _summary_samples(
        summary, DPDK_BURST_METRIC_SPECS, labels, "DPDK burst"
    )
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


# Benchmark-suite metric families -------------------------------------------
#
# The benchmark-suite gate compares baseline and candidate benchmark reports
# and produces a ``SuiteResult``.  These families expose the gate outcome as
# gauges so CI can scrape or ship regression results next to the stage
# telemetry.  Every sample carries ``engine="bench-suite"`` and a ``suite``
# label; per-check samples add ``check`` and ``benchmark_engine`` labels.

DEFAULT_BENCH_SUITE_ENGINE = "bench-suite"

BENCH_SUITE_METRIC_SPECS: tuple[tuple[str, str, str, str], ...] = (
    (
        "passed",
        "firebreak_bench_suite_passed",
        GAUGE,
        "Whether every check in the benchmark suite passed (1) or not (0).",
    ),
    (
        "checks",
        "firebreak_bench_suite_checks",
        GAUGE,
        "Checks evaluated in the benchmark suite.",
    ),
    (
        "failed",
        "firebreak_bench_suite_failed",
        GAUGE,
        "Checks that failed in the benchmark suite.",
    ),
)

BENCH_SUITE_CHECK_VALUE_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        "baseline.packets_per_second",
        "firebreak_bench_suite_check_baseline_packets_per_second",
        "Baseline throughput in packets per second for the check.",
    ),
    (
        "candidate.packets_per_second",
        "firebreak_bench_suite_check_candidate_packets_per_second",
        "Candidate throughput in packets per second for the check.",
    ),
    (
        "baseline.mean_total_seconds",
        "firebreak_bench_suite_check_baseline_mean_total_seconds",
        "Baseline mean total replay time in seconds for the check.",
    ),
    (
        "candidate.mean_total_seconds",
        "firebreak_bench_suite_check_candidate_mean_total_seconds",
        "Candidate mean total replay time in seconds for the check.",
    ),
)

BENCH_SUITE_CHECK_PASSED_NAME = "firebreak_bench_suite_check_passed"
BENCH_SUITE_CHECK_PASSED_HELP = (
    "Whether the benchmark suite check passed (1) or not (0)."
)
BENCH_SUITE_CHECK_FAILURES_NAME = "firebreak_bench_suite_check_failures"
BENCH_SUITE_CHECK_FAILURES_HELP = (
    "Failure reasons recorded for the benchmark suite check."
)
BENCH_SUITE_CHECK_COUNTERS_MATCH_NAME = (
    "firebreak_bench_suite_check_counters_match"
)
BENCH_SUITE_CHECK_COUNTERS_MATCH_HELP = (
    "Whether the candidate counters match the baseline (1) or not (0)."
)
BENCH_SUITE_CHECK_THROUGHPUT_CHANGE_NAME = (
    "firebreak_bench_suite_check_throughput_change_fraction"
)
BENCH_SUITE_CHECK_THROUGHPUT_CHANGE_HELP = (
    "Signed candidate throughput change as a fraction of the baseline "
    "(negative means slower)."
)
BENCH_SUITE_CHECK_LATENCY_CHANGE_NAME = (
    "firebreak_bench_suite_check_latency_change_fraction"
)
BENCH_SUITE_CHECK_LATENCY_CHANGE_HELP = (
    "Signed candidate mean latency change as a fraction of the baseline "
    "(positive means slower)."
)

_BENCH_SUITE_RESULT_KEYS = ("suite", "passed", "checks", "failed", "results")
_BENCH_SUITE_CHECK_KEYS = (
    "name",
    "passed",
    "failures",
    "counters_match",
    "baseline",
    "candidate",
)


def _boolean_flag(value: Any, field: str) -> int:
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int) and value in (0, 1):
        return value
    raise ValueError(
        f"bench-suite metric {field!r} must be a boolean, got {value!r}"
    )


def bench_suite_metrics(
    result: Any,
    *,
    engine: str = DEFAULT_BENCH_SUITE_ENGINE,
    version: str | None = None,
    include_build_info: bool = True,
) -> list[Metric]:
    """Build exporter metrics from a ``SuiteResult`` or its mapping form.

    Suite-level gauges report whether the gate passed plus the check and
    failure counts.  Each check adds gauges labeled with ``check`` and
    ``benchmark_engine`` (the candidate report's engine): pass flag, failure
    count, counter match flag, baseline/candidate throughput and mean total
    seconds, and the signed throughput/latency change fractions (omitted when
    the baseline value was zero and the fraction is ``None``).  Pass
    ``include_build_info=False`` when combining families into one scrape.
    """
    from .benchsuite import SuiteResult, suite_result_to_dict

    document = (
        suite_result_to_dict(result)
        if isinstance(result, SuiteResult)
        else result
    )
    if not isinstance(document, Mapping):
        raise ValueError(
            "benchmark suite result must be a SuiteResult or a mapping"
        )
    missing = [key for key in _BENCH_SUITE_RESULT_KEYS if key not in document]
    if missing:
        raise ValueError("missing bench-suite metrics: " + ", ".join(missing))
    suite_name = document["suite"]
    if not isinstance(suite_name, str) or not suite_name.strip():
        raise ValueError("bench-suite suite name must be a non-empty string")
    labels = (("engine", engine), ("suite", suite_name))
    values = {
        "passed": _boolean_flag(document["passed"], "passed"),
        "checks": _check_number("bench-suite", "checks", document["checks"]),
        "failed": _check_number("bench-suite", "failed", document["failed"]),
    }
    samples = [
        Metric(
            name=name,
            value=values[key],
            kind=kind,
            help_text=help_text,
            labels=labels,
        )
        for key, name, kind, help_text in BENCH_SUITE_METRIC_SPECS
    ]
    results = document["results"]
    if isinstance(results, (str, bytes)) or not isinstance(results, Iterable):
        raise ValueError("bench-suite results must be a list of check results")
    for index, entry in enumerate(results):
        source = f"bench-suite check {index}"
        if not isinstance(entry, Mapping):
            raise ValueError(f"{source} must be a mapping")
        missing = [key for key in _BENCH_SUITE_CHECK_KEYS if key not in entry]
        if missing:
            raise ValueError(
                f"{source} is missing "
                + ", ".join(repr(key) for key in missing)
            )
        check_name = entry["name"]
        if not isinstance(check_name, str) or not check_name.strip():
            raise ValueError(f"{source} name must be a non-empty string")
        source = f"bench-suite check {check_name!r}"
        failures = entry["failures"]
        if isinstance(failures, (str, bytes)) or not isinstance(
            failures, Iterable
        ):
            raise ValueError(f"{source} failures must be a list")
        failures = list(failures)
        for side in ("baseline", "candidate"):
            if not isinstance(entry[side], Mapping):
                raise ValueError(f"{source} {side} must be a mapping")
        benchmark_engine = entry["candidate"].get("engine")
        if not isinstance(benchmark_engine, str) or not benchmark_engine:
            raise ValueError(f"{source} candidate is missing an engine")
        check_labels = labels + (
            ("check", check_name),
            ("benchmark_engine", benchmark_engine),
        )
        samples.append(
            Metric(
                name=BENCH_SUITE_CHECK_PASSED_NAME,
                value=_boolean_flag(entry["passed"], f"{source} passed"),
                kind=GAUGE,
                help_text=BENCH_SUITE_CHECK_PASSED_HELP,
                labels=check_labels,
            )
        )
        samples.append(
            Metric(
                name=BENCH_SUITE_CHECK_FAILURES_NAME,
                value=len(failures),
                kind=GAUGE,
                help_text=BENCH_SUITE_CHECK_FAILURES_HELP,
                labels=check_labels,
            )
        )
        samples.append(
            Metric(
                name=BENCH_SUITE_CHECK_COUNTERS_MATCH_NAME,
                value=_boolean_flag(
                    entry["counters_match"], f"{source} counters_match"
                ),
                kind=GAUGE,
                help_text=BENCH_SUITE_CHECK_COUNTERS_MATCH_HELP,
                labels=check_labels,
            )
        )
        for key, name, help_text in BENCH_SUITE_CHECK_VALUE_SPECS:
            raw = _lookup_summary(entry, key)
            if raw is _MISSING:
                raise ValueError(f"{source} is missing {key!r}")
            value = _check_number(source, key, raw)
            samples.append(
                Metric(
                    name=name,
                    value=value,
                    kind=GAUGE,
                    help_text=help_text,
                    labels=check_labels,
                )
            )
        changes = (
            (
                "throughput_change_fraction",
                BENCH_SUITE_CHECK_THROUGHPUT_CHANGE_NAME,
                BENCH_SUITE_CHECK_THROUGHPUT_CHANGE_HELP,
            ),
            (
                "latency_change_fraction",
                BENCH_SUITE_CHECK_LATENCY_CHANGE_NAME,
                BENCH_SUITE_CHECK_LATENCY_CHANGE_HELP,
            ),
        )
        for key, name, help_text in changes:
            value = entry.get(key)
            if value is None:
                continue
            value = _check_number(source, key, value)
            samples.append(
                Metric(
                    name=name,
                    value=value,
                    kind=GAUGE,
                    help_text=help_text,
                    labels=check_labels,
                )
            )
    if include_build_info:
        samples.append(_build_info_sample(version))
    return samples


def render_prometheus(
    metrics: Iterable[Metric], *, timestamp_ms: int | None = None
) -> str:
    """Render metrics in the Prometheus text exposition format (0.0.4).

    Samples are grouped by metric name in first-seen order; each family emits
    one ``# HELP`` and one ``# TYPE`` line. A sample whose name matches an
    earlier family must use the same kind and help text. When
    ``timestamp_ms`` is given it is appended to every sample line.
    """
    if timestamp_ms is not None:
        if isinstance(timestamp_ms, bool) or not isinstance(timestamp_ms, int):
            raise ValueError("timestamp_ms must be an integer or None")
        if timestamp_ms < 0:
            raise ValueError("timestamp_ms must not be negative")
    families: dict[str, list[Metric]] = {}
    for metric in metrics:
        _validate_metric(metric)
        family = families.setdefault(metric.name, [])
        if family:
            first = family[0]
            if metric.kind != first.kind:
                raise ValueError(
                    f"metric {metric.name!r} mixes kinds "
                    f"{first.kind!r} and {metric.kind!r}"
                )
            if metric.help_text != first.help_text:
                raise ValueError(f"metric {metric.name!r} mixes help texts")
        family.append(metric)
    lines: list[str] = []
    for name, samples in families.items():
        lines.append(
            f"# HELP {name} {escape_help_text(samples[0].help_text)}"
        )
        lines.append(f"# TYPE {name} {samples[0].kind}")
        for sample in samples:
            label_text = ""
            if sample.labels:
                pairs = ",".join(
                    f'{key}="{escape_label_value(value)}"'
                    for key, value in sample.labels
                )
                label_text = "{" + pairs + "}"
            line = f"{name}{label_text} {format_metric_value(sample.value)}"
            if timestamp_ms is not None:
                line += f" {timestamp_ms}"
            lines.append(line)
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def write_prometheus(
    path: str | os.PathLike[str],
    metrics: Iterable[Metric],
    *,
    timestamp_ms: int | None = None,
) -> int:
    """Write Prometheus text metrics to ``path``; return the sample count."""
    samples = list(metrics)
    text = render_prometheus(samples, timestamp_ms=timestamp_ms)
    with Path(path).open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return len(samples)


DASHBOARD_STYLE = """\
:root { color-scheme: light; }
* { box-sizing: border-box; }
body {
  margin: 0; padding: 24px; font-family: system-ui, sans-serif;
  background: #f5f7fa; color: #1c2430;
}
main { max-width: 1100px; margin: 0 auto; }
h1 { margin: 0 0 4px; font-size: 1.5rem; }
.meta { margin: 0 0 20px; color: #5a6675; font-size: 0.9rem; }
table { width: 100%; border-collapse: collapse; background: #fff; box-shadow: 0 1px 3px #d9dee6; }
th, td { padding: 8px 12px; text-align: left; border-bottom: 1px solid #e3e8ef; }
th { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; color: #5a6675; }
th.num, td.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.metric-name { font-size: 0.95rem; font-weight: 600; }
.kind {
  margin-left: 6px; padding: 1px 6px; border-radius: 999px;
  background: #e8eef7; color: #34507a; font-size: 0.7rem;
}
.help { margin-top: 2px; color: #5a6675; font-size: 0.8rem; }
.labels { font-family: ui-monospace, Consolas, monospace; font-size: 0.8rem; color: #34507a; }
.bar { width: 160px; height: 10px; background: #e8eef7; border-radius: 5px; overflow: hidden; }
.bar span { display: block; height: 100%; background: #2f7dd1; border-radius: 5px; }
footer { margin-top: 16px; color: #5a6675; font-size: 0.8rem; }
"""


def _format_generated_at(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def render_dashboard(
    metrics: Iterable[Metric],
    *,
    title: str = "Firebreak live path",
    generated_at: datetime | None = None,
) -> str:
    """Render a self-contained HTML dashboard for the given metrics.

    The page uses inline CSS only: no scripts and no external assets. Each
    row shows the metric name, kind, help text, labels, value, and a bar
    relative to the largest value in the snapshot. All text is HTML-escaped.
    """
    samples = list(metrics)
    for sample in samples:
        _validate_metric(sample)
    max_value = 0.0
    for sample in samples:
        magnitude = abs(float(sample.value))
        if magnitude > max_value:
            max_value = magnitude
    rows: list[str] = []
    for sample in samples:
        magnitude = abs(float(sample.value))
        percent = 0.0 if max_value <= 0 else magnitude / max_value * 100.0
        labels = ", ".join(
            f"{key}={value}" for key, value in sample.labels
        ) or "-"
        rows.append(
            "      <tr>\n"
            f'        <td><span class="metric-name">{html.escape(sample.name)}</span>'
            f'<span class="kind">{html.escape(sample.kind)}</span>'
            f'<div class="help">{html.escape(sample.help_text)}</div></td>\n'
            f'        <td class="labels">{html.escape(labels)}</td>\n'
            f'        <td class="num">{html.escape(format_metric_value(sample.value))}</td>\n'
            '        <td><div class="bar">'
            f'<span style="width: {percent:.1f}%"></span>'
            "</div></td>\n"
            "      </tr>"
        )
    meta = f"Generated by firebreak {__version__}"
    if generated_at is not None:
        meta += f" at {_format_generated_at(generated_at)}"
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{html.escape(title)}</title>",
        "<style>",
        DASHBOARD_STYLE.rstrip("\n"),
        "</style>",
        "</head>",
        "<body>",
        "<main>",
        f"  <h1>{html.escape(title)}</h1>",
        f'  <p class="meta">{html.escape(meta)}</p>',
        "  <table>",
        '    <thead><tr><th>Metric</th><th>Labels</th>'
        '<th class="num">Value</th><th>Relative</th></tr></thead>',
        "    <tbody>",
        *rows,
        "    </tbody>",
        "  </table>",
        f"  <footer>firebreak {html.escape(__version__)} "
        "telemetry export</footer>",
        "</main>",
        "</body>",
        "</html>",
    ]
    return "\n".join(parts) + "\n"


def write_dashboard(
    path: str | os.PathLike[str],
    metrics: Iterable[Metric],
    *,
    title: str = "Firebreak live path",
    generated_at: datetime | None = None,
) -> int:
    """Write the HTML dashboard to ``path``; return the metric row count."""
    samples = list(metrics)
    text = render_dashboard(
        samples, title=title, generated_at=generated_at
    )
    with Path(path).open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return len(samples)


# --- HTTP scrape endpoint -------------------------------------------------


DEFAULT_SCRAPE_HOST = "127.0.0.1"
METRICS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
DASHBOARD_CONTENT_TYPE = "text/html; charset=utf-8"
TEXT_CONTENT_TYPE = "text/plain; charset=utf-8"


def _url_host(host: str) -> str:
    if host in ("", "0.0.0.0"):
        return "127.0.0.1"
    if host in ("::", "::0"):
        return "[::1]"
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        return f"[{host}]"
    return host


class _ThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _ThreadingHTTPServerV6(_ThreadingHTTPServer):
    address_family = socket.AF_INET6


class MetricsHttpServer:
    """Serve telemetry metrics over HTTP for Prometheus scrapes.

    Routes:

    - ``GET /metrics`` returns the Prometheus text exposition format, using
      the same renderer as ``write_prometheus`` (with current millisecond
      timestamps when ``include_timestamps`` is set);
    - ``GET /`` and ``GET /dashboard`` return the self-contained HTML
      dashboard;
    - ``GET /healthz`` returns ``ok`` for liveness checks.

    Unknown paths return ``404``, methods other than ``GET``/``HEAD`` return
    ``405``, and a metric snapshot that raises returns ``500`` without
    stopping the server.

    ``metrics`` is either a fixed iterable of ``Metric`` samples or a
    callable re-sampled on every scrape, so a running live path can be
    scraped while it works. Binding defaults to ``127.0.0.1`` on an
    ephemeral port (``port=0``); read the bound port from ``port`` or
    ``metrics_url`` after ``start()``.
    """

    def __init__(
        self,
        metrics: Iterable[Metric] | Callable[[], Iterable[Metric]],
        *,
        host: str = DEFAULT_SCRAPE_HOST,
        port: int = 0,
        title: str = "Firebreak live path",
        include_timestamps: bool = False,
    ) -> None:
        if not isinstance(host, str) or not host.strip():
            raise ValueError("host must be a non-empty string")
        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError("port must be an integer")
        if not 0 <= port <= 65535:
            raise ValueError("port must be between 0 and 65535")
        self._host = host.strip()
        self._bind_port = port
        self._title = title
        self._include_timestamps = bool(include_timestamps)
        self._lock = threading.Lock()
        self._provider: Callable[[], Iterable[Metric]] | None
        self._static: tuple[Metric, ...] | None
        if callable(metrics):
            self._provider = metrics
            self._static = None
        else:
            samples = tuple(metrics)
            for sample in samples:
                _validate_metric(sample)
            self._provider = None
            self._static = samples
        self._httpd: _ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._bind_port

    @property
    def running(self) -> bool:
        return self._httpd is not None

    @property
    def metrics_url(self) -> str:
        return f"http://{_url_host(self._host)}:{self.port}/metrics"

    @property
    def dashboard_url(self) -> str:
        return f"http://{_url_host(self._host)}:{self.port}/"

    def snapshot(self) -> list[Metric]:
        """Return current metric samples, re-sampling a callable provider."""
        with self._lock:
            if self._static is not None:
                return list(self._static)
            assert self._provider is not None
            samples = list(self._provider())
        for sample in samples:
            _validate_metric(sample)
        return samples

    def metrics_text(self) -> str:
        """Render the current snapshot as Prometheus text."""
        samples = self.snapshot()
        timestamp_ms = None
        if self._include_timestamps:
            timestamp_ms = int(time.time() * 1000)
        return render_prometheus(samples, timestamp_ms=timestamp_ms)

    def dashboard_html(self) -> str:
        """Render the current snapshot as the HTML dashboard."""
        samples = self.snapshot()
        return render_dashboard(
            samples,
            title=self._title,
            generated_at=datetime.now(timezone.utc),
        )

    def start(self) -> "MetricsHttpServer":
        """Bind the socket and serve requests on a daemon thread."""
        if self._httpd is not None:
            raise RuntimeError("metrics server is already running")
        server_cls = (
            _ThreadingHTTPServerV6
            if ":" in self._host
            else _ThreadingHTTPServer
        )
        httpd = server_cls(
            (self._host, self._bind_port), _make_request_handler(self)
        )
        thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="firebreak-metrics-http",
            daemon=True,
        )
        self._httpd = httpd
        self._thread = thread
        thread.start()
        return self

    def stop(self, timeout: float | None = 5.0) -> None:
        """Stop serving and close the socket. Safe to call more than once."""
        httpd = self._httpd
        thread = self._thread
        if httpd is None:
            return
        self._httpd = None
        self._thread = None
        try:
            httpd.shutdown()
        finally:
            httpd.server_close()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)

    def serve_forever(self) -> None:
        """Block serving requests until ``stop()`` or ``KeyboardInterrupt``."""
        if self._httpd is None:
            self.start()
        httpd = self._httpd
        assert httpd is not None
        try:
            httpd.serve_forever(poll_interval=0.05)
        finally:
            self.stop()

    def __enter__(self) -> "MetricsHttpServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def _make_request_handler(
    server: MetricsHttpServer,
) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = f"firebreak/{__version__}"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(
            self,
            status: int,
            content_type: str,
            body: str,
            *,
            extra_headers: tuple[tuple[str, str], ...] = (),
        ) -> None:
            payload = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            for key, value in extra_headers:
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        def _handle(self) -> None:
            path = urlsplit(self.path).path or "/"
            if path == "/healthz":
                self._send(200, TEXT_CONTENT_TYPE, "ok\n")
                return
            if path == "/metrics":
                try:
                    body = server.metrics_text()
                except Exception:
                    self._send(500, TEXT_CONTENT_TYPE, "internal server error\n")
                    return
                self._send(200, METRICS_CONTENT_TYPE, body)
                return
            if path in ("/", "/dashboard"):
                try:
                    body = server.dashboard_html()
                except Exception:
                    self._send(500, TEXT_CONTENT_TYPE, "internal server error\n")
                    return
                self._send(200, DASHBOARD_CONTENT_TYPE, body)
                return
            self._send(404, TEXT_CONTENT_TYPE, "not found\n")

        def do_GET(self) -> None:
            self._handle()

        def do_HEAD(self) -> None:
            self._handle()

        def _method_not_allowed(self) -> None:
            self.close_connection = True
            self._send(
                405,
                TEXT_CONTENT_TYPE,
                "method not allowed\n",
                extra_headers=(
                    ("Allow", "GET, HEAD"),
                    ("Connection", "close"),
                ),
            )

        do_POST = _method_not_allowed
        do_PUT = _method_not_allowed
        do_PATCH = _method_not_allowed
        do_DELETE = _method_not_allowed
        do_OPTIONS = _method_not_allowed

    return Handler


# --- OTLP metrics export ---------------------------------------------------

DEFAULT_SERVICE_NAME = "firebreak"
DEFAULT_SCOPE_NAME = "firebreak.telemetry"
OTLP_CONTENT_TYPE = "application/json"
OTLP_TEMPORALITY_CUMULATIVE = 2


class OtlpExportError(RuntimeError):
    """Raised when an OTLP metrics export cannot be delivered."""


def validate_otlp_endpoint(endpoint: str) -> str:
    """Validate an OTLP/HTTP endpoint URL and return it stripped.

    Only absolute ``http`` and ``https`` URLs with a host are accepted;
    ``ValueError`` is raised otherwise.
    """
    if not isinstance(endpoint, str):
        raise ValueError("OTLP endpoint must be a string")
    text = endpoint.strip()
    if not text:
        raise ValueError("OTLP endpoint must not be empty")
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https"):
        raise ValueError(
            f"OTLP endpoint must use http:// or https://, got {endpoint!r}"
        )
    if not parts.hostname:
        raise ValueError(f"OTLP endpoint must include a host, got {endpoint!r}")
    return text


def _otlp_attributes(pairs: Iterable[tuple[str, str]]) -> list[dict[str, Any]]:
    return [
        {"key": str(key), "value": {"stringValue": str(value)}}
        for key, value in pairs
    ]


def _otlp_timestamp(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer or None")
    if value < 0:
        raise ValueError(f"{name} must not be negative")
    return value


def _otlp_number_field(value: int | float) -> tuple[str, Any]:
    if isinstance(value, bool):
        raise ValueError("boolean metric values are not supported")
    if isinstance(value, int):
        return "asInt", str(value)
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"metric value must be finite, got {value!r}")
    if number.is_integer():
        return "asInt", str(int(number))
    return "asDouble", number


def otlp_metrics_request(
    metrics: Iterable[Metric],
    *,
    time_unix_nano: int | None = None,
    start_time_unix_nano: int | None = None,
    service_name: str = DEFAULT_SERVICE_NAME,
    service_version: str | None = None,
    scope_name: str = DEFAULT_SCOPE_NAME,
    scope_version: str | None = None,
    resource_attributes: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build an OTLP ``ExportMetricsServiceRequest`` JSON structure.

    The document carries one resource (``service.name`` plus
    ``service.version`` and any ``resource_attributes`` overrides), one
    instrumentation scope, and one metric per distinct metric name.
    Counter samples become cumulative monotonic ``sum`` data points and
    gauge samples become ``gauge`` data points; labels become data-point
    attributes and timestamps are nanoseconds since the Unix epoch.
    ``time_unix_nano`` defaults to the current time and
    ``start_time_unix_nano`` defaults to that same timestamp.
    """
    if not isinstance(service_name, str) or not service_name.strip():
        raise ValueError("service_name must be a non-empty string")
    if not isinstance(scope_name, str) or not scope_name.strip():
        raise ValueError("scope_name must be a non-empty string")
    if time_unix_nano is None:
        time_ns = time.time_ns()
    else:
        time_ns = _otlp_timestamp(time_unix_nano, "time_unix_nano")
    if start_time_unix_nano is None:
        start_ns = time_ns
    else:
        start_ns = _otlp_timestamp(start_time_unix_nano, "start_time_unix_nano")
    resource_map: dict[str, str] = {
        "service.name": service_name,
        "service.version": service_version or __version__,
    }
    if resource_attributes:
        for key, value in resource_attributes.items():
            if not isinstance(key, str) or not key.strip():
                raise ValueError(
                    "resource attribute keys must be non-empty strings"
                )
            resource_map[key] = str(value)
    families: dict[str, list[Metric]] = {}
    for sample in metrics:
        _validate_metric(sample)
        family = families.setdefault(sample.name, [])
        if family:
            first = family[0]
            if sample.kind != first.kind:
                raise ValueError(
                    f"metric {sample.name!r} mixes kinds "
                    f"{first.kind!r} and {sample.kind!r}"
                )
            if sample.help_text != first.help_text:
                raise ValueError(f"metric {sample.name!r} mixes help texts")
        family.append(sample)
    otlp_metrics: list[dict[str, Any]] = []
    for name, family in families.items():
        first = family[0]
        points: list[dict[str, Any]] = []
        for sample in family:
            point: dict[str, Any] = {
                "attributes": _otlp_attributes(sample.labels),
                "timeUnixNano": str(time_ns),
            }
            if first.kind == COUNTER:
                point["startTimeUnixNano"] = str(start_ns)
            field, encoded = _otlp_number_field(sample.value)
            point[field] = encoded
            points.append(point)
        entry: dict[str, Any] = {
            "name": name,
            "description": first.help_text,
            "unit": "1",
        }
        if first.kind == COUNTER:
            entry["sum"] = {
                "dataPoints": points,
                "aggregationTemporality": OTLP_TEMPORALITY_CUMULATIVE,
                "isMonotonic": True,
            }
        else:
            entry["gauge"] = {"dataPoints": points}
        otlp_metrics.append(entry)
    return {
        "resourceMetrics": [
            {
                "resource": {
                    "attributes": _otlp_attributes(resource_map.items())
                },
                "scopeMetrics": [
                    {
                        "scope": {
                            "name": scope_name,
                            "version": scope_version or __version__,
                        },
                        "metrics": otlp_metrics,
                    }
                ],
            }
        ]
    }


def render_otlp_json(
    metrics: Iterable[Metric],
    *,
    time_unix_nano: int | None = None,
    start_time_unix_nano: int | None = None,
    service_name: str = DEFAULT_SERVICE_NAME,
    service_version: str | None = None,
    scope_name: str = DEFAULT_SCOPE_NAME,
    scope_version: str | None = None,
    resource_attributes: Mapping[str, str] | None = None,
) -> str:
    """Render metrics as a compact OTLP/HTTP JSON request body."""
    document = otlp_metrics_request(
        metrics,
        time_unix_nano=time_unix_nano,
        start_time_unix_nano=start_time_unix_nano,
        service_name=service_name,
        service_version=service_version,
        scope_name=scope_name,
        scope_version=scope_version,
        resource_attributes=resource_attributes,
    )
    return json.dumps(document, separators=(",", ":"), ensure_ascii=False)


def write_otlp(
    path: str | os.PathLike[str],
    metrics: Iterable[Metric],
    *,
    time_unix_nano: int | None = None,
    start_time_unix_nano: int | None = None,
    service_name: str = DEFAULT_SERVICE_NAME,
    service_version: str | None = None,
    scope_name: str = DEFAULT_SCOPE_NAME,
    scope_version: str | None = None,
    resource_attributes: Mapping[str, str] | None = None,
) -> int:
    """Write an OTLP/HTTP JSON request body to ``path``.

    The file is UTF-8 with ``\n`` line endings and a trailing newline.
    Returns the number of metric samples written.
    """
    samples = list(metrics)
    text = render_otlp_json(
        samples,
        time_unix_nano=time_unix_nano,
        start_time_unix_nano=start_time_unix_nano,
        service_name=service_name,
        service_version=service_version,
        scope_name=scope_name,
        scope_version=scope_version,
        resource_attributes=resource_attributes,
    )
    with Path(path).open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
        handle.write("\n")
    return len(samples)


OtlpTransport = Callable[
    [str, bytes, dict[str, str], float], tuple[int, bytes]
]


def _post_otlp(
    url: str, body: bytes, headers: dict[str, str], timeout: float
) -> tuple[int, bytes]:
    request = urllib.request.Request(
        url, data=body, headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return int(response.status), response.read()
    except urllib.error.HTTPError as exc:
        try:
            payload = exc.read()
        except OSError:
            payload = b""
        return int(exc.code), payload


class OtlpHttpExporter:
    """POST OTLP/HTTP JSON metrics to a collector endpoint.

    ``endpoint`` is the full collector URL (for example
    ``http://127.0.0.1:4318/v1/metrics``). Every request sends
    ``Content-Type: application/json`` plus any extra ``headers`` (for
    example an ``Authorization`` value). ``transport`` defaults to the
    standard library URL opener and can be replaced by a callable
    ``(url, body, headers, timeout) -> (status, response_body)``.
    ``clock`` returns the export timestamp in nanoseconds since the Unix
    epoch and defaults to ``time.time_ns``.
    """

    def __init__(
        self,
        endpoint: str,
        *,
        headers: Mapping[str, str] | None = None,
        timeout: float = 10.0,
        service_name: str = DEFAULT_SERVICE_NAME,
        service_version: str | None = None,
        scope_name: str = DEFAULT_SCOPE_NAME,
        scope_version: str | None = None,
        resource_attributes: Mapping[str, str] | None = None,
        transport: OtlpTransport | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self._endpoint = validate_otlp_endpoint(endpoint)
        request_headers: dict[str, str] = {"Content-Type": OTLP_CONTENT_TYPE}
        if headers:
            for key, value in headers.items():
                if not isinstance(key, str) or not key.strip():
                    raise ValueError("header names must be non-empty strings")
                text_value = str(value)
                if any(ch in key or ch in text_value for ch in "\r\n"):
                    raise ValueError("header names and values must be single-line")
                if key.lower() == "content-type":
                    continue
                request_headers[key] = text_value
        self._headers = request_headers
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("timeout must be a positive number")
        if not math.isfinite(float(timeout)) or float(timeout) <= 0:
            raise ValueError("timeout must be a positive number")
        self._timeout = float(timeout)
        self._service_name = service_name
        self._service_version = service_version
        self._scope_name = scope_name
        self._scope_version = scope_version
        self._resource_attributes = dict(resource_attributes or {})
        self._transport: OtlpTransport = transport or _post_otlp
        self._clock: Callable[[], int] = clock or time.time_ns
        self.last_status: int | None = None

    @property
    def endpoint(self) -> str:
        return self._endpoint

    @property
    def headers(self) -> dict[str, str]:
        return dict(self._headers)

    def export(self, metrics: Iterable[Metric]) -> int:
        """Build the OTLP request body and POST it; return the sample count.

        Raises ``OtlpExportError`` if the transport raises or the endpoint
        answers with a non-2xx HTTP status.
        """
        samples = list(metrics)
        time_ns = _otlp_timestamp(self._clock(), "time_unix_nano")
        body = render_otlp_json(
            samples,
            time_unix_nano=time_ns,
            service_name=self._service_name,
            service_version=self._service_version,
            scope_name=self._scope_name,
            scope_version=self._scope_version,
            resource_attributes=self._resource_attributes,
        ).encode("utf-8")
        try:
            status, response_body = self._transport(
                self._endpoint, body, dict(self._headers), self._timeout
            )
        except OSError as exc:
            raise OtlpExportError(
                f"OTLP export to {self._endpoint} failed: {exc}"
            ) from exc
        status = int(status)
        self.last_status = status
        if not 200 <= status < 300:
            detail = ""
            if response_body:
                text = bytes(response_body).decode("utf-8", "replace").strip()
                if text:
                    detail = f": {text[:200]}"
            raise OtlpExportError(
                f"OTLP endpoint {self._endpoint} returned HTTP {status}{detail}"
            )
        return len(samples)
