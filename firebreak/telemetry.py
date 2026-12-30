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
import math
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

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
    added when ``gpu`` names the device. The per-fault record list is not a
    numeric metric and is not exported; ``fault_batches`` and
    ``fault_packets`` carry the counts.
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
