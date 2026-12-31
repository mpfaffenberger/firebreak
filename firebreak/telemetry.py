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
