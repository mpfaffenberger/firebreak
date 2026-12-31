"""Command-line interface for Firebreak."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import time
from datetime import datetime, timezone
from typing import Any, Sequence

from . import __version__
from .alerts import AlertLog, alert_to_dict, write_alerts_jsonl
from .benchmark import BenchmarkResult, benchmark_cpu_replay, result_to_dict
from .benchsuite import (
    BenchSuiteError,
    SuiteResult,
    evaluate_suite,
    load_suite_file,
    suite_result_to_dict,
)
from .bpfabi import (
    DEFAULT_XDP_MAP_SLOTS,
    BpfXdpLoadPlan,
    parse_map_flags,
    parse_prog_flags,
)
from .bpfexec import (
    BpfExecError,
    describe_bpf_load,
    execute_bpf_load,
)
from .bpfinfo import (
    describe_bpf_info,
    parse_map_info_hex,
    parse_prog_info_hex,
)
from .bpfsim import SimulatedBpfKernel
from .classifier import Classifier, Verdict
from .dpdk import (
    DpdkPeer,
    DpdkPort,
    DpdkSource,
    DpdkVerdictSink,
    dpdk_metrics,
    pump_dpdk,
)
from .flowtable import (
    FLOW_STATES,
    FlowEntry,
    FlowTable,
    FlowUpdate,
    flow_entry_to_dict,
    flow_update_to_dict,
)
from .dpdkqueue import (
    DpdkQueuePeer,
    DpdkQueuePort,
    DpdkQueueSource,
    DpdkQueueVerdictSink,
    dpdk_queue_metrics,
    pump_dpdk_queues,
    queue_metrics,
)
from .dpdkadapter import DpdkPumpAdapter
from .dpdkinit import (
    DEFAULT_RSS_KEY,
    RTE_ETH_RSS_KEY_SIZE,
    RX_OFFLOAD_NAMES,
    RSS_HASH_NAMES,
    TX_OFFLOAD_NAMES,
    DpdkEalConfig,
    DpdkInitPlan,
    DpdkMempoolConfig,
    DpdkPortConfig,
    describe_dpdk_init,
    parse_offload_flags as parse_dpdk_flags,
)
from .dpdkexec import (
    DPDK_ERRNO_NAMES,
    DPDK_OPERATIONS,
    DpdkExecError,
    DpdkRuntimeError,
    SimulatedDpdkRuntime,
    execute_dpdk_plan,
)
from .dpdkburst import (
    DpdkBurstSource,
    DpdkBurstVerdictSink,
    dpdk_burst_metrics,
    pump_dpdk_burst,
)
from .dpdkreta import DpdkRetaPlan, describe_dpdk_reta
from .dpdkrss import (
    DEFAULT_RSS_HF,
    DpdkRssHashPlan,
    derive_rss_key,
    describe_dpdk_rss,
    random_rss_key,
)
from .dpdkstats import (
    DpdkStatsPlan,
    describe_dpdk_stats,
    format_dpdk_stats_lines,
    unpack_eth_link,
    unpack_eth_stats,
)
from .ingest import IngestLoop, PcapSource
from .threaded import ThreadedIngest
from .livepath import (
    REASON_QUARANTINE,
    CpuBatchClassifier,
    GpuBatchClassifier,
    LiveDecision,
    LivePath,
    run_live,
)
from .nat import (
    STATUS_EXHAUSTED,
    NatError,
    NatTable,
    load_nat_rules_file,
    nat_mapping_to_dict,
    nat_outcome_to_dict,
)
from .packet import Packet, protocol_name
from .pcap import PcapError, RawFrame, iter_pcap_file, iter_pcap_frames_file
from .policy import DoubleBufferedPolicy, ReloadableClassifier
from .rulepacks import (
    RulePackError,
    discover_rule_packs,
    find_rule_pack,
    rule_pack_to_dict,
    validate_rule_packs,
)
from .rules import RuleError, load_rules_file
from .signatures import (
    SEVERITIES,
    SignatureError,
    SignatureScanner,
    load_signatures_file,
    signature_match_to_dict,
)
from .streams import StreamScanner, stream_match_to_dict
from .telemetry import (
    DEFAULT_SCRAPE_HOST,
    MetricsHttpServer,
    OtlpExportError,
    OtlpHttpExporter,
    bench_suite_metrics,
    dpdk_burst_model_metrics,
    dpdk_model_metrics,
    dpdk_adapter_metrics,
    dpdk_queue_model_metrics,
    flow_table_metrics,
    ingest_metrics as build_ingest_metrics,
    live_path_metrics,
    nat_metrics,
    signature_metrics,
    stream_metrics,
    validate_otlp_endpoint,
    xdp_action_model_metrics,
    xdp_adapter_metrics,
    xdp_model_metrics,
    write_dashboard,
    write_otlp,
    write_prometheus,
)
from .xdp import (
    XdpPeer,
    XdpSocket,
    XdpSource,
    XdpVerdictSink,
    pump_xdp,
    xdp_metrics,
)
from .xdpabi import (
    XDP_COPY,
    XDP_USE_SG,
    XdpSocketPlan,
    parse_bind_flags,
    parse_umem_flags,
    reference_mmap_offsets,
)
from .xdpaction import (
    ShardedActionShim,
    ShardedVerdictMap,
    VerdictMapSink,
    VerdictShimPath,
    XdpActionShim,
    XdpActionResult,
    XdpVerdictMap,
    run_xdp_actions,
    xdp_action_metrics,
)
from .xdpadapter import (
    XdpAdapterError,
    XdpPumpSink,
    XdpPumpSource,
    run_xdp_adapter,
)
from .xdpexec import (
    XdpExecError,
    describe_xdp_socket,
    execute_xdp_socket,
)
from .xdpload import (
    ReloadableProgramVerdictPath,
    describe_xdp_program_load,
    load_xdp_program,
    program_session_loader,
)
from .xdpprogram import (
    build_verdict_program,
)
from .xdppump import XdpRingPump
from .xdpsim import SimulatedXdpKernel
from .xdpverify import (
    parse_xdp_action_list,
    verify_xdp_program,
)


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"expected a positive integer, got {value!r}"
        ) from exc
    if number < 1:
        raise argparse.ArgumentTypeError(f"expected a positive integer, got {value!r}")
    return number


def _nonnegative_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"expected a non-negative integer, got {value!r}"
        ) from exc
    if number < 0:
        raise argparse.ArgumentTypeError(
            f"expected a non-negative integer, got {value!r}"
        )
    return number


def _batch_sizes_arg(value: str) -> tuple[int, ...]:
    from .gpubench import parse_batch_sizes

    try:
        return parse_batch_sizes(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _reload_spec(value: str) -> tuple[int, str]:
    index_text, separator, path = value.partition("=")
    if not separator or not index_text.strip() or not path:
        raise argparse.ArgumentTypeError(
            f"expected INDEX=FILE, got {value!r}"
        )
    try:
        index = int(index_text.strip())
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"expected a non-negative packet index, got {index_text!r}"
        ) from exc
    if index < 0:
        raise argparse.ArgumentTypeError(
            f"expected a non-negative packet index, got {index_text!r}"
        )
    return index, path


def _map_flags_arg(value: str) -> int:
    try:
        return parse_map_flags(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _prog_flags_arg(value: str) -> int:
    try:
        return parse_prog_flags(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _bind_flags_arg(value: str) -> int:
    try:
        return parse_bind_flags(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _umem_flags_arg(value: str) -> int:
    try:
        return parse_umem_flags(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _dpdk_rx_offloads_arg(value: str) -> int:
    try:
        return parse_dpdk_flags(value, RX_OFFLOAD_NAMES)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _dpdk_tx_offloads_arg(value: str) -> int:
    try:
        return parse_dpdk_flags(value, TX_OFFLOAD_NAMES)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _dpdk_rss_hash_arg(value: str) -> int:
    try:
        return parse_dpdk_flags(value, RSS_HASH_NAMES)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _dpdk_rss_key_arg(value: str) -> bytes:
    text = value.strip().replace(":", "").replace(" ", "")
    try:
        key = bytes.fromhex(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"expected a {RTE_ETH_RSS_KEY_SIZE}-byte hex RSS key"
        ) from exc
    if len(key) != RTE_ETH_RSS_KEY_SIZE:
        raise argparse.ArgumentTypeError(
            f"expected a {RTE_ETH_RSS_KEY_SIZE}-byte hex RSS key, "
            f"got {len(key)} bytes"
        )
    return key


def _int_list_arg(name: str, value: str) -> tuple[int, ...]:
    parts = [part.strip() for part in value.split(",")]
    if not parts or any(not part for part in parts):
        raise argparse.ArgumentTypeError(
            f"{name} must be a comma-separated list of integers, "
            f"got {value!r}"
        )
    try:
        return tuple(int(part, 10) for part in parts)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"{name} must be a comma-separated list of integers, "
            f"got {value!r}"
        ) from exc


def _dpdk_reta_entries_arg(value: str) -> tuple[int, ...]:
    return _int_list_arg("--entries", value)


def _dpdk_reta_weights_arg(value: str) -> tuple[int, ...]:
    return _int_list_arg("--weights", value)


_DPDK_ERRNO_BY_NAME = {
    name: value for value, name in DPDK_ERRNO_NAMES.items()
}


def _dpdk_fault_arg(value: str) -> tuple[str, int]:
    operation, sep, errno_text = value.partition(":")
    operation = operation.strip()
    if operation not in DPDK_OPERATIONS:
        known = ", ".join(DPDK_OPERATIONS)
        raise argparse.ArgumentTypeError(
            f"unknown DPDK operation {operation!r} "
            f"(expected one of: {known})"
        )
    if not sep:
        return (operation, -5)
    errno_text = errno_text.strip()
    if not errno_text:
        raise argparse.ArgumentTypeError(
            "fault errno must be a Linux errno name or nonzero integer"
        )
    if errno_text.lstrip("+-").isdigit():
        number = int(errno_text, 10)
        if number == 0 or abs(number) > 4095:
            raise argparse.ArgumentTypeError(
                "fault errno integer must be nonzero and at most 4095"
            )
        return (operation, -abs(number))
    code = _DPDK_ERRNO_BY_NAME.get(errno_text.upper())
    if code is None:
        raise argparse.ArgumentTypeError(
            f"unknown Linux errno {errno_text!r}; use a name from "
            "EIO, EINVAL, ENODEV, EOPNOTSUPP, ... or a nonzero integer"
        )
    return (operation, -code)


def _serve_endpoint(value: str) -> tuple[str, int]:
    text = value.strip()
    if not text:
        raise argparse.ArgumentTypeError(
            f"expected HOST:PORT or PORT, got {value!r}"
        )
    if ":" in text:
        host_text, _, port_text = text.rpartition(":")
        if host_text.startswith("[") and host_text.endswith("]"):
            host_text = host_text[1:-1]
    else:
        host_text, port_text = DEFAULT_SCRAPE_HOST, text
    host_text = host_text.strip() or DEFAULT_SCRAPE_HOST
    try:
        port = int(port_text, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"expected HOST:PORT or PORT, got {value!r}"
        ) from exc
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError(
            f"port must be between 0 and 65535, got {port}"
        )
    return host_text, port


def _otlp_endpoint(value: str) -> str:
    try:
        return validate_otlp_endpoint(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _header_spec(value: str) -> tuple[str, str]:
    name, sep, header_value = value.partition("=")
    name = name.strip()
    header_value = header_value.strip()
    if not sep or not name or not header_value:
        raise argparse.ArgumentTypeError(
            f"expected NAME=VALUE, got {value!r}"
        )
    if any(ch in name or ch in header_value for ch in "\r\n"):
        raise argparse.ArgumentTypeError(
            f"header name and value must be single-line, got {value!r}"
        )
    return name, header_value


def _add_dpdk_bringup_arguments(
    parser: argparse.ArgumentParser
) -> None:
    parser.add_argument(
        "--lcores", default="0", help="EAL lcore list/range (default: 0)"
    )
    parser.add_argument(
        "--channels",
        type=_positive_int,
        default=4,
        metavar="N",
        help="memory channels (default: 4)",
    )
    parser.add_argument(
        "--socket-mem",
        type=_positive_int,
        default=512,
        metavar="MB",
        help="socket memory in MB (default: 512)",
    )
    parser.add_argument(
        "--prefix", default="firebreak", help="EAL file prefix"
    )
    parser.add_argument(
        "--iova-mode",
        choices=("pa", "va"),
        default="va",
        help="EAL IOVA mode (default: va)",
    )
    parser.add_argument(
        "--hugepage-dir", default=None, metavar="DIR", help="hugepage dir"
    )
    parser.add_argument(
        "--allow-device",
        action="append",
        default=[],
        metavar="BDF",
        help="allow a PCI device (repeatable)",
    )
    parser.add_argument(
        "--block-device",
        action="append",
        default=[],
        metavar="BDF",
        help="block a PCI device (repeatable)",
    )
    parser.add_argument(
        "--vdev",
        action="append",
        default=[],
        metavar="DEV",
        help="add a virtual device (repeatable)",
    )
    parser.add_argument(
        "--no-huge",
        action="store_true",
        help="run EAL without hugepages",
    )
    parser.add_argument(
        "--log-level", default=None, metavar="LEVEL", help="EAL log level"
    )
    parser.add_argument(
        "--mempool-name",
        default="firebreak_mbufs",
        help="mempool name (default: firebreak_mbufs)",
    )
    parser.add_argument(
        "--mbufs",
        type=_positive_int,
        default=4095,
        metavar="N",
        help="mbufs in the pool (default: 4095)",
    )
    parser.add_argument(
        "--mbuf-cache",
        type=_nonnegative_int,
        default=256,
        metavar="N",
        help="per-lcore mempool cache (default: 256)",
    )
    parser.add_argument(
        "--data-room",
        type=_positive_int,
        default=2304,
        metavar="N",
        help="mbuf data room size (default: 2304)",
    )
    parser.add_argument(
        "--mbuf-priv",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="private data per mbuf (default: 0)",
    )
    parser.add_argument(
        "--mempool-socket",
        type=int,
        default=0,
        metavar="ID",
        help="mempool socket id, -1 for any (default: 0)",
    )
    parser.add_argument(
        "--port",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="port id (default: 0)",
    )
    parser.add_argument(
        "--mtu",
        type=_positive_int,
        default=1500,
        metavar="N",
        help="port MTU (default: 1500)",
    )
    parser.add_argument(
        "--promiscuous",
        action="store_true",
        help="enable promiscuous mode",
    )
    parser.add_argument(
        "--rx-queues",
        type=_positive_int,
        default=1,
        metavar="N",
        help="RX queue count (default: 1)",
    )
    parser.add_argument(
        "--tx-queues",
        type=_positive_int,
        default=1,
        metavar="N",
        help="TX queue count (default: 1)",
    )
    parser.add_argument(
        "--rx-desc",
        type=_positive_int,
        default=64,
        metavar="N",
        help="RX ring descriptors (default: 64)",
    )
    parser.add_argument(
        "--tx-desc",
        type=_positive_int,
        default=64,
        metavar="N",
        help="TX ring descriptors (default: 64)",
    )
    parser.add_argument(
        "--rx-offloads",
        type=_dpdk_rx_offloads_arg,
        default=0,
        metavar="FLAGS",
        help=(
            "comma-separated RX offloads: "
            + ", ".join(RX_OFFLOAD_NAMES)
        ),
    )
    parser.add_argument(
        "--tx-offloads",
        type=_dpdk_tx_offloads_arg,
        default=0,
        metavar="FLAGS",
        help=(
            "comma-separated TX offloads: "
            + ", ".join(TX_OFFLOAD_NAMES)
        ),
    )
    parser.add_argument(
        "--rss",
        action="store_true",
        help="enable RSS with the given hash flags and key",
    )
    parser.add_argument(
        "--rss-hash",
        type=_dpdk_rss_hash_arg,
        default=0,
        metavar="FLAGS",
        help=(
            "comma-separated RSS hashes: "
            + ", ".join(RSS_HASH_NAMES)
        ),
    )
    parser.add_argument(
        "--rss-key",
        type=_dpdk_rss_key_arg,
        default=DEFAULT_RSS_KEY,
        metavar="HEX",
        help="40-byte RSS hash key in hex (default: DPDK key)",
    )
    parser.add_argument(
        "--port-socket",
        type=int,
        default=0,
        metavar="ID",
        help="port/queue socket id, -1 for any (default: 0)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="firebreak",
        description="Firebreak: GPU-accelerated firewall/IDS fast path tools",
    )
    parser.add_argument(
        "--version", action="version", version=f"firebreak {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    pcap_parser = subparsers.add_parser(
        "pcap",
        help="replay a classic pcap through the CPU reference classifier",
    )
    pcap_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    pcap_parser.add_argument(
        "--reload",
        action="append",
        type=_reload_spec,
        default=None,
        metavar="INDEX=FILE",
        help=(
            "stage and activate a new rules file before packet INDEX "
            "(repeatable)"
        ),
    )
    pcap_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with verdicts and counters",
    )
    pcap_parser.add_argument("pcap", metavar="PCAP", help="classic pcap file to replay")

    bench_parser = subparsers.add_parser(
        "bench",
        help="benchmark CPU reference replay throughput for a pcap",
    )
    bench_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    bench_parser.add_argument(
        "--repeat",
        type=_positive_int,
        default=3,
        metavar="N",
        help="timed replay runs to record (default: 3)",
    )
    bench_parser.add_argument(
        "--warmup",
        type=_nonnegative_int,
        default=1,
        metavar="N",
        help="untimed warmup replays before measuring (default: 1)",
    )
    bench_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with timings and counters",
    )
    bench_parser.add_argument("pcap", metavar="PCAP", help="classic pcap file to replay")

    bench_suite_parser = subparsers.add_parser(
        "bench-suite",
        help="check benchmark reports against baseline regression thresholds",
    )
    bench_suite_parser.add_argument(
        "--suite",
        "-s",
        required=True,
        metavar="FILE",
        help="YAML benchmark suite manifest",
    )
    bench_suite_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with check results",
    )
    _add_stage_export_arguments(bench_suite_parser)

    flows_parser = subparsers.add_parser(
        "flows",
        help="replay a classic pcap through the CPU reference flow table",
    )
    flows_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with flow updates and flows",
    )
    _add_stage_export_arguments(flows_parser)
    _add_serve_arguments(flows_parser)
    flows_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to replay"
    )

    nat_parser = subparsers.add_parser(
        "nat",
        help="replay a classic pcap through the CPU reference NAT stage",
    )
    nat_parser.add_argument(
        "--nat", "-n", required=True, metavar="FILE", help="YAML NAT rules file"
    )
    nat_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with translations and mappings",
    )
    _add_stage_export_arguments(nat_parser)
    _add_serve_arguments(nat_parser)
    nat_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to replay"
    )

    scan_parser = subparsers.add_parser(
        "scan",
        help="scan packet payloads in a classic pcap for signatures",
    )
    scan_parser.add_argument(
        "--signatures", "-s", required=True, metavar="FILE", help="YAML signature file"
    )
    scan_parser.add_argument(
        "--alerts",
        metavar="FILE",
        help="write JSON Lines alert records to FILE",
    )
    scan_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with matches, alerts and counters",
    )
    scan_parser.add_argument(
        "--engine",
        choices=("cpu", "gpu"),
        default="cpu",
        help="signature scanning engine (default: cpu)",
    )
    scan_parser.add_argument(
        "--batch-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="packets per GPU batch (default: 256)",
    )
    scan_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block for --engine gpu (default: 256)",
    )
    _add_stage_export_arguments(scan_parser)
    _add_serve_arguments(scan_parser)
    scan_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to scan"
    )

    stream_scan_parser = subparsers.add_parser(
        "stream-scan",
        help="reassemble TCP streams in a classic pcap and scan them for signatures",
    )
    stream_scan_parser.add_argument(
        "--signatures",
        "-s",
        required=True,
        metavar="FILE",
        help="YAML signature file",
    )
    stream_scan_parser.add_argument(
        "--alerts",
        metavar="FILE",
        help="write JSON Lines alert records to FILE",
    )
    stream_scan_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with stream matches, alerts and counters",
    )
    _add_stage_export_arguments(stream_scan_parser)
    _add_serve_arguments(stream_scan_parser)
    stream_scan_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to scan"
    )

    live_apply_parser = subparsers.add_parser(
        "live-apply",
        help="apply fail-closed live verdicts to a classic pcap in batches",
    )
    live_apply_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    live_apply_parser.add_argument(
        "--engine",
        choices=("cpu", "gpu"),
        default="cpu",
        help="classification engine (default: cpu)",
    )
    live_apply_parser.add_argument(
        "--batch-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="frames per batch (default: 256)",
    )
    live_apply_parser.add_argument(
        "--max-inflight",
        type=_positive_int,
        default=4,
        metavar="N",
        help="maximum queued batches before backpressure (default: 4)",
    )
    live_apply_parser.add_argument(
        "--quarantine-after",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "latch fail-closed quarantine after N consecutive classifier "
            "faults (default: disabled)"
        ),
    )
    live_apply_parser.add_argument(
        "--reload",
        action="append",
        type=_reload_spec,
        default=None,
        metavar="INDEX=FILE",
        help=(
            "stage and activate a new rules file at the batch boundary "
            "containing packet INDEX (repeatable)"
        ),
    )
    live_apply_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block for --engine gpu (default: 256)",
    )
    live_apply_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with decisions and metrics",
    )
    live_apply_parser.add_argument(
        "--prometheus",
        metavar="FILE",
        help="write live-path metrics in Prometheus text format to FILE",
    )
    live_apply_parser.add_argument(
        "--dashboard",
        metavar="FILE",
        help="write a static HTML metrics dashboard to FILE",
    )
    live_apply_parser.add_argument(
        "--otlp-file",
        metavar="FILE",
        help="write the OTLP/HTTP JSON metrics request body to FILE",
    )
    live_apply_parser.add_argument(
        "--otlp-endpoint",
        type=_otlp_endpoint,
        default=None,
        metavar="URL",
        help="POST the OTLP/HTTP JSON metrics request to URL",
    )
    live_apply_parser.add_argument(
        "--otlp-header",
        action="append",
        type=_header_spec,
        default=None,
        metavar="NAME=VALUE",
        help="extra HTTP header for --otlp-endpoint (repeatable)",
    )
    _add_serve_arguments(live_apply_parser)
    live_apply_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to replay"
    )

    ingest_parser = subparsers.add_parser(
        "ingest",
        help="replay a pcap through the bounded ingress ring and live path",
    )
    ingest_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    ingest_parser.add_argument(
        "--engine",
        choices=("cpu", "gpu"),
        default="cpu",
        help="classification engine (default: cpu)",
    )
    ingest_parser.add_argument(
        "--batch-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="frames per ring batch (default: 256)",
    )
    ingest_parser.add_argument(
        "--ring-capacity",
        type=_positive_int,
        default=1024,
        metavar="N",
        help="bounded ingress ring capacity in frames (default: 1024)",
    )
    ingest_parser.add_argument(
        "--max-inflight",
        type=_positive_int,
        default=4,
        metavar="N",
        help="maximum queued batches before backpressure (default: 4)",
    )
    ingest_parser.add_argument(
        "--quarantine-after",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "latch fail-closed quarantine after N consecutive classifier "
            "faults (default: disabled)"
        ),
    )
    ingest_parser.add_argument(
        "--pipeline",
        choices=("serial", "threaded"),
        default="serial",
        help="ingestion pump: serial or producer/consumer (default: serial)",
    )
    ingest_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block for --engine gpu (default: 256)",
    )
    ingest_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with decisions, ring and live metrics",
    )
    _add_stage_export_arguments(ingest_parser)
    _add_serve_arguments(ingest_parser)
    ingest_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to replay"
    )

    xdp_parser = subparsers.add_parser(
        "xdp-replay",
        help="replay a pcap through the modelled AF_XDP UMEM/ring path",
    )
    xdp_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    xdp_parser.add_argument(
        "--engine",
        choices=("cpu", "gpu"),
        default="cpu",
        help="classification engine (default: cpu)",
    )
    xdp_parser.add_argument(
        "--batch-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="frames per ring batch (default: 256)",
    )
    xdp_parser.add_argument(
        "--ring-capacity",
        type=_positive_int,
        default=1024,
        metavar="N",
        help="bounded ingress ring capacity in frames (default: 1024)",
    )
    xdp_parser.add_argument(
        "--max-inflight",
        type=_positive_int,
        default=4,
        metavar="N",
        help="maximum queued batches before backpressure (default: 4)",
    )
    xdp_parser.add_argument(
        "--quarantine-after",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "latch fail-closed quarantine after N consecutive classifier "
            "faults (default: disabled)"
        ),
    )
    xdp_parser.add_argument(
        "--verdict-map-slots",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "route decisions through the XDP verdict map and action shim "
            "with N slots (default: disabled)"
        ),
    )
    xdp_parser.add_argument(
        "--chunk-size",
        type=_positive_int,
        default=2048,
        metavar="N",
        help="UMEM chunk size in bytes (default: 2048)",
    )
    xdp_parser.add_argument(
        "--chunks",
        type=_positive_int,
        default=256,
        metavar="N",
        help="UMEM chunk count (default: 256)",
    )
    xdp_parser.add_argument(
        "--rx-ring-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="FILL/RX ring size, a power of two (default: 64)",
    )
    xdp_parser.add_argument(
        "--tx-ring-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="TX/COMPLETION ring size, a power of two (default: 64)",
    )
    xdp_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block for --engine gpu (default: 256)",
    )
    xdp_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with decisions, xdp, ring, and live metrics",
    )
    _add_stage_export_arguments(xdp_parser)
    _add_serve_arguments(xdp_parser)
    xdp_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to replay"
    )

    xdp_adapter_parser = subparsers.add_parser(
        "xdp-adapter",
        help=(
            "replay a pcap through the AF_XDP pump adapter over a "
            "simulated kernel"
        ),
    )
    xdp_adapter_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    xdp_adapter_parser.add_argument(
        "--engine",
        choices=("cpu", "gpu"),
        default="cpu",
        help="classification engine (default: cpu)",
    )
    xdp_adapter_parser.add_argument(
        "--batch-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="frames per adapter receive (default: 256)",
    )
    xdp_adapter_parser.add_argument(
        "--max-polls",
        type=_positive_int,
        default=1000,
        metavar="N",
        help="maximum adapter receives before stopping (default: 1000)",
    )
    xdp_adapter_parser.add_argument(
        "--idle-polls",
        type=_positive_int,
        default=1,
        metavar="N",
        help=(
            "consecutive empty receives that exhaust the source "
            "(default: 1)"
        ),
    )
    xdp_adapter_parser.add_argument(
        "--max-inflight",
        type=_positive_int,
        default=4,
        metavar="N",
        help="maximum queued batches before backpressure (default: 4)",
    )
    xdp_adapter_parser.add_argument(
        "--reload",
        action="append",
        type=_reload_spec,
        default=None,
        metavar="INDEX=FILE",
        help=(
            "stage and activate a new rules file at the adapter batch "
            "boundary containing frame INDEX (repeatable)"
        ),
    )
    xdp_adapter_parser.add_argument(
        "--quarantine-after",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "latch fail-closed quarantine after N consecutive classifier "
            "faults (default: disabled)"
        ),
    )
    xdp_adapter_parser.add_argument(
        "--verdict-map-slots",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "route decisions through the XDP verdict map and action shim "
            "with N slots (default: disabled)"
        ),
    )
    xdp_adapter_parser.add_argument(
        "--verdict-program",
        action="store_true",
        help=(
            "route decisions through the loaded eBPF verdict program "
            "over a simulated bpf() kernel (uses --verdict-map-slots "
            "for the map size, default: 256; reloads the program per "
            "policy generation with --reload)"
        ),
    )
    xdp_adapter_parser.add_argument(
        "--chunk-size",
        type=_positive_int,
        default=2048,
        metavar="N",
        help="UMEM chunk size in bytes (default: 2048)",
    )
    xdp_adapter_parser.add_argument(
        "--chunks",
        type=_positive_int,
        default=256,
        metavar="N",
        help="UMEM chunk count (default: 256)",
    )
    xdp_adapter_parser.add_argument(
        "--rx-ring-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="FILL/RX ring size, a power of two (default: 64)",
    )
    xdp_adapter_parser.add_argument(
        "--tx-ring-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="TX/COMPLETION ring size, a power of two (default: 64)",
    )
    xdp_adapter_parser.add_argument(
        "--segment-bytes",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "enable AF_XDP multi-buffer (XDP_USE_SG) and deliver each RX "
            "frame in UMEM chunks of at most N bytes (default: disabled)"
        ),
    )
    xdp_adapter_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block for --engine gpu (default: 256)",
    )
    xdp_adapter_parser.add_argument(
        "--json",
        action="store_true",
        help=(
            "emit one JSON document with decisions, live, adapter, pump, "
            "and simulated-kernel metrics"
        ),
    )
    _add_stage_export_arguments(xdp_adapter_parser)
    _add_serve_arguments(xdp_adapter_parser)
    xdp_adapter_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to replay"
    )

    xdp_apply_parser = subparsers.add_parser(
        "xdp-apply",
        help=(
            "replay a pcap through the modelled XDP verdict map and "
            "action shim"
        ),
    )
    xdp_apply_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    xdp_apply_parser.add_argument(
        "--engine",
        choices=("cpu", "gpu"),
        default="cpu",
        help="classification engine (default: cpu)",
    )
    xdp_apply_parser.add_argument(
        "--batch-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="frames per classifier batch (default: 256)",
    )
    xdp_apply_parser.add_argument(
        "--map-slots",
        type=_positive_int,
        default=256,
        metavar="N",
        help="XDP verdict map slots (default: 256)",
    )
    xdp_apply_parser.add_argument(
        "--max-inflight",
        type=_positive_int,
        default=4,
        metavar="N",
        help="maximum queued batches before backpressure (default: 4)",
    )
    xdp_apply_parser.add_argument(
        "--quarantine-after",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "latch fail-closed quarantine after N consecutive classifier "
            "faults (default: disabled)"
        ),
    )
    xdp_apply_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block for --engine gpu (default: 256)",
    )
    xdp_apply_parser.add_argument(
        "--json",
        action="store_true",
        help=(
            "emit one JSON document with actions, xdp action, and live "
            "metrics"
        ),
    )
    _add_stage_export_arguments(xdp_apply_parser)
    _add_serve_arguments(xdp_apply_parser)
    xdp_apply_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to replay"
    )

    xdp_config_parser = subparsers.add_parser(
        "xdp-config",
        help="plan an AF_XDP socket setup from the kernel UAPI ABI",
    )
    xdp_config_parser.add_argument(
        "--ifindex",
        type=_positive_int,
        default=1,
        metavar="N",
        help="network interface index for bind (default: 1)",
    )
    xdp_config_parser.add_argument(
        "--queue",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="RX queue id for bind (default: 0)",
    )
    xdp_config_parser.add_argument(
        "--chunk-size",
        type=_positive_int,
        default=2048,
        metavar="N",
        help="UMEM chunk size in bytes (default: 2048)",
    )
    xdp_config_parser.add_argument(
        "--chunks",
        type=_positive_int,
        default=256,
        metavar="N",
        help="UMEM chunk count (default: 256)",
    )
    xdp_config_parser.add_argument(
        "--headroom",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="UMEM headroom in bytes (default: 0)",
    )
    xdp_config_parser.add_argument(
        "--rx-ring-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="FILL/RX ring size, a power of two (default: 64)",
    )
    xdp_config_parser.add_argument(
        "--tx-ring-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="TX/COMPLETION ring size, a power of two (default: 64)",
    )
    xdp_config_parser.add_argument(
        "--umem-addr",
        type=_nonnegative_int,
        default=0,
        metavar="ADDR",
        help="UMEM base address, page aligned (default: 0)",
    )
    xdp_config_parser.add_argument(
        "--page-size",
        type=_positive_int,
        default=4096,
        metavar="N",
        help="host page size, a power of two (default: 4096)",
    )
    xdp_config_parser.add_argument(
        "--bind-flags",
        type=_bind_flags_arg,
        default=None,
        metavar="FLAGS",
        help=(
            "comma-separated bind flags: shared-umem, copy, zerocopy, "
            "need-wakeup, sg (default: copy)"
        ),
    )
    xdp_config_parser.add_argument(
        "--shared-umem-fd",
        type=_nonnegative_int,
        default=0,
        metavar="FD",
        help="shared UMEM socket fd for XDP_SHARED_UMEM (default: 0)",
    )
    xdp_config_parser.add_argument(
        "--umem-flags",
        type=_umem_flags_arg,
        default=None,
        metavar="FLAGS",
        help=(
            "comma-separated UMEM flags: unaligned, tx-sw-csum, "
            "tx-metadata (default: none)"
        ),
    )
    xdp_config_parser.add_argument(
        "--tx-metadata-len",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="per-chunk TX metadata bytes, multiple of 8 (default: 0)",
    )
    xdp_config_parser.add_argument(
        "--umem-reg-version",
        type=int,
        choices=(1, 2),
        default=2,
        help="xdp_umem_reg struct version to encode (default: 2)",
    )
    xdp_config_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the socket setup plan",
    )

    xdp_exec_parser = subparsers.add_parser(
        "xdp-exec",
        help="execute the AF_XDP socket setup plan (Linux or --dry-run)",
    )
    xdp_exec_parser.add_argument(
        "--ifindex",
        type=_positive_int,
        default=1,
        metavar="N",
        help="network interface index for bind (default: 1)",
    )
    xdp_exec_parser.add_argument(
        "--queue",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="RX queue id for bind (default: 0)",
    )
    xdp_exec_parser.add_argument(
        "--chunk-size",
        type=_positive_int,
        default=2048,
        metavar="N",
        help="UMEM chunk size in bytes (default: 2048)",
    )
    xdp_exec_parser.add_argument(
        "--chunks",
        type=_positive_int,
        default=256,
        metavar="N",
        help="UMEM chunk count (default: 256)",
    )
    xdp_exec_parser.add_argument(
        "--headroom",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="UMEM headroom in bytes (default: 0)",
    )
    xdp_exec_parser.add_argument(
        "--rx-ring-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="FILL/RX ring size, a power of two (default: 64)",
    )
    xdp_exec_parser.add_argument(
        "--tx-ring-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="TX/COMPLETION ring size, a power of two (default: 64)",
    )
    xdp_exec_parser.add_argument(
        "--umem-addr",
        type=_nonnegative_int,
        default=0,
        metavar="ADDR",
        help="UMEM base address, page aligned (default: 0)",
    )
    xdp_exec_parser.add_argument(
        "--page-size",
        type=_positive_int,
        default=4096,
        metavar="N",
        help="host page size, a power of two (default: 4096)",
    )
    xdp_exec_parser.add_argument(
        "--bind-flags",
        type=_bind_flags_arg,
        default=None,
        metavar="FLAGS",
        help=(
            "comma-separated bind flags: shared-umem, copy, zerocopy, "
            "need-wakeup, sg (default: copy)"
        ),
    )
    xdp_exec_parser.add_argument(
        "--shared-umem-fd",
        type=_nonnegative_int,
        default=0,
        metavar="FD",
        help="shared UMEM socket fd for XDP_SHARED_UMEM (default: 0)",
    )
    xdp_exec_parser.add_argument(
        "--umem-flags",
        type=_umem_flags_arg,
        default=None,
        metavar="FLAGS",
        help=(
            "comma-separated UMEM flags: unaligned, tx-sw-csum, "
            "tx-metadata (default: none)"
        ),
    )
    xdp_exec_parser.add_argument(
        "--tx-metadata-len",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="per-chunk TX metadata bytes, multiple of 8 (default: 0)",
    )
    xdp_exec_parser.add_argument(
        "--umem-reg-version",
        type=int,
        choices=(1, 2),
        default=2,
        help="xdp_umem_reg struct version to encode (default: 2)",
    )
    xdp_exec_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="resolve the setup without syscalls (works on any host)",
    )
    xdp_exec_parser.add_argument(
        "--query-statistics",
        action="store_true",
        help="query XDP_STATISTICS after bind and include the counters",
    )
    xdp_exec_parser.add_argument(
        "--query-options",
        action="store_true",
        help="query XDP_OPTIONS after bind and include the socket flags",
    )
    xdp_exec_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the socket setup plan",
    )

    bpf_plan_parser = subparsers.add_parser(
        "bpf-plan",
        help="plan the bpf() syscalls that load the XDP verdict map/program",
    )
    bpf_plan_parser.add_argument(
        "--ifindex",
        type=_positive_int,
        default=1,
        metavar="N",
        help="network interface index for the XDP link (default: 1)",
    )
    bpf_plan_parser.add_argument(
        "--map-slots",
        type=_positive_int,
        default=256,
        metavar="N",
        help="verdict map slots, a power of two (default: 256)",
    )
    bpf_plan_parser.add_argument(
        "--value-size",
        type=_positive_int,
        default=16,
        metavar="N",
        help="verdict map value size in bytes (default: 16)",
    )
    bpf_plan_parser.add_argument(
        "--map-flags",
        type=_map_flags_arg,
        default=None,
        metavar="FLAGS",
        help=(
            "comma-separated map flags: no-prealloc, numa-node, rdonly, "
            "wronly, mmapable (default: none)"
        ),
    )
    bpf_plan_parser.add_argument(
        "--map-name",
        default="firebreak_vmap",
        metavar="NAME",
        help=(
            "BPF map name, up to 15 ASCII characters "
            "(default: firebreak_vmap)"
        ),
    )
    bpf_plan_parser.add_argument(
        "--program",
        metavar="FILE",
        help=(
            "file with raw eBPF instruction bytes "
            "(8 bytes per instruction)"
        ),
    )
    bpf_plan_parser.add_argument(
        "--insn-count",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "program instruction count when --program is not given "
            "(default: 1)"
        ),
    )
    bpf_plan_parser.add_argument(
        "--license",
        default="GPL",
        metavar="TEXT",
        help="license string the kernel sees for the program (default: GPL)",
    )
    bpf_plan_parser.add_argument(
        "--prog-name",
        default="firebreak_xdp",
        metavar="NAME",
        help=(
            "BPF program name, up to 15 ASCII characters "
            "(default: firebreak_xdp)"
        ),
    )
    bpf_plan_parser.add_argument(
        "--prog-flags",
        type=_prog_flags_arg,
        default=None,
        metavar="FLAGS",
        help=(
            "comma-separated program flags: strict-alignment, "
            "any-alignment, test-state-freq, sleepable (default: none)"
        ),
    )
    bpf_plan_parser.add_argument(
        "--insns-addr",
        type=_nonnegative_int,
        default=0,
        metavar="ADDR",
        help="userspace address of the instruction buffer (default: 0)",
    )
    bpf_plan_parser.add_argument(
        "--license-addr",
        type=_nonnegative_int,
        default=0,
        metavar="ADDR",
        help="userspace address of the license string (default: 0)",
    )
    bpf_plan_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the load plan",
    )

    bpf_exec_parser = subparsers.add_parser(
        "bpf-exec",
        help="execute the bpf() load of the XDP verdict map/program on Linux",
    )
    bpf_exec_parser.add_argument(
        "--ifindex",
        type=_positive_int,
        default=1,
        metavar="N",
        help="network interface index for the XDP link (default: 1)",
    )
    bpf_exec_parser.add_argument(
        "--map-slots",
        type=_positive_int,
        default=256,
        metavar="N",
        help="verdict map slots, a power of two (default: 256)",
    )
    bpf_exec_parser.add_argument(
        "--value-size",
        type=_positive_int,
        default=16,
        metavar="N",
        help="verdict map value size in bytes (default: 16)",
    )
    bpf_exec_parser.add_argument(
        "--map-flags",
        type=_map_flags_arg,
        default=None,
        metavar="FLAGS",
        help=(
            "comma-separated map flags: no-prealloc, numa-node, rdonly, "
            "wronly, mmapable (default: none)"
        ),
    )
    bpf_exec_parser.add_argument(
        "--map-name",
        default="firebreak_vmap",
        metavar="NAME",
        help=(
            "BPF map name, up to 15 ASCII characters "
            "(default: firebreak_vmap)"
        ),
    )
    bpf_exec_parser.add_argument(
        "--program",
        metavar="FILE",
        help="file with raw eBPF instruction bytes (required for bpf-exec)",
    )
    bpf_exec_parser.add_argument(
        "--license",
        default="GPL",
        metavar="TEXT",
        help="license string the kernel sees for the program (default: GPL)",
    )
    bpf_exec_parser.add_argument(
        "--prog-name",
        default="firebreak_xdp",
        metavar="NAME",
        help=(
            "BPF program name, up to 15 ASCII characters "
            "(default: firebreak_xdp)"
        ),
    )
    bpf_exec_parser.add_argument(
        "--prog-flags",
        type=_prog_flags_arg,
        default=None,
        metavar="FLAGS",
        help=(
            "comma-separated program flags: strict-alignment, "
            "any-alignment, test-state-freq, sleepable (default: none)"
        ),
    )
    bpf_exec_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="resolve the load and buffers without issuing bpf() syscalls",
    )
    bpf_exec_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the executed load",
    )

    bpf_info_parser = subparsers.add_parser(
        "bpf-info",
        help=(
            "decode bpf_map_info/bpf_prog_info, check verdict identity, "
            "and plan bpf() pinning"
        ),
    )
    bpf_info_parser.add_argument(
        "--map-info-hex",
        metavar="HEX",
        help=(
            "hex-encoded 88-byte struct bpf_map_info returned by "
            "BPF_OBJ_GET_INFO_BY_FD"
        ),
    )
    bpf_info_parser.add_argument(
        "--prog-info-hex",
        metavar="HEX",
        help=(
            "hex-encoded 232-byte struct bpf_prog_info returned by "
            "BPF_OBJ_GET_INFO_BY_FD"
        ),
    )
    bpf_info_parser.add_argument(
        "--pin-map",
        metavar="PATH",
        help="bpffs path to plan BPF_OBJ_PIN for the loaded verdict map",
    )
    bpf_info_parser.add_argument(
        "--pin-prog",
        metavar="PATH",
        help="bpffs path to plan BPF_OBJ_PIN for the verdict program",
    )
    bpf_info_parser.add_argument(
        "--get-path",
        metavar="PATH",
        help="bpffs path to plan BPF_OBJ_GET for a pinned object",
    )
    bpf_info_parser.add_argument(
        "--ifindex",
        type=_positive_int,
        default=1,
        metavar="N",
        help="network interface index in the verdict plan (default: 1)",
    )
    bpf_info_parser.add_argument(
        "--map-slots",
        type=_positive_int,
        default=DEFAULT_XDP_MAP_SLOTS,
        metavar="N",
        help="expected verdict map slots, a power of two (default: 256)",
    )
    bpf_info_parser.add_argument(
        "--value-size",
        type=_positive_int,
        default=16,
        metavar="N",
        help="expected verdict map value size in bytes (default: 16)",
    )
    bpf_info_parser.add_argument(
        "--map-name",
        default="firebreak_vmap",
        metavar="NAME",
        help=(
            "expected verdict map name, up to 15 ASCII characters "
            "(default: firebreak_vmap)"
        ),
    )
    bpf_info_parser.add_argument(
        "--prog-name",
        default="firebreak_xdp",
        metavar="NAME",
        help=(
            "expected verdict program name, up to 15 ASCII characters "
            "(default: firebreak_xdp)"
        ),
    )
    bpf_info_parser.add_argument(
        "--insn-count",
        type=_positive_int,
        default=None,
        metavar="N",
        help="expected verdict program instruction count (default: 1)",
    )
    bpf_info_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the decoded object info",
    )

    xdp_program_parser = subparsers.add_parser(
        "xdp-program",
        help="assemble the eBPF XDP verdict program and print it",
    )
    xdp_program_parser.add_argument(
        "--map-fd",
        type=_nonnegative_int,
        default=0,
        metavar="FD",
        help="verdict map file descriptor placeholder (default: 0)",
    )
    xdp_program_parser.add_argument(
        "--map-slots",
        type=_positive_int,
        default=256,
        metavar="N",
        help="verdict map slots, a power of two (default: 256)",
    )
    xdp_program_parser.add_argument(
        "--generation",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="policy generation the program accepts (default: 0)",
    )
    xdp_program_parser.add_argument(
        "--output",
        metavar="FILE",
        help=(
            "write raw eBPF instruction bytes to FILE for "
            "bpf-plan/bpf-exec"
        ),
    )
    xdp_program_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the verdict program",
    )

    xdp_load_parser = subparsers.add_parser(
        "xdp-load",
        help=(
            "load the XDP verdict program with the real verdict-map fd "
            "patched in"
        ),
    )
    xdp_load_parser.add_argument(
        "--ifindex",
        type=_positive_int,
        default=1,
        metavar="N",
        help="network interface index for the XDP link (default: 1)",
    )
    xdp_load_parser.add_argument(
        "--map-slots",
        type=_positive_int,
        default=256,
        metavar="N",
        help="verdict map slots, a power of two (default: 256)",
    )
    xdp_load_parser.add_argument(
        "--generation",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="policy generation the program accepts (default: 0)",
    )
    xdp_load_parser.add_argument(
        "--map-flags",
        type=_map_flags_arg,
        default=None,
        metavar="FLAGS",
        help=(
            "comma-separated map flags: no-prealloc, numa-node, rdonly, "
            "wronly, mmapable (default: none)"
        ),
    )
    xdp_load_parser.add_argument(
        "--map-name",
        default="firebreak_vmap",
        metavar="NAME",
        help=(
            "BPF map name, up to 15 ASCII characters "
            "(default: firebreak_vmap)"
        ),
    )
    xdp_load_parser.add_argument(
        "--license",
        default="GPL",
        metavar="TEXT",
        help="license string the kernel sees for the program (default: GPL)",
    )
    xdp_load_parser.add_argument(
        "--prog-name",
        default="firebreak_xdp",
        metavar="NAME",
        help=(
            "BPF program name, up to 15 ASCII characters "
            "(default: firebreak_xdp)"
        ),
    )
    xdp_load_parser.add_argument(
        "--prog-flags",
        type=_prog_flags_arg,
        default=None,
        metavar="FLAGS",
        help=(
            "comma-separated program flags: strict-alignment, "
            "any-alignment, test-state-freq, sleepable (default: none)"
        ),
    )
    xdp_load_parser.add_argument(
        "--verify",
        action="store_true",
        help=(
            "run the static eBPF verdict-program verifier on the template "
            "and the map-fd-patched program before bpf() syscalls"
        ),
    )
    xdp_load_parser.add_argument(
        "--dry-run",
        action="store_true",
        help=("resolve the load and map-fd patch without issuing bpf() syscalls"),
    )
    xdp_load_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the loaded verdict program",
    )

    xdp_verify_parser = subparsers.add_parser(
        "xdp-verify",
        help="statically verify an eBPF XDP verdict program",
    )
    xdp_verify_parser.add_argument(
        "--program",
        metavar="FILE",
        help=(
            "raw eBPF instruction bytes to verify "
            "(default: emit the standard verdict program)"
        ),
    )
    xdp_verify_parser.add_argument(
        "--map-fd",
        type=_nonnegative_int,
        default=0,
        metavar="FD",
        help=("verdict map fd used when emitting the standard program (default: 0)"),
    )
    xdp_verify_parser.add_argument(
        "--map-slots",
        type=_positive_int,
        default=256,
        metavar="N",
        help="verdict map slots, a power of two (default: 256)",
    )
    xdp_verify_parser.add_argument(
        "--generation",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="policy generation the program accepts (default: 0)",
    )
    xdp_verify_parser.add_argument(
        "--expect-map-fd",
        type=_nonnegative_int,
        default=None,
        metavar="FD",
        help="require every ld_map reference to use this map fd",
    )
    xdp_verify_parser.add_argument(
        "--value-size",
        type=_positive_int,
        default=16,
        metavar="N",
        help="map value size used for map-value bounds checks (default: 16)",
    )
    xdp_verify_parser.add_argument(
        "--max-insns",
        type=_positive_int,
        default=None,
        metavar="N",
        help="instruction-count limit (default: verifier default)",
    )
    xdp_verify_parser.add_argument(
        "--allow-return",
        default="pass,drop",
        metavar="LIST",
        help=(
            "comma-separated XDP actions every exit may return: aborted, "
            "drop, pass, tx, redirect, or integer codes, or 'any' "
            "(default: pass,drop)"
        ),
    )
    xdp_verify_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the verification result",
    )

    dpdk_plan_parser = subparsers.add_parser(
        "dpdk-plan",
        help="build the DPDK EAL/mempool/port bring-up plan",
    )
    _add_dpdk_bringup_arguments(dpdk_plan_parser)
    dpdk_plan_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the bring-up plan",
    )

    dpdk_exec_parser = subparsers.add_parser(
        "dpdk-exec",
        help="execute the DPDK bring-up plan against the simulated runtime",
    )
    _add_dpdk_bringup_arguments(dpdk_exec_parser)
    dpdk_exec_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="render the bring-up plan without executing it",
    )
    dpdk_exec_parser.add_argument(
        "--avail-ports",
        type=_nonnegative_int,
        default=None,
        metavar="N",
        help="simulated ethdev port count (default: derived from the plan)",
    )
    dpdk_exec_parser.add_argument(
        "--fault",
        action="append",
        type=_dpdk_fault_arg,
        default=[],
        metavar="OP[:ERRNO]",
        help=(
            "inject a simulated runtime failure for OP with an optional "
            "Linux errno name or nonzero integer, e.g. "
            "rte_eth_dev_start:ENODEV (repeatable; default EIO)"
        ),
    )
    dpdk_exec_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the executed bring-up",
    )

    dpdk_burst_parser = subparsers.add_parser(
        "dpdk-burst",
        help=(
            "bring up a simulated DPDK port and replay a pcap through "
            "runtime RX/TX bursts"
        ),
    )
    _add_dpdk_bringup_arguments(dpdk_burst_parser)
    dpdk_burst_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    dpdk_burst_parser.add_argument(
        "--engine",
        choices=("cpu", "gpu"),
        default="cpu",
        help="classification engine (default: cpu)",
    )
    dpdk_burst_parser.add_argument(
        "--batch-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="frames per ring batch (default: 256)",
    )
    dpdk_burst_parser.add_argument(
        "--ring-capacity",
        type=_positive_int,
        default=1024,
        metavar="N",
        help="bounded ingress ring capacity in frames (default: 1024)",
    )
    dpdk_burst_parser.add_argument(
        "--max-inflight",
        type=_positive_int,
        default=4,
        metavar="N",
        help="maximum queued batches before backpressure (default: 4)",
    )
    dpdk_burst_parser.add_argument(
        "--quarantine-after",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "latch fail-closed quarantine after N consecutive classifier "
            "faults (default: disabled)"
        ),
    )
    dpdk_burst_parser.add_argument(
        "--mbuf-segments",
        type=_positive_int,
        default=1,
        metavar="N",
        help=(
            "maximum mbuf segments chained per frame for jumbo "
            "frames (default: 1)"
        ),
    )
    dpdk_burst_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block for --engine gpu (default: 256)",
    )
    dpdk_burst_parser.add_argument(
        "--avail-ports",
        type=_nonnegative_int,
        default=None,
        metavar="N",
        help="simulated ethdev port count (default: derived from the plan)",
    )
    dpdk_burst_parser.add_argument(
        "--fault",
        action="append",
        type=_dpdk_fault_arg,
        default=[],
        metavar="OP[:ERRNO]",
        help=(
            "inject a simulated runtime failure for OP with an optional "
            "Linux errno name or nonzero integer (repeatable; default EIO)"
        ),
    )
    dpdk_burst_parser.add_argument(
        "--json",
        action="store_true",
        help=(
            "emit one JSON document with decisions, dpdk_burst, ring, "
            "and live metrics"
        ),
    )
    _add_stage_export_arguments(dpdk_burst_parser)
    _add_serve_arguments(dpdk_burst_parser)
    dpdk_burst_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to replay"
    )

    dpdk_reta_parser = subparsers.add_parser(
        "dpdk-reta",
        help="build a DPDK RSS redirection table (RETA) update plan",
    )
    dpdk_reta_parser.add_argument(
        "--port",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="port id (default: 0)",
    )
    dpdk_reta_parser.add_argument(
        "--rx-queues",
        type=_positive_int,
        default=2,
        metavar="N",
        help="RX queue count (default: 2)",
    )
    dpdk_reta_parser.add_argument(
        "--reta-size",
        type=_positive_int,
        default=128,
        metavar="N",
        help="redirection table entries, power of two (default: 128)",
    )
    reta_source = dpdk_reta_parser.add_mutually_exclusive_group()
    reta_source.add_argument(
        "--entries",
        type=_dpdk_reta_entries_arg,
        default=None,
        metavar="Q,Q,...",
        help="explicit RX queue index per RETA entry",
    )
    reta_source.add_argument(
        "--weights",
        type=_dpdk_reta_weights_arg,
        default=None,
        metavar="W,W,...",
        help="per-RX-queue weights for a weighted RETA",
    )
    dpdk_reta_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the RETA update plan",
    )

    dpdk_rss_parser = subparsers.add_parser(
        "dpdk-rss",
        help="build a DPDK RSS hash key and hash function update plan",
    )
    dpdk_rss_parser.add_argument(
        "--port",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="port id (default: 0)",
    )
    rss_key_group = dpdk_rss_parser.add_mutually_exclusive_group()
    rss_key_group.add_argument(
        "--rss-key",
        type=_dpdk_rss_key_arg,
        default=None,
        metavar="HEX",
        help="40-byte RSS hash key in hex (default: DPDK key)",
    )
    rss_key_group.add_argument(
        "--key-seed",
        default=None,
        metavar="TEXT",
        help="derive the 40-byte key deterministically from TEXT",
    )
    rss_key_group.add_argument(
        "--random-key",
        action="store_true",
        help="draw a random 40-byte key from the OS entropy source",
    )
    dpdk_rss_parser.add_argument(
        "--rss-hash",
        type=_dpdk_rss_hash_arg,
        default=DEFAULT_RSS_HF,
        metavar="FLAGS",
        help="comma-separated RSS hashes (default: tcp-ipv4,udp-ipv4)",
    )
    dpdk_rss_parser.add_argument(
        "--rss-caps",
        type=_dpdk_rss_hash_arg,
        default=None,
        metavar="FLAGS",
        help="supported RSS hash mask reported by the port",
    )
    dpdk_rss_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the RSS hash update plan",
    )

    dpdk_stats_parser = subparsers.add_parser(
        "dpdk-stats",
        help="plan and decode DPDK port statistics and link status queries",
    )
    dpdk_stats_parser.add_argument(
        "--port",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="port id (default: 0)",
    )
    dpdk_stats_parser.add_argument(
        "--reset-stats",
        action="store_true",
        help="include rte_eth_stats_reset before reading the counters",
    )
    dpdk_stats_parser.add_argument(
        "--link-nowait",
        action="store_true",
        help="use rte_eth_link_get_nowait instead of the blocking call",
    )
    dpdk_stats_parser.add_argument(
        "--stats-hex",
        default=None,
        metavar="HEX",
        help="704-byte rte_eth_stats snapshot in hex to decode",
    )
    dpdk_stats_parser.add_argument(
        "--stats-prev-hex",
        default=None,
        metavar="HEX",
        help="previous rte_eth_stats snapshot in hex for a delta",
    )
    dpdk_stats_parser.add_argument(
        "--link-hex",
        default=None,
        metavar="HEX",
        help="8-byte rte_eth_link snapshot in hex to decode",
    )
    dpdk_stats_parser.add_argument(
        "--expected-speed",
        type=_positive_int,
        default=None,
        metavar="MBPS",
        help="expected link speed in Mbps for the health verdict",
    )
    dpdk_stats_parser.add_argument(
        "--require-full-duplex",
        action="store_true",
        help="treat a half-duplex link as degraded",
    )
    dpdk_stats_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the plan and decoded snapshots",
    )

    dpdk_parser = subparsers.add_parser(
        "dpdk-replay",
        help="replay a pcap through the modelled DPDK mbuf/burst path",
    )
    dpdk_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    dpdk_parser.add_argument(
        "--engine",
        choices=("cpu", "gpu"),
        default="cpu",
        help="classification engine (default: cpu)",
    )
    dpdk_parser.add_argument(
        "--batch-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="frames per ring batch (default: 256)",
    )
    dpdk_parser.add_argument(
        "--ring-capacity",
        type=_positive_int,
        default=1024,
        metavar="N",
        help="bounded ingress ring capacity in frames (default: 1024)",
    )
    dpdk_parser.add_argument(
        "--max-inflight",
        type=_positive_int,
        default=4,
        metavar="N",
        help="maximum queued batches before backpressure (default: 4)",
    )
    dpdk_parser.add_argument(
        "--quarantine-after",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "latch fail-closed quarantine after N consecutive classifier "
            "faults (default: disabled)"
        ),
    )
    dpdk_parser.add_argument(
        "--verdict-map-slots",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "route decisions through the modelled verdict map and action shim "
            "with N slots (default: disabled)"
        ),
    )
    dpdk_parser.add_argument(
        "--mbuf-size",
        type=_positive_int,
        default=2048,
        metavar="N",
        help="DPDK mbuf payload size in bytes (default: 2048)",
    )
    dpdk_parser.add_argument(
        "--mbuf-segments",
        type=_positive_int,
        default=1,
        metavar="N",
        help=(
            "maximum mbuf segments chained per frame for jumbo frames "
            "(default: 1)"
        ),
    )
    dpdk_parser.add_argument(
        "--pool-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="DPDK mbuf pool size (default: 256)",
    )
    dpdk_parser.add_argument(
        "--rx-desc-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="RX descriptor ring size, a power of two (default: 64)",
    )
    dpdk_parser.add_argument(
        "--tx-desc-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="TX descriptor ring size, a power of two (default: 64)",
    )
    dpdk_parser.add_argument(
        "--tx-free-thresh",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help=(
            "drain queued TX descriptors when free TX slots reach N "
            "before enqueueing a passed frame (default: 0, disabled)"
        ),
    )
    dpdk_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block for --engine gpu (default: 256)",
    )
    dpdk_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with decisions, dpdk, ring, and live metrics",
    )
    _add_stage_export_arguments(dpdk_parser)
    _add_serve_arguments(dpdk_parser)
    dpdk_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to replay"
    )

    dpdk_mq_parser = subparsers.add_parser(
        "dpdk-mq-replay",
        help="replay a pcap through the modelled multi-queue DPDK RSS path",
    )
    dpdk_mq_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    dpdk_mq_parser.add_argument(
        "--engine",
        choices=("cpu", "gpu"),
        default="cpu",
        help="classification engine (default: cpu)",
    )
    dpdk_mq_parser.add_argument(
        "--batch-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="frames per ring batch (default: 256)",
    )
    dpdk_mq_parser.add_argument(
        "--ring-capacity",
        type=_positive_int,
        default=1024,
        metavar="N",
        help="bounded ingress ring capacity in frames (default: 1024)",
    )
    dpdk_mq_parser.add_argument(
        "--max-inflight",
        type=_positive_int,
        default=4,
        metavar="N",
        help="maximum queued batches before backpressure (default: 4)",
    )
    dpdk_mq_parser.add_argument(
        "--quarantine-after",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "latch fail-closed quarantine after N consecutive classifier "
            "faults (default: disabled)"
        ),
    )
    dpdk_mq_parser.add_argument(
        "--verdict-map-slots",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "route decisions through per-RX-queue sharded verdict maps "
            "and action shims with N slots per shard (default: disabled)"
        ),
    )
    dpdk_mq_parser.add_argument(
        "--mbuf-size",
        type=_positive_int,
        default=2048,
        metavar="N",
        help="DPDK mbuf payload size in bytes (default: 2048)",
    )
    dpdk_mq_parser.add_argument(
        "--mbuf-segments",
        type=_positive_int,
        default=1,
        metavar="N",
        help=(
            "maximum mbuf segments chained per frame for jumbo "
            "frames (default: 1)"
        ),
    )
    dpdk_mq_parser.add_argument(
        "--pool-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="DPDK mbuf pool size (default: 256)",
    )
    dpdk_mq_parser.add_argument(
        "--rx-queues",
        type=_positive_int,
        default=2,
        metavar="N",
        help="number of RX queues on the port (default: 2)",
    )
    dpdk_mq_parser.add_argument(
        "--tx-queues",
        type=_positive_int,
        default=2,
        metavar="N",
        help="number of TX queues on the port (default: 2)",
    )
    dpdk_mq_parser.add_argument(
        "--rx-desc-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="RX descriptor ring size, a power of two (default: 64)",
    )
    dpdk_mq_parser.add_argument(
        "--tx-desc-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="TX descriptor ring size, a power of two (default: 64)",
    )
    dpdk_mq_parser.add_argument(
        "--tx-free-thresh",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help=(
            "drain queued TX descriptors when free TX slots reach N "
            "before enqueueing a passed frame (default: 0, disabled)"
        ),
    )
    dpdk_mq_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block for --engine gpu (default: 256)",
    )
    dpdk_mq_parser.add_argument(
        "--json",
        action="store_true",
        help=(
            "emit one JSON document with decisions, dpdk_mq, queues, ring, "
            "and live metrics"
        ),
    )
    _add_stage_export_arguments(dpdk_mq_parser)
    _add_serve_arguments(dpdk_mq_parser)
    dpdk_mq_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to replay"
    )

    dpdk_adapter_parser = subparsers.add_parser(
        "dpdk-adapter",
        help=(
            "replay a pcap through the multi-queue DPDK pump adapter "
            "over a simulated port"
        ),
    )
    dpdk_adapter_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    dpdk_adapter_parser.add_argument(
        "--engine",
        choices=("cpu", "gpu"),
        default="cpu",
        help="classification engine (default: cpu)",
    )
    dpdk_adapter_parser.add_argument(
        "--batch-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="frames per adapter receive (default: 256)",
    )
    dpdk_adapter_parser.add_argument(
        "--max-polls",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "maximum adapter receives before stopping "
            "(default: run until the source is exhausted)"
        ),
    )
    dpdk_adapter_parser.add_argument(
        "--max-inflight",
        type=_positive_int,
        default=4,
        metavar="N",
        help="maximum queued batches before backpressure (default: 4)",
    )
    dpdk_adapter_parser.add_argument(
        "--reload",
        action="append",
        type=_reload_spec,
        default=None,
        metavar="INDEX=FILE",
        help=(
            "stage and activate a new rules file at the adapter batch "
            "boundary containing frame INDEX (repeatable)"
        ),
    )
    dpdk_adapter_parser.add_argument(
        "--quarantine-after",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "latch fail-closed quarantine after N consecutive classifier "
            "faults (default: disabled)"
        ),
    )
    dpdk_adapter_parser.add_argument(
        "--verdict-map-slots",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "route decisions through per-RX-queue sharded verdict maps "
            "and action shims with N slots per shard (default: disabled)"
        ),
    )
    dpdk_adapter_parser.add_argument(
        "--mbuf-size",
        type=_positive_int,
        default=2048,
        metavar="N",
        help="DPDK mbuf payload size in bytes (default: 2048)",
    )
    dpdk_adapter_parser.add_argument(
        "--mbuf-segments",
        type=_positive_int,
        default=1,
        metavar="N",
        help=(
            "maximum mbuf segments chained per frame for jumbo "
            "frames (default: 1)"
        ),
    )
    dpdk_adapter_parser.add_argument(
        "--pool-size",
        type=_positive_int,
        default=256,
        metavar="N",
        help="DPDK mbuf pool size (default: 256)",
    )
    dpdk_adapter_parser.add_argument(
        "--rx-queues",
        type=_positive_int,
        default=2,
        metavar="N",
        help="number of RX queues on the port (default: 2)",
    )
    dpdk_adapter_parser.add_argument(
        "--tx-queues",
        type=_positive_int,
        default=2,
        metavar="N",
        help="number of TX queues on the port (default: 2)",
    )
    dpdk_adapter_parser.add_argument(
        "--rx-desc-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="RX descriptor ring size, a power of two (default: 64)",
    )
    dpdk_adapter_parser.add_argument(
        "--tx-desc-size",
        type=_positive_int,
        default=64,
        metavar="N",
        help="TX descriptor ring size, a power of two (default: 64)",
    )
    dpdk_adapter_parser.add_argument(
        "--tx-free-thresh",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help=(
            "drain queued TX descriptors when free TX slots reach N "
            "before enqueueing a passed frame (default: 0, disabled)"
        ),
    )
    dpdk_adapter_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block for --engine gpu (default: 256)",
    )
    dpdk_adapter_parser.add_argument(
        "--json",
        action="store_true",
        help=(
            "emit one JSON document with decisions, adapter, dpdk_mq, "
            "queues, and live metrics"
        ),
    )
    _add_stage_export_arguments(dpdk_adapter_parser)
    _add_serve_arguments(dpdk_adapter_parser)
    dpdk_adapter_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to replay"
    )

    rulepack_parser = subparsers.add_parser(
        "rulepack",
        help="list, show and validate rule packs (rules + signatures bundles)",
    )
    rulepack_subparsers = rulepack_parser.add_subparsers(
        dest="rulepack_command", required=True
    )
    rulepack_list_parser = rulepack_subparsers.add_parser(
        "list",
        help="list rule packs in a packs directory",
    )
    rulepack_list_parser.add_argument(
        "--packs",
        metavar="DIR",
        default="examples/rulepacks",
        help="directory of rule pack subdirectories (default: examples/rulepacks)",
    )
    rulepack_list_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with pack summaries",
    )
    rulepack_show_parser = rulepack_subparsers.add_parser(
        "show",
        help="show one rule pack and its rules and signatures",
    )
    rulepack_show_parser.add_argument(
        "--packs",
        metavar="DIR",
        default="examples/rulepacks",
        help="directory of rule pack subdirectories (default: examples/rulepacks)",
    )
    rulepack_show_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the pack summary",
    )
    rulepack_show_parser.add_argument(
        "name", metavar="NAME", help="rule pack name from its pack.yaml manifest"
    )
    rulepack_validate_parser = rulepack_subparsers.add_parser(
        "validate",
        help="validate every rule pack in a packs directory",
    )
    rulepack_validate_parser.add_argument(
        "--packs",
        metavar="DIR",
        default="examples/rulepacks",
        help="directory of rule pack subdirectories (default: examples/rulepacks)",
    )
    rulepack_validate_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the validated packs",
    )

    gpu_parser = subparsers.add_parser(
        "gpu-parse",
        help="parse packet headers from a classic pcap on the GPU",
    )
    gpu_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block (default: 256)",
    )
    gpu_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with parsed header fields",
    )
    gpu_parser.add_argument("pcap", metavar="PCAP", help="classic pcap file to parse")

    gpu_classify_parser = subparsers.add_parser(
        "gpu-classify",
        help="classify a classic pcap against a rules file on the GPU",
    )
    gpu_classify_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    gpu_classify_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block (default: 256)",
    )
    gpu_classify_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with verdicts and counters",
    )
    gpu_classify_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to classify"
    )

    gpu_bench_parser = subparsers.add_parser(
        "gpu-bench",
        help="sweep batch sizes over a pcap and measure GPU pipeline stages",
    )
    gpu_bench_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    gpu_bench_parser.add_argument(
        "--batch-sizes",
        type=_batch_sizes_arg,
        default=(256, 1024, 4096),
        metavar="N,N,...",
        help="comma-separated batch sizes to sweep (default: 256,1024,4096)",
    )
    gpu_bench_parser.add_argument(
        "--threads",
        type=_positive_int,
        default=256,
        metavar="N",
        help="CUDA threads per block (default: 256)",
    )
    gpu_bench_parser.add_argument(
        "--repeat",
        type=_positive_int,
        default=3,
        metavar="N",
        help="timed passes per batch size (default: 3)",
    )
    gpu_bench_parser.add_argument(
        "--warmup",
        type=_nonnegative_int,
        default=1,
        metavar="N",
        help="untimed warmup passes per batch size (default: 1)",
    )
    gpu_bench_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with timings and counters",
    )
    gpu_bench_parser.add_argument(
        "pcap", metavar="PCAP", help="classic pcap file to benchmark"
    )

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="check the Python, dependency, and GPU setup on this host",
    )
    doctor_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with the check results",
    )
    doctor_parser.add_argument(
        "--require-gpu",
        action="store_true",
        help="fail when the CUDA GPU path is unavailable",
    )
    return parser


def _endpoint(ip_text: str | None, port: int | None) -> str:
    if ip_text is None:
        return "-"
    if port is not None:
        return f"{ip_text}:{port}"
    return ip_text


def format_verdict_text(
    verdict: Verdict, *, show_generation: bool = False
) -> str:
    packet = verdict.packet
    proto = protocol_name(packet.protocol) if packet.parsed else "unparsed"
    src = _endpoint(packet.src_ip_text, packet.src_port)
    dst = _endpoint(packet.dst_ip_text, packet.dst_port)
    rule_label = verdict.rule if verdict.rule is not None else "default"
    text = (
        f"{packet.index} {packet.timestamp_text} {proto} "
        f"{src} -> {dst} {verdict.action} {rule_label}"
    )
    if show_generation and verdict.generation is not None:
        text += f" generation={verdict.generation}"
    return text


def verdict_to_dict(verdict: Verdict) -> dict[str, Any]:
    packet: Packet = verdict.packet
    data: dict[str, Any] = {
        "index": packet.index,
        "timestamp": packet.timestamp_text,
        "parsed": packet.parsed,
        "protocol": protocol_name(packet.protocol) if packet.parsed else "unparsed",
        "src": packet.src_ip_text,
        "src_port": packet.src_port,
        "dst": packet.dst_ip_text,
        "dst_port": packet.dst_port,
        "tcp_flags": packet.tcp_flags,
        "action": verdict.action,
        "rule": verdict.rule,
    }
    if verdict.generation is not None:
        data["generation"] = verdict.generation
    return data


def _gpu_header_dict(frame: RawFrame, batch: Any, position: int) -> dict[str, Any]:
    if not bool(batch.parsed[position]):
        return {
            "index": frame.index,
            "timestamp": frame.timestamp_text,
            "parsed": False,
            "protocol": "unparsed",
            "src": None,
            "src_port": None,
            "dst": None,
            "dst_port": None,
            "tcp_flags": None,
        }
    src_port = int(batch.src_port[position])
    dst_port = int(batch.dst_port[position])
    tcp_flags = int(batch.tcp_flags[position])
    return {
        "index": frame.index,
        "timestamp": frame.timestamp_text,
        "parsed": True,
        "protocol": protocol_name(int(batch.protocol[position])),
        "src": str(ipaddress.IPv4Address(int(batch.src_ip[position]))),
        "src_port": src_port if src_port >= 0 else None,
        "dst": str(ipaddress.IPv4Address(int(batch.dst_ip[position]))),
        "dst_port": dst_port if dst_port >= 0 else None,
        "tcp_flags": tcp_flags if tcp_flags >= 0 else None,
    }


def format_gpu_header_text(frame: RawFrame, batch: Any, position: int) -> str:
    header = _gpu_header_dict(frame, batch, position)
    if not header["parsed"]:
        return f"{header['index']} {header['timestamp']} unparsed - -> -"
    src = _endpoint(header["src"], header["src_port"])
    dst = _endpoint(header["dst"], header["dst_port"])
    text = (
        f"{header['index']} {header['timestamp']} {header['protocol']} "
        f"{src} -> {dst}"
    )
    if header["tcp_flags"] is not None:
        text += f" flags=0x{header['tcp_flags']:02x}"
    return text


def _gpu_verdict_dict(
    frame: RawFrame, batch: Any, position: int
) -> dict[str, Any]:
    headers = batch.headers
    flow_hash = f"0x{int(batch.flow_hash[position]):016x}"
    if not bool(headers.parsed[position]):
        return {
            "index": frame.index,
            "timestamp": frame.timestamp_text,
            "parsed": False,
            "protocol": "unparsed",
            "src": None,
            "src_port": None,
            "dst": None,
            "dst_port": None,
            "tcp_flags": None,
            "action": batch.action_name(position),
            "rule": batch.rule_name(position),
            "flow_hash": flow_hash,
        }
    src_port = int(headers.src_port[position])
    dst_port = int(headers.dst_port[position])
    tcp_flags = int(headers.tcp_flags[position])
    return {
        "index": frame.index,
        "timestamp": frame.timestamp_text,
        "parsed": True,
        "protocol": protocol_name(int(headers.protocol[position])),
        "src": str(ipaddress.IPv4Address(int(headers.src_ip[position]))),
        "src_port": src_port if src_port >= 0 else None,
        "dst": str(ipaddress.IPv4Address(int(headers.dst_ip[position]))),
        "dst_port": dst_port if dst_port >= 0 else None,
        "tcp_flags": tcp_flags if tcp_flags >= 0 else None,
        "action": batch.action_name(position),
        "rule": batch.rule_name(position),
        "flow_hash": flow_hash,
    }


def format_gpu_verdict_text(frame: RawFrame, batch: Any, position: int) -> str:
    data = _gpu_verdict_dict(frame, batch, position)
    src = _endpoint(data["src"], data["src_port"])
    dst = _endpoint(data["dst"], data["dst_port"])
    rule_label = data["rule"] if data["rule"] is not None else "default"
    return (
        f"{data['index']} {data['timestamp']} {data['protocol']} "
        f"{src} -> {dst} {data['action']} {rule_label}"
    )


def format_flow_update_text(update: FlowUpdate) -> str:
    packet = update.packet
    proto = protocol_name(packet.protocol)
    src = _endpoint(packet.src_ip_text, packet.src_port)
    dst = _endpoint(packet.dst_ip_text, packet.dst_port)
    text = (
        f"{packet.index} {packet.timestamp_text} {proto} "
        f"{src} -> {dst} {update.direction} {update.state}"
    )
    if update.tcp_state is not None:
        text += f" tcp={update.tcp_state}"
    return text


def format_flow_entry_text(entry: FlowEntry) -> str:
    key = entry.key
    text = f"{key.text()} state={entry.state}"
    if entry.tcp_state is not None:
        text += f" tcp={entry.tcp_state}"
    text += (
        f" packets={entry.packets} ({entry.forward_packets}/"
        f"{entry.reverse_packets}) bytes={entry.bytes} "
        f"({entry.forward_bytes}/{entry.reverse_bytes}) "
        f"hash=0x{key.hash():016x}"
    )
    return text


def format_nat_outcome_text(outcome: Any) -> str:
    packet = outcome.packet
    proto = protocol_name(packet.protocol) if packet.parsed else "unparsed"
    src = _endpoint(packet.src_ip_text, packet.src_port)
    dst = _endpoint(packet.dst_ip_text, packet.dst_port)
    head = f"{packet.index} {packet.timestamp_text} {proto} {src} -> {dst}"
    if outcome.status == STATUS_EXHAUSTED:
        return f"{head} exhausted {outcome.rule}"
    if not outcome.changed:
        return f"{head} {outcome.status}"
    translated = outcome.translated_packet
    new_src = _endpoint(translated.src_ip_text, translated.src_port)
    new_dst = _endpoint(translated.dst_ip_text, translated.dst_port)
    return (
        f"{head} => {new_src} -> {new_dst} "
        f"{outcome.direction} {outcome.rule}"
    )


def format_nat_mapping_text(mapping: Any) -> str:
    return (
        f"{protocol_name(mapping.protocol)} "
        f"{mapping.original_src.text()} -> {mapping.original_dst.text()} => "
        f"{mapping.translated_src.text()} -> {mapping.translated_dst.text()} "
        f"action={mapping.action} rule={mapping.rule} state={mapping.state} "
        f"packets={mapping.packets} ({mapping.forward_packets}/"
        f"{mapping.reverse_packets}) bytes={mapping.bytes}"
    )


def format_signature_match_text(
    match: Any, *, severity: str | None = None
) -> str:
    packet = match.packet
    proto = protocol_name(packet.protocol)
    src = _endpoint(packet.src_ip_text, packet.src_port)
    dst = _endpoint(packet.dst_ip_text, packet.dst_port)
    text = (
        f"{packet.index} {packet.timestamp_text} {proto} {src} -> {dst} "
        f"{match.signature} {match.kind} offset={match.offset} len={match.length}"
    )
    if severity is not None:
        text += f" severity={severity}"
    return text


def format_stream_match_text(
    match: Any, *, severity: str | None = None
) -> str:
    packet = match.packet
    stream = match.stream
    text = (
        f"{packet.index} {packet.timestamp_text} tcp "
        f"{stream.src_ip_text}:{stream.src_port} -> "
        f"{stream.dst_ip_text}:{stream.dst_port} "
        f"{match.signature} {match.kind} offset={match.offset} "
        f"len={match.length}"
    )
    if severity is not None:
        text += f" severity={severity}"
    return text


def format_live_decision_text(
    decision: LiveDecision, *, show_generation: bool = False
) -> str:
    fallback = "quarantined" if decision.reason == REASON_QUARANTINE else "fault"
    verdict_label = decision.verdict_action or fallback
    rule_label = decision.rule if decision.rule is not None else "-"
    text = f"{decision.index} {decision.action} {verdict_label} {rule_label}"
    if decision.log:
        text += " log"
    if decision.mark:
        text += " mark"
    if decision.reason not in ("rule", "default"):
        text += f" reason={decision.reason}"
    if show_generation and decision.generation is not None:
        text += f" generation={decision.generation}"
    return text


def format_live_metrics_lines(
    metrics: dict[str, Any], gpu_name: str | None
) -> list[str]:
    lines = []
    if gpu_name:
        lines.append(f"GPU: {gpu_name}")
    lines.append(
        f"Packets: {metrics['packets']} ({metrics['passed']} passed, "
        f"{metrics['dropped']} dropped; {metrics['logged']} logged, "
        f"{metrics['marked']} marked)"
    )
    lines.append(
        f"Batches: {metrics['batches']} (queue limit "
        f"{metrics['max_inflight_batches']}, backpressure events "
        f"{metrics['backpressure_events']})"
    )
    lines.append(
        f"Faults: {metrics['fault_batches']} batches, "
        f"{metrics['fault_packets']} packets dropped "
        f"({metrics['recovered_batches']} batches processed after faults)"
    )
    lines.append(
        f"Quarantine: {'latched' if metrics['quarantined'] else 'clear'} "
        f"(threshold {metrics['max_consecutive_faults']}, "
        f"consecutive faults {metrics['consecutive_faults']}, "
        f"events {metrics['quarantine_events']}, "
        f"{metrics['quarantine_batches']} batches / "
        f"{metrics['quarantine_packets']} packets dropped, "
        f"{metrics['quarantine_resets']} resets)"
    )
    lines.append(
        f"Fail-closed: {metrics['invalid_action_packets']} invalid actions, "
        f"{metrics['unparsed_frames']} unparsed frames, "
        f"{metrics['missing_verdict_packets']} missing verdicts, "
        f"{metrics['mismatched_verdict_packets']} mismatched verdicts"
    )
    lines.append(
        f"Policy: generation {metrics['policy_generation']} "
        f"(reloads {metrics['policy_reloads']}, "
        f"rollbacks {metrics['policy_rollbacks']}, "
        f"staged {'yes' if metrics['staged_policy'] else 'no'})"
    )
    return lines


def format_ingest_ring_line(metrics: dict[str, Any]) -> str:
    return (
        f"Ring: capacity {metrics['ring_capacity']}, "
        f"{metrics['ring_enqueued']} enqueued, "
        f"{metrics['ring_dequeued']} dequeued, "
        f"peak occupancy {metrics['ring_peak_occupancy']}, "
        f"full events {metrics['ring_full_events']}, "
        f"live backpressure retries {metrics['live_backpressure_retries']}"
    )


def format_threaded_line(metrics: dict[str, Any]) -> str:
    return (
        f"Threaded: producer waited {metrics['producer_waits']} times, "
        f"consumer waited {metrics['consumer_waits']} times, "
        f"idle polls {metrics['idle_polls']}, "
        f"stopped early {'yes' if metrics['stopped_early'] else 'no'}, "
        f"frames left in ring {metrics['remaining_ring']}"
    )


def format_xdp_line(metrics: dict[str, Any]) -> str:
    return (
        f"XDP: {metrics['xdp_frames_received']} received, "
        f"{metrics['xdp_enforced_passed']} transmitted, "
        f"{metrics['xdp_enforced_dropped']} dropped, "
        f"{metrics['xdp_tx_full_drops']} tx-full drops, "
        f"{metrics['xdp_completions_recycled']} completions recycled, "
        f"{metrics['xdp_umem_chunks_in_use']} of {metrics['xdp_chunk_count']} "
        f"x {metrics['xdp_chunk_size']}-byte chunks in use"
    )


def format_xdp_config_lines(document: dict[str, Any]) -> list[str]:
    bind = document["bind"]
    names = ",".join(bind["flag_names"]) or "none"
    lines = [
        f"AF_XDP plan: ifindex {document['ifindex']}, queue "
        f"{document['queue_id']}, page size {document['page_size']}, "
        f"bind flags {names} (0x{bind['flags']:x})"
    ]
    umem = document["umem"]
    umem_names = ",".join(umem["flag_names"]) or "none"
    lines.append(
        f"UMEM: {umem['chunk_count']} x {umem['chunk_size']}-byte chunks = "
        f"{umem['length']} bytes (allocation {umem['allocation_length']}), "
        f"addr 0x{umem['addr']:x}, headroom {umem['headroom']}, umem flags "
        f"{umem_names} (0x{umem['flags']:x}), tx metadata "
        f"{umem['tx_metadata_len']}, xdp_umem_reg v{umem['reg_version']} "
        f"({umem['reg_size']} bytes)"
    )
    lines.append("Setsockopt (SOL_XDP 283):")
    for index, call in enumerate(document["setsockopt"], start=1):
        lines.append(
            f"  {index}. {call['name']} ({call['option']}): "
            f"{call['length']} bytes"
        )
    getopt = document["getsockopt"]
    lines.append(
        f"Getsockopt: {getopt['name']} ({getopt['option']}): "
        f"{getopt['length']} bytes"
    )
    offsets = document.get("mmap_offsets")
    if offsets is not None:
        for ring_name in ("rx", "tx", "fill", "completion"):
            ring = offsets[ring_name]
            extra = (
                f" flags {ring['flags']}" if "flags" in ring else ""
            )
            lines.append(
                f"  {ring_name}: producer {ring['producer']} "
                f"consumer {ring['consumer']} desc {ring['desc']}{extra}"
            )
    lines.append(
        f"Bind: sockaddr_xdp ({bind['length']} bytes) family "
        f"{bind['family']}, ifindex {bind['ifindex']}, queue "
        f"{bind['queue_id']}, flags 0x{bind['flags']:x} ({names}), "
        f"shared umem fd {bind['shared_umem_fd']}"
    )
    regions = document.get("mmap_regions") or []
    if regions:
        source = document.get("mmap_offsets_source") or "kernel"
        lines.append(f"Ring mmaps ({source} offsets):")
        for region in regions:
            lines.append(
                f"  {region['name']}: offset 0x{region['offset']:x} "
                f"(pgoff 0x{region['pgoff']:x}), {region['length']} bytes"
            )
    return lines


def format_xdp_exec_lines(document: dict[str, Any]) -> list[str]:
    bind = document["bind"]
    umem = document["umem"]
    names = ",".join(bind["flag_names"]) or "none"
    lines = [
        f"AF_XDP exec (dry run): ifindex {document['ifindex']}, "
        f"queue {document['queue_id']}, page size "
        f"{document['page_size']}, bind flags {names} "
        f"(0x{bind['flags']:x})",
        f"UMEM: {umem['chunk_count']} x {umem['chunk_size']}-byte chunks "
        f"= {umem['length']} bytes (allocation "
        f"{umem['allocation_length']}), addr 0x{umem['addr']:x}"
        + (
            " (allocated page-aligned at run time)"
            if umem.get("allocated")
            else ""
        ),
    ]
    lines.append("Setup sequence:")
    for index, step in enumerate(document["sequence"], start=1):
        lines.append(f"  {index}. {step}")
    source = document.get("mmap_offsets_source") or "kernel"
    lines.append(f"Ring mmaps ({source} offsets):")
    for region in document.get("mmap_regions") or []:
        lines.append(
            f"  {region['name']}: offset 0x{region['offset']:x} "
            f"(pgoff 0x{region['pgoff']:x}), {region['length']} bytes"
        )
    return lines


def format_xdp_exec_session_lines(
    document: dict[str, Any]
) -> list[str]:
    umem = document["umem"]
    alloc = (
        f"allocated {umem['size']} bytes"
        if umem["allocated"]
        else "caller-supplied address"
    )
    ring_text = ", ".join(
        f"{mapping['name']} {mapping['length']} bytes at "
        f"0x{mapping['address']:x}"
        for mapping in document["mappings"]
    )
    version = document["mmap_offsets"]["version"]
    lines = [
        f"AF_XDP socket: ifindex {document['ifindex']}, queue "
        f"{document['queue_id']}, fd {document['fd']}",
        f"UMEM: addr 0x{umem['addr']:x} ({alloc}), "
        f"{umem['chunk_count']} x {umem['chunk_size']}-byte chunks, "
        f"xdp_umem_reg v{umem['reg_version']}",
        f"Ring mmaps (kernel offsets, v{version} layout): {ring_text}",
        f"Calls: {len(document['calls'])}; socket closed on exit",
    ]
    if document.get("statistics") is not None:
        stats = document["statistics"]
        lines.append(
            "Statistics: rx_dropped {rx_dropped}, rx_invalid_descs "
            "{rx_invalid_descs}, tx_invalid_descs {tx_invalid_descs}, "
            "rx_ring_full {rx_ring_full}, rx_fill_ring_empty_descs "
            "{rx_fill_ring_empty_descs}, tx_ring_empty_descs "
            "{tx_ring_empty_descs}".format(**stats)
        )
    if document.get("options") is not None:
        options = document["options"]
        option_names = ",".join(options["flag_names"]) or "none"
        lines.append(
            f"Options: flags 0x{options['flags']:x} ({option_names}), "
            f"zerocopy {str(options['zerocopy']).lower()}"
        )
    if document.get("closed"):
        unmapped = document.get("closed_mappings") or []
        lines.append(
            f"Closed: unmapped {len(unmapped)} regions and closed fd "
            f"{document.get('closed_fd')}"
        )
    return lines


def format_bpf_plan_lines(document: dict[str, Any]) -> list[str]:
    map_info = document["map"]
    map_names = ",".join(map_info["flag_names"]) or "none"
    prog = document["program"]
    prog_names = ",".join(prog["flag_names"]) or "none"
    lines = [
        f"BPF plan: ifindex {document['ifindex']}, map slots "
        f"{map_info['slots']} (slot mask 0x{map_info['slot_mask']:x}), "
        f"key size {map_info['key_size']}, value size "
        f"{map_info['value_size']}",
        f"Map: {map_info['name']}, type {map_info['type_name']} "
        f"({map_info['type']}), max entries {map_info['max_entries']}, "
        f"flags {map_names} (0x{map_info['flags']:x}), bpf_attr "
        f"{map_info['attr_size']} bytes",
        f"Program: {prog['name']}, type {prog['type_name']} "
        f"({prog['type']}), {prog['insn_count']} instructions "
        f"({prog['program_size']} bytes), attach type "
        f"{prog['attach_type_name']} ({prog['expected_attach_type']}), "
        f"license {prog['license']}, flags {prog_names} "
        f"(0x{prog['flags']:x}), bpf_attr {prog['attr_size']} bytes",
        "Syscalls:",
    ]
    for index, call in enumerate(document["syscalls"], start=1):
        lines.append(
            f"  {index}. {call['name']} ({call['command']}): "
            f"{call['length']} bytes"
        )
    return lines


def format_bpf_exec_lines(document: dict[str, Any]) -> list[str]:
    map_info = document["map"]
    prog = document["program"]
    link = document["link"]
    buffers = document["buffers"]
    lines = [
        f"BPF exec (dry run): ifindex {document['ifindex']}, map slots "
        f"{map_info['slots']} (slot mask 0x{map_info['slot_mask']:x}), "
        f"key size {map_info['key_size']}, value size "
        f"{map_info['value_size']}",
        f"Map: {map_info['name']}, type {map_info['type_name']} "
        f"({map_info['type']}), max entries {map_info['slots']}, "
        f"bpf_attr {map_info['attr_size']} bytes",
        f"Program: {prog['name']}, type {prog['type_name']} "
        f"({prog['type']}), {prog['insn_count']} instructions "
        f"({prog['program_size']} bytes), license {prog['license']}, "
        f"bpf_attr {prog['attr_size']} bytes",
        f"Link: ifindex {link['target_ifindex']}, attach type "
        f"{link['attach_type_name']} ({link['attach_type']}), "
        f"bpf_attr {link['attr_size']} bytes",
        f"Buffers: instructions {buffers['insns_size']} bytes, "
        f"license {buffers['license_size']} bytes (NUL-terminated)",
        "Syscalls:",
    ]
    for index, call in enumerate(document["syscalls"], start=1):
        lines.append(
            f"  {index}. {call['name']} ({call['command']}): "
            f"{call['length']} bytes -> {call['result']}"
        )
    return lines


def format_bpf_info_lines(document: dict[str, Any]) -> list[str]:
    plan = document["plan"]
    map_plan = plan["map"]
    prog_plan = plan["program"]
    lines = [
        f"BPF info plan: map {map_plan['name']} (slots "
        f"{map_plan['slots']}, slot mask 0x{map_plan['slot_mask']:x}, "
        f"key size {map_plan['key_size']}, value size "
        f"{map_plan['value_size']}), program {prog_plan['name']} "
        f"({prog_plan['insn_count']} instructions, "
        f"{prog_plan['program_size']} bytes)",
    ]
    map_info = document["map_info"]
    if map_info is not None:
        flags = ", ".join(map_info["flag_names"]) or "none"
        if map_info["unknown_flags"]:
            flags += f" + unknown 0x{map_info['unknown_flags']:x}"
        lines.append(
            f"Map info ({map_info['size']} bytes): id {map_info['id']}, "
            f"name {map_info['name'] or '-'}, type {map_info['type_name']} "
            f"({map_info['type']}), key size {map_info['key_size']}, "
            f"value size {map_info['value_size']}, max entries "
            f"{map_info['max_entries']}, flags {flags}, ifindex "
            f"{map_info['ifindex']}"
        )
    prog_info = document["program_info"]
    if prog_info is not None:
        lines.append(
            f"Program info ({prog_info['size']} bytes): id "
            f"{prog_info['id']}, name {prog_info['name'] or '-'}, type "
            f"{prog_info['type_name']} ({prog_info['type']}), tag "
            f"{prog_info['tag']}, xlated {prog_info['xlated_prog_len']} "
            f"bytes, jited {prog_info['jited_prog_len']} bytes, verified "
            f"insns {prog_info['verified_insns']}, gpl compatible "
            f"{'yes' if prog_info['gpl_compatible'] else 'no'}, ifindex "
            f"{prog_info['ifindex']}"
        )
    identity = document["identity"]
    if identity is not None:
        if identity["ok"]:
            lines.append(
                "Identity: matches the verdict plan "
                f"({len(identity['checks'])} checks)"
            )
        else:
            lines.append("Identity: MISMATCH")
            for mismatch in identity["mismatches"]:
                lines.append(f"  - {mismatch}")
    calls = document["calls"]
    if calls:
        lines.append("Planned calls:")
    for index, call in enumerate(calls, start=1):
        detail = (
            f"{call['name']} ({call['command']}): {call['length']} bytes, "
            f"path {call['path']} ({call['path_len']} bytes "
            "NUL-terminated)"
        )
        if call["fd_source"] is not None:
            detail += f", fd from {call['fd_source']}"
        lines.append(f"  {index}. {detail} -> {call['result']}")
    return lines


def format_dpdk_init_lines(document: dict[str, Any]) -> list[str]:
    eal = document["eal"]
    summary = document["summary"]
    lines = [
        f"DPDK bring-up plan: {summary['mempools']} mempool(s), "
        f"{summary['ports']} port(s), {summary['steps']} steps",
        f"EAL: lcores {eal['lcores']}, channels {eal['channels']}, "
        f"{eal['memory_mb']} MB socket memory, prefix {eal['prefix']}, "
        f"IOVA {eal['iova_mode']}",
        "  argv: " + " ".join(eal["argv"]),
    ]
    for pool in document["mempools"]:
        lines.append(
            f"Mempool {pool['name']}: n={pool['num_mbufs']}, "
            f"cache={pool['cache_size']}, "
            f"data_room={pool['data_room_size']}, "
            f"priv={pool['priv_size']}, socket={pool['socket_id']} "
            f"(~{pool['estimated_bytes']} bytes, elt {pool['elt_size']})"
        )
    for port in document["ports"]:
        rx = ",".join(port["rx_offload_names"]) or "none"
        tx = ",".join(port["tx_offload_names"]) or "none"
        promiscuous = "yes" if port["promiscuous"] else "no"
        lines.append(
            f"Port {port['port_id']}: mtu {port['mtu']}, "
            f"{port['rx_queues']} RX / {port['tx_queues']} TX queues, "
            f"rx desc {port['rx_desc']}, tx desc {port['tx_desc']}, "
            f"promiscuous {promiscuous}, mempool {port['mempool']}"
        )
        lines.append(f"  rx offloads: {rx} (0x{port['rx_offloads']:x})")
        lines.append(f"  tx offloads: {tx} (0x{port['tx_offloads']:x})")
        if port["rss"]:
            rss = ",".join(port["rss_hash_names"])
            lines.append(
                f"  rss: {rss} (0x{port['rss_hash_flags']:x}), "
                f"key {port['rss_key_hex']}"
            )
        else:
            lines.append("  rss: disabled")
    lines.append("Steps:")
    for index, step in enumerate(document["steps"], start=1):
        args_text = ", ".join(
            f"{key}={json.dumps(value)}"
            for key, value in step["arguments"].items()
        )
        lines.append(f"  {index}. {step['function']}({args_text})")
    return lines


def format_dpdk_exec_lines(document: dict[str, Any]) -> list[str]:
    execution = document["execution"]
    calls = execution["calls"]
    lines = [
        f"DPDK bring-up executed: {len(calls)} calls, "
        f"{len(execution['pools'])} mempool(s), "
        f"{len(execution['configured_ports'])} configured port(s), "
        f"{len(execution['started_ports'])} started port(s)"
    ]
    if execution["pools"]:
        lines.append("Pools: " + ", ".join(execution["pools"]))
    for port_id in execution["configured_ports"]:
        rx = execution["rx_queues"].get(str(port_id), [])
        tx = execution["tx_queues"].get(str(port_id), [])
        extras = []
        if port_id in execution["rss_ports"]:
            extras.append("rss")
        if port_id in execution["promiscuous_ports"]:
            extras.append("promiscuous")
        port_line = f"Port {port_id}: rx queues {rx}, tx queues {tx}"
        if extras:
            port_line += " (" + ", ".join(extras) + ")"
        lines.append(port_line)
    if execution["rollback_errors"]:
        lines.append(
            "Rollback errors: " + "; ".join(execution["rollback_errors"])
        )
    steps = {
        index: step
        for index, step in enumerate(document["steps"], start=1)
    }
    lines.append("Calls:")
    for call in calls:
        step = steps.get(call["step"])
        if step is not None and step["function"] == call["call"]:
            args_text = ", ".join(
                f"{key}={json.dumps(value)}"
                for key, value in step["arguments"].items()
            )
            lines.append(
                f"  {call['step']}. {call['call']}({args_text}) -> "
                f"{call['result']}"
            )
        else:
            lines.append(
                f"  {call['step']}. {call['call']} -> {call['result']}"
            )
    teardown = (
        [f"port {port_id} stop" for port_id in execution["stopped_ports"]]
        + [
            f"port {port_id} close"
            for port_id in execution["closed_ports"]
        ]
        + [f"mempool {name} free" for name in execution["freed_pools"]]
    )
    if teardown:
        lines.append("Teardown: " + ", ".join(teardown))
    lines.append("Closed: " + ("yes" if execution["closed"] else "no"))
    return lines


def format_dpdk_reta_lines(document: dict[str, Any]) -> list[str]:
    summary = document["summary"]
    lines = [
        f"DPDK RSS RETA update: port {summary['port_id']}, "
        f"{summary['rx_queues']} RX queue(s), reta_size "
        f"{summary['reta_size']} ({summary['groups']} group(s), "
        f"{summary['payload_bytes']} bytes)",
        "queue counts: "
        + ", ".join(
            f"{queue}={count}"
            for queue, count in enumerate(document["queue_counts"])
        ),
        "call: rte_eth_dev_rss_reta_update("
        f"port_id={summary['port_id']}, "
        f"reta_conf=<{summary['payload_bytes']} bytes>, "
        f"reta_size={summary['reta_size']})",
    ]
    for index, group in enumerate(document["groups"]):
        mask = group["mask_value"]
        counts: dict[int, int] = {}
        for slot, entry in enumerate(group["entries"]):
            if mask & (1 << slot):
                counts[entry] = counts.get(entry, 0) + 1
        per_queue = " ".join(
            f"{queue}:{count}"
            for queue, count in sorted(counts.items())
        )
        lines.append(
            f"group {index}: mask=0x{mask:016x} {per_queue}"
        )
    return lines


def format_dpdk_rss_lines(document: dict[str, Any]) -> list[str]:
    summary = document["summary"]
    lines = [
        f"DPDK RSS hash update: port {summary['port_id']}, "
        f"{summary['hash_functions']} hash function(s), key "
        f"{summary['rss_key_len']} bytes",
        f"key: {document['rss_key_hex']}",
        "hash functions: "
        + ", ".join(document["rss_hash_names"])
        + f" (0x{summary['rss_hf']:x})",
    ]
    caps = document["rss_hash_caps"]
    if caps is not None:
        lines.append(f"supported caps: 0x{caps:x}")
    lines.extend(
        [
            "call: rte_eth_dev_rss_hash_update("
            f"port_id={summary['port_id']}, "
            f"rss_conf=<{summary['rss_conf_bytes']} bytes>, "
            f"rss_key_len={summary['rss_key_len']}, "
            f"rss_hf=0x{summary['rss_hf']:x})",
            f"rss_conf: {document['rss_conf_hex']}",
            "read-back: rte_eth_dev_rss_hash_conf_get("
            f"port_id={summary['port_id']}, "
            f"rss_key={summary['rss_key_len']} bytes)",
        ]
    )
    return lines


def format_xdp_action_text(result: XdpActionResult) -> str:
    line = f"{result.index} {result.action.label} {result.reason}"
    if result.log:
        line += " log"
    if result.mark:
        line += " mark"
    return line


def format_xdp_action_summary(metrics: dict[str, Any]) -> str:
    return (
        f"XDP actions: {metrics['xdp_action_applied']} applied "
        f"({metrics['xdp_action_passed']} passed, "
        f"{metrics['xdp_action_dropped']} dropped: "
        f"{metrics['xdp_action_verdict_drops']} verdict, "
        f"{metrics['xdp_action_fail_closed_drops']} fail-closed; "
        f"{metrics['xdp_action_logged']} logged, "
        f"{metrics['xdp_action_marked']} marked, "
        f"{metrics['xdp_action_mark_ignored']} mark ignored on drop)"
    )


def format_xdp_fail_closed_line(metrics: dict[str, Any]) -> str:
    return (
        "XDP fail-closed: "
        f"{metrics['xdp_action_missing_verdicts']} missing, "
        f"{metrics['xdp_action_stale_verdicts']} stale, "
        f"{metrics['xdp_action_mismatched_verdicts']} mismatched, "
        f"{metrics['xdp_action_invalid_actions']} invalid actions"
    )


def format_verdict_map_line(metrics: dict[str, Any]) -> str:
    return (
        f"Verdict map: {metrics['xdp_action_map_slots']} slots, "
        f"{metrics['xdp_action_map_occupied']} occupied, "
        f"{metrics['xdp_action_map_published']} published, "
        f"{metrics['xdp_action_map_overwrites']} overwrites, "
        f"{metrics['xdp_action_invalid_decisions']} invalid decisions"
    )


def format_verdict_shim_line(metrics: dict[str, Any], prefix: str) -> str:
    return (
        f"Verdict shim: {metrics[prefix + '_verdict_map_slots']} slots, "
        f"{metrics[prefix + '_verdict_published']} published, "
        f"{metrics[prefix + '_verdict_map_overwrites']} overwrites, "
        f"{metrics[prefix + '_verdict_invalid_decisions']} invalid decisions, "
        f"{metrics[prefix + '_verdict_fail_closed_drops']} fail-closed drops "
        f"({metrics[prefix + '_verdict_missing_verdicts']} missing, "
        f"{metrics[prefix + '_verdict_stale_verdicts']} stale, "
        f"{metrics[prefix + '_verdict_mismatched_verdicts']} mismatched, "
        f"{metrics[prefix + '_verdict_invalid_actions']} invalid actions)"
    )


def format_sharded_verdict_line(
    metrics: dict[str, Any], prefix: str
) -> str:
    return (
        f"Sharded verdict map: "
        f"{metrics[prefix + '_verdict_shards']} shards x "
        f"{metrics[prefix + '_verdict_slots_per_shard']} slots, "
        f"{metrics[prefix + '_verdict_published']} published, "
        f"{metrics[prefix + '_verdict_map_overwrites']} overwrites, "
        f"{metrics[prefix + '_verdict_invalid_decisions']} invalid decisions, "
        f"{metrics[prefix + '_verdict_fail_closed_drops']} fail-closed drops "
        f"({metrics[prefix + '_verdict_missing_verdicts']} missing, "
        f"{metrics[prefix + '_verdict_stale_verdicts']} stale, "
        f"{metrics[prefix + '_verdict_mismatched_verdicts']} mismatched, "
        f"{metrics[prefix + '_verdict_invalid_actions']} invalid actions, "
        f"{metrics[prefix + '_verdict_missing_shards']} missing shards)"
    )


def format_dpdk_line(metrics: dict[str, Any]) -> str:
    line = (
        f"DPDK: {metrics['dpdk_frames_received']} received, "
        f"{metrics['dpdk_enforced_passed']} transmitted, "
        f"{metrics['dpdk_enforced_dropped']} dropped, "
        f"{metrics['dpdk_tx_full_drops']} tx-full drops, "
        f"{metrics['dpdk_mbufs_in_use']} of {metrics['dpdk_pool_size']} "
        f"x {metrics['dpdk_mbuf_size']}-byte mbufs in use"
    )
    if metrics.get("dpdk_segmented_frames"):
        line += f", {metrics['dpdk_segmented_frames']} segmented"
    if metrics.get("dpdk_tx_headroom_drains"):
        line += (
            f", {metrics['dpdk_tx_headroom_drains']} tx headroom drains"
        )
    return line


def format_benchmark_text(result: BenchmarkResult) -> str:
    parse = result.timing_stats("parse_seconds")
    classify = result.timing_stats("classify_seconds")
    total = result.timing_stats("total_seconds")
    throughput = result.throughput()
    summary = result.summary
    lines = [
        "Engine: cpu-reference",
        f"Pcap: {result.pcap_path} ({result.packets} packets, {result.pcap_bytes} bytes)",
        f"Rules: {result.rules_path} ({result.rules_count} rules, "
        f"default {result.default_action})",
        f"Repeats: {result.repeats} (warmup {result.warmup})",
        "",
    ]
    for index, run in enumerate(result.runs):
        run_pps = (
            run.packets / run.total_seconds
            if run.packets and run.total_seconds > 0
            else 0.0
        )
        lines.append(
            f"Run {index}: {run.total_seconds * 1000:.3f} ms "
            f"(parse {run.parse_seconds * 1000:.3f} ms, "
            f"classify {run.classify_seconds * 1000:.3f} ms) "
            f"{run_pps:.0f} packets/s"
        )
    lines.extend(
        [
            "",
            f"Mean: total {total['mean'] * 1000:.3f} ms "
            f"(parse {parse['mean'] * 1000:.3f} ms, "
            f"classify {classify['mean'] * 1000:.3f} ms)",
            f"Throughput: {throughput['packets_per_second']:.0f} packets/s, "
            f"{throughput['nanoseconds_per_packet']:.0f} ns/packet, "
            f"{throughput['pcap_bytes_per_second'] / (1024 * 1024):.3f} MiB/s",
            f"Counters: {summary['packets']} packets, "
            f"default ({summary['default_action']}) {summary['default_hits']}",
        ]
    )
    for rule in summary["rules"]:
        lines.append(f"Rule {rule['name']} ({rule['action']}): {rule['hits']}")
    return "\n".join(lines)


def format_bench_suite_text(result: SuiteResult) -> str:
    lines = [f"Suite: {result.suite.name} ({len(result.results)} checks)"]
    if result.suite.description:
        lines.append(f"Description: {result.suite.description}")
    for item in result.results:
        status = "PASS" if item.passed else "FAIL"
        report = item.candidate
        label_parts = [report.engine]
        if report.batch_size is not None:
            label_parts.append(f"batch {report.batch_size}")
        if report.gpu:
            label_parts.append(report.gpu)
        label = ", ".join(label_parts)
        throughput = (
            f"throughput {item.baseline.packets_per_second:.0f} -> "
            f"{report.packets_per_second:.0f} packets/s"
        )
        if item.throughput_change_fraction is not None:
            throughput += f" ({item.throughput_change_fraction * 100:+.1f}%)"
        latency = (
            f"latency {item.baseline.mean_total_seconds * 1000:.3f} -> "
            f"{report.mean_total_seconds * 1000:.3f} ms"
        )
        if item.latency_change_fraction is not None:
            latency += f" ({item.latency_change_fraction * 100:+.1f}%)"
        counters = "counters match" if item.counters_match else "counters differ"
        lines.append(
            f"{status} {item.check.name} ({label}): {throughput}, "
            f"{latency}, {counters}"
        )
        for failure in item.failures:
            lines.append(f"  - {failure}")
    passed = len(result.results) - len(result.failures)
    verdict = "passed" if result.passed else "failed"
    lines.append("")
    lines.append(
        f"Suite {verdict}: {passed}/{len(result.results)} checks passed"
    )
    return "\n".join(lines)


def format_gpu_bench_text(result: Any) -> str:
    stages = ("pack", "h2d", "kernel", "d2h", "host", "transfer")
    lines = [
        "Engine: gpu-classifier",
        f"GPU: {result.gpu_device or 'unknown'}",
        f"Pcap: {result.pcap_path} ({result.packets} packets, "
        f"{result.pcap_bytes} bytes)",
        f"Rules: {result.rules_path} ({result.rules_count} rules, "
        f"default {result.default_action})",
        f"Threads per block: {result.threads_per_block}",
        f"Repeats: {result.repeats} (warmup {result.warmup})",
        f"Rule table upload: {result.rule_table_upload_seconds * 1000:.3f} ms "
        f"({result.rule_table_upload_bytes} bytes)",
        "",
    ]
    for sweep in result.sweeps:
        stats = {
            stage: sweep.timing_stats(f"{stage}_seconds")["mean"]
            for stage in stages + ("total",)
        }
        throughput = sweep.throughput()
        lines.append(
            f"Batch size {sweep.batch_size}: {sweep.batches_per_run} batches/run, "
            f"mean {stats['total'] * 1000:.3f} ms, "
            f"{throughput['packets_per_second']:.0f} packets/s "
            f"({throughput['nanoseconds_per_packet']:.0f} ns/packet)"
        )
        stage_text = ", ".join(
            f"{stage} {stats[stage] * 1000:.3f} ms" for stage in stages
        )
        lines.append(f"  {stage_text}")
        lines.append(
            f"  transfer {sweep.transfer_overhead_fraction() * 100:.1f}% of total, "
            f"kernel {sweep.kernel_fraction() * 100:.1f}% of total, "
            f"bytes/run upload {sweep.upload_bytes}, "
            f"download {sweep.download_bytes}"
        )
        lines.append("")
    best = result.best_batch_size()
    if best is not None:
        lines.append(f"Best batch size by throughput: {best}")
        lines.append("")
    summary = result.summary
    lines.append(
        f"Counters: {summary['packets']} packets, "
        f"default ({summary['default_action']}) {summary['default_hits']}"
    )
    for rule in summary["rules"]:
        lines.append(f"Rule {rule['name']} ({rule['action']}): {rule['hits']}")
    return "\n".join(lines)


def _format_generation_summary(summary: dict[str, Any]) -> list[str]:
    rules = summary["rules"]
    rule_word = "rule" if len(rules) == 1 else "rules"
    source = summary.get("source") or "-"
    lines = [
        f"Generation {summary['generation']} ({len(rules)} {rule_word}, "
        f"default {summary['default_action']}, {source}): "
        f"{summary['packets']} packets, default "
        f"({summary['default_action']}) {summary['default_hits']}"
    ]
    for rule in rules:
        lines.append(f"  Rule {rule['name']} ({rule['action']}): {rule['hits']}")
    return lines


def _run_pcap(args: argparse.Namespace) -> int:
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read rules file {args.rules}: {exc}", file=sys.stderr)
        return 1

    reload_specs = sorted(args.reload or [], key=lambda item: item[0])
    reload_rules: list[tuple[int, Any, str]] = []
    for index, path in reload_specs:
        try:
            reload_rules.append((index, load_rules_file(path), path))
        except RuleError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(
                f"error: cannot read rules file {path}: {exc}",
                file=sys.stderr,
            )
            return 1

    try:
        packets = list(iter_pcap_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read pcap file {args.pcap}: {exc}", file=sys.stderr)
        return 1

    if reload_rules:
        for index, _, _ in reload_rules:
            if index >= len(packets):
                print(
                    f"error: reload index {index} is out of range for "
                    f"{len(packets)} packets",
                    file=sys.stderr,
                )
                return 2
        policy = DoubleBufferedPolicy(ruleset, source=str(args.rules))
        reloadable = ReloadableClassifier(policy)
        pending = list(reload_rules)
        verdicts = []
        for packet in packets:
            while pending and pending[0][0] <= packet.index:
                _, next_ruleset, path = pending.pop(0)
                policy.stage(next_ruleset, source=path)
                policy.activate(at=packet.index)
            verdicts.append(reloadable.classify_packet(packet))
        summary = reloadable.summary()
        sources = {
            snapshot.generation: snapshot.source
            for snapshot in policy.history
        }
        generation_summaries = [
            {**item, "source": sources.get(item["generation"])}
            for item in reloadable.all_summaries()
        ]
        if args.json:
            document = {
                "packets": len(packets),
                "generation": summary["generation"],
                "default_action": summary["default_action"],
                "default_hits": summary["default_hits"],
                "rules": summary["rules"],
                "generations": generation_summaries,
                "reloads": [event.to_dict() for event in policy.reloads],
                "verdicts": [verdict_to_dict(v) for v in verdicts],
            }
            json.dump(document, sys.stdout, indent=2)
            sys.stdout.write("\n")
            return 0

        for verdict in verdicts:
            print(format_verdict_text(verdict, show_generation=True))
        if verdicts:
            print()
        print(f"Packets: {len(packets)}")
        for gen_summary in generation_summaries:
            for line in _format_generation_summary(gen_summary):
                print(line)
        return 0

    classifier = Classifier(ruleset)
    verdicts = list(classifier.classify(packets))
    summary = classifier.summary()

    if args.json:
        document = {
            "packets": summary["packets"],
            "default_action": summary["default_action"],
            "default_hits": summary["default_hits"],
            "rules": summary["rules"],
            "verdicts": [verdict_to_dict(v) for v in verdicts],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    for verdict in verdicts:
        print(format_verdict_text(verdict))
    if verdicts:
        print()
    print(f"Packets: {summary['packets']}")
    print(f"Default ({summary['default_action']}): {summary['default_hits']}")
    for rule in summary["rules"]:
        print(f"Rule {rule['name']} ({rule['action']}): {rule['hits']}")
    return 0


def _run_bench(args: argparse.Namespace) -> int:
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read rules file {args.rules}: {exc}", file=sys.stderr)
        return 1

    try:
        result = benchmark_cpu_replay(
            ruleset,
            args.pcap,
            repeats=args.repeat,
            warmup=args.warmup,
            rules_path=args.rules,
        )
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read pcap file {args.pcap}: {exc}", file=sys.stderr)
        return 1

    if args.json:
        json.dump(result_to_dict(result), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    print(format_benchmark_text(result))
    return 0


def _run_bench_suite(args: argparse.Namespace) -> int:
    try:
        suite = load_suite_file(args.suite)
        result = evaluate_suite(suite)
    except BenchSuiteError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read benchmark suite {args.suite}: {exc}",
            file=sys.stderr,
        )
        return 2

    if not _write_stage_exports(bench_suite_metrics(result), args):
        return 1

    if args.json:
        json.dump(suite_result_to_dict(result), sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print(format_bench_suite_text(result))
    return 0 if result.passed else 1


def _add_stage_export_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--prometheus",
        metavar="FILE",
        help="write Prometheus text metrics for this stage to FILE",
    )
    parser.add_argument(
        "--dashboard",
        metavar="FILE",
        help="write an HTML metrics dashboard for this stage to FILE",
    )
    parser.add_argument(
        "--otlp-file",
        metavar="FILE",
        help="write the OTLP/HTTP JSON metrics request body to FILE",
    )


def _write_stage_exports(samples: list[Any], args: argparse.Namespace) -> bool:
    # Write --prometheus/--dashboard/--otlp-file exports for a stage run.
    if args.prometheus:
        try:
            write_prometheus(args.prometheus, samples)
        except OSError as exc:
            print(
                f"error: cannot write metrics file {args.prometheus}: {exc}",
                file=sys.stderr,
            )
            return False
    if args.dashboard:
        try:
            write_dashboard(
                args.dashboard,
                samples,
                generated_at=datetime.now(timezone.utc),
            )
        except OSError as exc:
            print(
                f"error: cannot write dashboard file {args.dashboard}: {exc}",
                file=sys.stderr,
            )
            return False
    if args.otlp_file:
        try:
            write_otlp(args.otlp_file, samples)
        except OSError as exc:
            print(
                f"error: cannot write OTLP file {args.otlp_file}: {exc}",
                file=sys.stderr,
            )
            return False
    return True


def _add_serve_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--serve",
        type=_serve_endpoint,
        default=None,
        metavar="[HOST:]PORT",
        help=(
            "after replay, serve metrics over HTTP at /metrics and / "
            "(default host 127.0.0.1, port 0 picks a free port)"
        ),
    )
    parser.add_argument(
        "--serve-seconds",
        type=_positive_int,
        default=None,
        metavar="N",
        help="stop the --serve HTTP endpoint after N seconds",
    )


def _serve_seconds_requires_serve(args: argparse.Namespace) -> bool:
    if args.serve_seconds is not None and args.serve is None:
        print("error: --serve-seconds requires --serve", file=sys.stderr)
        return True
    return False


def _start_metrics_server(
    args: argparse.Namespace, samples: list[Any]
) -> tuple[MetricsHttpServer | None, bool]:
    # Start --serve with the run's metric snapshot; print its URL to stderr.
    if args.serve is None:
        return None, True
    serve_host, serve_port = args.serve
    try:
        server = MetricsHttpServer(
            samples, host=serve_host, port=serve_port
        ).start()
    except (OSError, ValueError) as exc:
        print(
            f"error: cannot serve metrics on {serve_host}:{serve_port}: {exc}",
            file=sys.stderr,
        )
        return None, False
    print(f"metrics scrape endpoint: {server.metrics_url}", file=sys.stderr)
    sys.stderr.flush()
    return server, True


def _wait_on_metrics_server(
    server: MetricsHttpServer | None, args: argparse.Namespace
) -> None:
    if server is None:
        return
    try:
        if args.serve_seconds is None:
            server.serve_forever()
        else:
            time.sleep(args.serve_seconds)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()


def _run_flows(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    try:
        packets = list(iter_pcap_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read pcap file {args.pcap}: {exc}", file=sys.stderr)
        return 1

    table = FlowTable()
    updates = [
        update for update in (table.process(packet) for packet in packets)
        if update is not None
    ]
    summary = table.summary()

    samples: list[Any] = []
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.serve is not None
    ):
        samples = flow_table_metrics(summary, engine="cpu-flow-table")
        if not _write_stage_exports(samples, args):
            return 1
    server, serving = _start_metrics_server(args, samples)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": "cpu-flow-table",
            "pcap": args.pcap,
            "packets": summary["packets"],
            "unparsed": summary["unparsed"],
            "flows_created": summary["flows_created"],
            "flows_expired": summary["flows_expired"],
            "flows_closed": summary["flows_closed"],
            "flows_active": summary["flows_active"],
            "active_states": summary["active_states"],
            "updates": [flow_update_to_dict(update) for update in updates],
            "flows": [flow_entry_to_dict(entry) for entry in table.all_flows],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
        sys.stdout.flush()
        _wait_on_metrics_server(server, args)
        return 0

    for update in updates:
        print(format_flow_update_text(update))
    if updates:
        print()
    print(f"Packets: {summary['packets']} tracked, {summary['unparsed']} unparsed")
    print(
        f"Flows: {summary['flows_created']} created, "
        f"{summary['flows_active']} active, "
        f"{summary['flows_expired']} expired, "
        f"{summary['flows_closed']} closed"
    )
    states = summary["active_states"]
    print(
        "Active states: "
        + ", ".join(f"{name} {states[name]}" for name in FLOW_STATES)
    )
    if table.all_flows:
        print()
        print("Flows:")
        for entry in table.all_flows:
            print(format_flow_entry_text(entry))
    sys.stdout.flush()
    _wait_on_metrics_server(server, args)
    return 0


def _run_nat(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    try:
        nat_rules = load_nat_rules_file(args.nat)
    except NatError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read NAT rules file {args.nat}: {exc}",
            file=sys.stderr,
        )
        return 1

    try:
        packets = list(iter_pcap_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read pcap file {args.pcap}: {exc}", file=sys.stderr)
        return 1

    table = NatTable(nat_rules)
    outcomes = [table.process(packet) for packet in packets]
    summary = table.summary()

    samples: list[Any] = []
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.serve is not None
    ):
        samples = nat_metrics(summary, engine="cpu-nat")
        if not _write_stage_exports(samples, args):
            return 1
    server, serving = _start_metrics_server(args, samples)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": "cpu-nat",
            "pcap": args.pcap,
            "nat": args.nat,
            "packets": summary["packets"],
            "translated": summary["translated"],
            "forward": summary["forward"],
            "reverse": summary["reverse"],
            "passthrough": summary["passthrough"],
            "exhausted": summary["exhausted"],
            "mappings_created": summary["mappings_created"],
            "mappings_active": summary["mappings_active"],
            "mappings_expired": summary["mappings_expired"],
            "rules": summary["rules"],
            "outcomes": [
                nat_outcome_to_dict(outcome) for outcome in outcomes
            ],
            "mappings": [
                nat_mapping_to_dict(mapping) for mapping in table.all_mappings
            ],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
        sys.stdout.flush()
        _wait_on_metrics_server(server, args)
        return 0

    for outcome in outcomes:
        print(format_nat_outcome_text(outcome))
    if outcomes:
        print()
    print(
        f"Packets: {summary['packets']} ({summary['translated']} translated "
        f"[{summary['forward']} forward, {summary['reverse']} reverse], "
        f"{summary['passthrough']} passthrough, "
        f"{summary['exhausted']} exhausted)"
    )
    print(
        f"Mappings: {summary['mappings_created']} created, "
        f"{summary['mappings_active']} active, "
        f"{summary['mappings_expired']} expired"
    )
    for rule in summary["rules"]:
        print(
            f"Rule {rule['name']} ({rule['action']}): "
            f"{rule['translations']} translations"
        )
    if table.all_mappings:
        print()
        print("Mappings:")
        for mapping in table.all_mappings:
            print(format_nat_mapping_text(mapping))
    sys.stdout.flush()
    _wait_on_metrics_server(server, args)
    return 0


def _run_scan(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    try:
        signatures = load_signatures_file(args.signatures)
    except SignatureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read signatures file {args.signatures}: {exc}",
            file=sys.stderr,
        )
        return 1

    try:
        packets = list(iter_pcap_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read pcap file {args.pcap}: {exc}", file=sys.stderr)
        return 1

    engine = "cpu-signatures"
    if args.engine == "gpu":
        try:
            from .gpu import GpuUnavailableError
            from .gpusignatures import GpuSignatureError, GpuSignatureScanner
        except ImportError as exc:
            print(
                f"error: GPU dependencies are not installed: {exc}",
                file=sys.stderr,
            )
            return 2
        try:
            scanner = GpuSignatureScanner(
                signatures,
                threads_per_block=args.threads,
                batch_size=args.batch_size,
            )
            matches = list(scanner.scan(packets))
        except GpuSignatureError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except GpuUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        engine = "gpu-signatures"
    else:
        scanner = SignatureScanner(signatures)
        matches = [
            match for packet in packets for match in scanner.scan_packet(packet)
        ]
    summary = scanner.summary()
    alert_log = AlertLog(signatures)
    alerts = alert_log.record_all(matches)

    if args.alerts:
        try:
            write_alerts_jsonl(args.alerts, alerts)
        except OSError as exc:
            print(
                f"error: cannot write alerts file {args.alerts}: {exc}",
                file=sys.stderr,
            )
            return 1

    samples: list[Any] = []
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.serve is not None
    ):
        samples = signature_metrics(
            summary, alerts=alert_log.summary(), engine=engine
        )
        if not _write_stage_exports(samples, args):
            return 1
    server, serving = _start_metrics_server(args, samples)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": engine,
            "pcap": args.pcap,
            "signature_file": args.signatures,
            "packets": summary["packets"],
            "unparsed": summary["unparsed"],
            "packets_with_matches": summary["packets_with_matches"],
            "total_matches": summary["total_matches"],
            "total_alerts": len(alerts),
            "severity_counts": dict(alert_log.severity_counts),
            "signatures": summary["signatures"],
            "matches": [signature_match_to_dict(match) for match in matches],
            "alerts": [alert_to_dict(alert) for alert in alerts],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
        sys.stdout.flush()
        _wait_on_metrics_server(server, args)
        return 0

    for alert in alerts:
        print(format_signature_match_text(alert.match, severity=alert.severity))
    if alerts:
        print()
    print(
        f"Packets: {summary['packets']} ({summary['packets_with_matches']} "
        f"with matches, {summary['unparsed']} unparsed)"
    )
    print(f"Matches: {summary['total_matches']}")
    severity_text = ", ".join(
        f"{level} {alert_log.severity_counts[level]}" for level in SEVERITIES
    )
    print(f"Alerts: {len(alerts)} ({severity_text})")
    for item in summary["signatures"]:
        print(
            f"Signature {item['name']} ({item['kind']}, "
            f"severity={item['severity']}): {item['matches']} matches"
        )
    sys.stdout.flush()
    _wait_on_metrics_server(server, args)
    return 0


def _run_stream_scan(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    try:
        signatures = load_signatures_file(args.signatures)
    except SignatureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read signatures file {args.signatures}: {exc}",
            file=sys.stderr,
        )
        return 1

    try:
        packets = list(iter_pcap_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read pcap file {args.pcap}: {exc}", file=sys.stderr)
        return 1

    scanner = StreamScanner(signatures)
    for packet in packets:
        scanner.scan_packet(packet)
    matches = scanner.finish()
    summary = scanner.summary()
    alert_log = AlertLog(signatures)
    alerts = alert_log.record_all(matches)

    if args.alerts:
        try:
            write_alerts_jsonl(args.alerts, alerts)
        except OSError as exc:
            print(
                f"error: cannot write alerts file {args.alerts}: {exc}",
                file=sys.stderr,
            )
            return 1

    samples: list[Any] = []
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.serve is not None
    ):
        samples = stream_metrics(
            summary, alerts=alert_log.summary(), engine="cpu-stream-signatures"
        )
        if not _write_stage_exports(samples, args):
            return 1
    server, serving = _start_metrics_server(args, samples)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": "cpu-stream-signatures",
            "pcap": args.pcap,
            "signature_file": args.signatures,
            "packets": summary["packets"],
            "unparsed": summary["unparsed"],
            "ignored": summary["ignored"],
            "tracked_packets": summary["tracked_packets"],
            "streams": summary["streams"],
            "streams_with_matches": summary["streams_with_matches"],
            "total_matches": summary["total_matches"],
            "total_alerts": len(alerts),
            "severity_counts": dict(alert_log.severity_counts),
            "reassembly": summary["reassembly"],
            "signatures": summary["signatures"],
            "matches": [stream_match_to_dict(match) for match in matches],
            "alerts": [alert_to_dict(alert) for alert in alerts],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
        sys.stdout.flush()
        _wait_on_metrics_server(server, args)
        return 0

    for alert in alerts:
        print(format_stream_match_text(alert.match, severity=alert.severity))
    if alerts:
        print()
    reassembly = summary["reassembly"]
    print(
        f"Packets: {summary['packets']} ({summary['tracked_packets']} tracked TCP, "
        f"{summary['ignored']} ignored, {summary['unparsed']} unparsed)"
    )
    print(
        f"Streams: {summary['streams']} ({summary['streams_with_matches']} with "
        f"matches), {reassembly['reassembled_bytes']} bytes reassembled"
    )
    print(f"Matches: {summary['total_matches']}")
    severity_text = ", ".join(
        f"{level} {alert_log.severity_counts[level]}" for level in SEVERITIES
    )
    print(f"Alerts: {len(alerts)} ({severity_text})")
    for item in summary["signatures"]:
        print(
            f"Signature {item['name']} ({item['kind']}, "
            f"severity={item['severity']}): {item['matches']} matches"
        )
    sys.stdout.flush()
    _wait_on_metrics_server(server, args)
    return 0


def _run_live_apply(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    if args.otlp_header and args.otlp_endpoint is None:
        print("error: --otlp-header requires --otlp-endpoint", file=sys.stderr)
        return 2
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read rules file {args.rules}: {exc}", file=sys.stderr)
        return 1

    reload_specs = sorted(args.reload or [], key=lambda item: item[0])
    reload_rules: list[tuple[int, Any, str]] = []
    for index, path in reload_specs:
        try:
            reload_rules.append((index, load_rules_file(path), path))
        except RuleError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(
                f"error: cannot read rules file {path}: {exc}",
                file=sys.stderr,
            )
            return 1

    try:
        frames = list(iter_pcap_frames_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read pcap file {args.pcap}: {exc}", file=sys.stderr)
        return 1

    for index, _, _ in reload_rules:
        if index >= len(frames):
            print(
                f"error: reload index {index} is out of range for "
                f"{len(frames)} packets",
                file=sys.stderr,
            )
            return 2

    gpu_name: str | None = None
    if args.engine == "gpu":
        try:
            from .gpu import GpuUnavailableError, gpu_device_name

            classifier: Any = GpuBatchClassifier(
                ruleset, threads_per_block=args.threads
            )
        except ImportError as exc:
            print(
                f"error: GPU dependencies are not installed: {exc}",
                file=sys.stderr,
            )
            return 2
        except GpuUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        gpu_name = gpu_device_name()
        engine = "gpu-live"
    else:
        classifier = CpuBatchClassifier(ruleset)
        engine = "cpu-live"

    path = LivePath(
        classifier,
        max_inflight_batches=args.max_inflight,
        max_consecutive_faults=args.quarantine_after,
    )
    decisions = run_live(
        path,
        frames,
        batch_size=args.batch_size,
        reloads=reload_rules or None,
    )
    metrics = path.metrics()

    export_metrics = None
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.otlp_endpoint
        or args.serve is not None
    ):
        export_metrics = live_path_metrics(metrics, engine=engine, gpu=gpu_name)
    if args.prometheus:
        try:
            write_prometheus(args.prometheus, export_metrics)
        except OSError as exc:
            print(
                f"error: cannot write metrics file {args.prometheus}: {exc}",
                file=sys.stderr,
            )
            return 1
    if args.dashboard:
        try:
            write_dashboard(
                args.dashboard,
                export_metrics,
                generated_at=datetime.now(timezone.utc),
            )
        except OSError as exc:
            print(
                f"error: cannot write dashboard file {args.dashboard}: {exc}",
                file=sys.stderr,
            )
            return 1

    if args.otlp_file:
        try:
            write_otlp(args.otlp_file, export_metrics)
        except OSError as exc:
            print(
                f"error: cannot write OTLP file {args.otlp_file}: {exc}",
                file=sys.stderr,
            )
            return 1
    if args.otlp_endpoint:
        otlp_headers = dict(args.otlp_header or [])
        try:
            exporter = OtlpHttpExporter(
                args.otlp_endpoint, headers=otlp_headers
            )
            exported = exporter.export(export_metrics)
        except OtlpExportError as exc:
            print(
                f"error: cannot export OTLP metrics to "
                f"{args.otlp_endpoint}: {exc}",
                file=sys.stderr,
            )
            return 1
        print(
            f"otlp export: {exported} samples to {args.otlp_endpoint} "
            f"(HTTP {exporter.last_status})",
            file=sys.stderr,
        )
        sys.stderr.flush()

    server, serving = _start_metrics_server(args, export_metrics)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": engine,
            "gpu": gpu_name,
            "pcap": args.pcap,
            "rules": args.rules,
            "batch_size": args.batch_size,
            "max_inflight_batches": args.max_inflight,
            "quarantine_after": args.quarantine_after,
            **metrics,
            "decisions": [decision.to_dict() for decision in decisions],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        show_generation = bool(reload_rules)
        for decision in decisions:
            print(
                format_live_decision_text(
                    decision, show_generation=show_generation
                )
            )
        if decisions:
            print()
        for line in format_live_metrics_lines(metrics, gpu_name):
            print(line)
    sys.stdout.flush()

    _wait_on_metrics_server(server, args)
    return 0


def _run_ingest(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read rules file {args.rules}: {exc}", file=sys.stderr)
        return 1

    gpu_name: str | None = None
    if args.engine == "gpu":
        try:
            from .gpu import GpuUnavailableError, gpu_device_name

            classifier: Any = GpuBatchClassifier(
                ruleset, threads_per_block=args.threads
            )
        except ImportError as exc:
            print(
                f"error: GPU dependencies are not installed: {exc}",
                file=sys.stderr,
            )
            return 2
        except GpuUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        gpu_name = gpu_device_name()
        engine = "gpu-live"
    else:
        classifier = CpuBatchClassifier(ruleset)
        engine = "cpu-live"

    path = LivePath(
        classifier,
        max_inflight_batches=args.max_inflight,
        max_consecutive_faults=args.quarantine_after,
    )
    if args.pipeline == "threaded":
        loop: Any = ThreadedIngest(
            PcapSource(args.pcap),
            path,
            ring_capacity=args.ring_capacity,
            batch_size=args.batch_size,
        )
    else:
        loop = IngestLoop(
            PcapSource(args.pcap),
            path,
            ring_capacity=args.ring_capacity,
            batch_size=args.batch_size,
        )
    try:
        decisions = loop.run()
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read pcap file {args.pcap}: {exc}",
            file=sys.stderr,
        )
        return 1

    ingest_metrics = loop.metrics()
    live_metrics = path.metrics()

    samples: list[Any] = []
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.serve is not None
    ):
        samples = live_path_metrics(live_metrics, engine=engine, gpu=gpu_name)
        samples.extend(
            build_ingest_metrics(
                ingest_metrics, engine=engine, include_build_info=False
            )
        )
        if not _write_stage_exports(samples, args):
            return 1
    server, serving = _start_metrics_server(args, samples)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": engine,
            "gpu": gpu_name,
            "pcap": args.pcap,
            "rules": args.rules,
            "pipeline": args.pipeline,
            "batch_size": args.batch_size,
            **ingest_metrics,
            **live_metrics,
            "decisions": [decision.to_dict() for decision in decisions],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for decision in decisions:
            print(format_live_decision_text(decision))
        if decisions:
            print()
        for line in format_live_metrics_lines(live_metrics, gpu_name):
            print(line)
        print(format_ingest_ring_line(ingest_metrics))
        if ingest_metrics.get("threaded"):
            print(format_threaded_line(ingest_metrics))
    sys.stdout.flush()
    _wait_on_metrics_server(server, args)
    return 0


def _run_xdp_replay(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read rules file {args.rules}: {exc}", file=sys.stderr)
        return 1

    gpu_name: str | None = None
    if args.engine == "gpu":
        try:
            from .gpu import GpuUnavailableError, gpu_device_name

            classifier: Any = GpuBatchClassifier(
                ruleset, threads_per_block=args.threads
            )
        except ImportError as exc:
            print(
                f"error: GPU dependencies are not installed: {exc}",
                file=sys.stderr,
            )
            return 2
        except GpuUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        gpu_name = gpu_device_name()
        engine = "gpu-live"
    else:
        classifier = CpuBatchClassifier(ruleset)
        engine = "cpu-live"

    try:
        socket = XdpSocket(
            chunk_size=args.chunk_size,
            chunk_count=args.chunks,
            rx_ring_size=args.rx_ring_size,
            tx_ring_size=args.tx_ring_size,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        frames = list(iter_pcap_frames_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read pcap file {args.pcap}: {exc}",
            file=sys.stderr,
        )
        return 1

    try:
        peer = XdpPeer(socket, frames)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    source = XdpSource(socket, peer)
    verdict_path = (
        VerdictShimPath(slots=args.verdict_map_slots)
        if args.verdict_map_slots is not None
        else None
    )
    sink = XdpVerdictSink(source, verdict_path=verdict_path)
    path = LivePath(
        classifier,
        max_inflight_batches=args.max_inflight,
        max_consecutive_faults=args.quarantine_after,
    )
    loop = IngestLoop(
        source,
        path,
        ring_capacity=args.ring_capacity,
        batch_size=args.batch_size,
        sink=sink,
    )
    decisions = pump_xdp(loop, source)

    ingest_metrics = loop.metrics()
    live_metrics = path.metrics()
    xdp_doc = xdp_metrics(socket, peer, source, sink)

    samples: list[Any] = []
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.serve is not None
    ):
        samples = live_path_metrics(live_metrics, engine=engine, gpu=gpu_name)
        samples.extend(
            build_ingest_metrics(
                ingest_metrics, engine=engine, include_build_info=False
            )
        )
        samples.extend(
            xdp_model_metrics(
                xdp_doc, engine=engine, include_build_info=False
            )
        )
        if not _write_stage_exports(samples, args):
            return 1
    server, serving = _start_metrics_server(args, samples)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": engine,
            "gpu": gpu_name,
            "pcap": args.pcap,
            "rules": args.rules,
            "batch_size": args.batch_size,
            **xdp_doc,
            **ingest_metrics,
            **live_metrics,
            "decisions": [decision.to_dict() for decision in decisions],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for decision in decisions:
            print(format_live_decision_text(decision))
        if decisions:
            print()
        for line in format_live_metrics_lines(live_metrics, gpu_name):
            print(line)
        print(format_ingest_ring_line(ingest_metrics))
        print(format_xdp_line(xdp_doc))
        if verdict_path is not None:
            print(format_verdict_shim_line(xdp_doc, "xdp"))
    sys.stdout.flush()
    _wait_on_metrics_server(server, args)
    return 0


def _run_xdp_adapter(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read rules file {args.rules}: {exc}",
            file=sys.stderr,
        )
        return 1

    reload_specs = sorted(args.reload or [], key=lambda item: item[0])
    reload_rules: list[tuple[int, Any, str]] = []
    for index, reload_file in reload_specs:
        try:
            reload_rules.append(
                (index, load_rules_file(reload_file), reload_file)
            )
        except RuleError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(
                f"error: cannot read rules file {reload_file}: {exc}",
                file=sys.stderr,
            )
            return 1

    gpu_name: str | None = None
    if args.engine == "gpu":
        try:
            from .gpu import GpuUnavailableError, gpu_device_name

            classifier: Any = GpuBatchClassifier(
                ruleset, threads_per_block=args.threads
            )
        except ImportError as exc:
            print(
                f"error: GPU dependencies are not installed: {exc}",
                file=sys.stderr,
            )
            return 2
        except GpuUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        gpu_name = gpu_device_name()
        engine = "gpu-live"
    else:
        classifier = CpuBatchClassifier(ruleset)
        engine = "cpu-live"

    try:
        frames = list(iter_pcap_frames_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read pcap file {args.pcap}: {exc}",
            file=sys.stderr,
        )
        return 1

    for index, _, _ in reload_rules:
        if index >= len(frames):
            print(
                f"error: reload index {index} is out of range for "
                f"{len(frames)} packets",
                file=sys.stderr,
            )
            return 2

    try:
        bind_flags = XDP_COPY
        if args.segment_bytes is not None:
            bind_flags |= XDP_USE_SG
        plan = XdpSocketPlan(
            chunk_size=args.chunk_size,
            chunk_count=args.chunks,
            rx_ring_size=args.rx_ring_size,
            tx_ring_size=args.tx_ring_size,
            bind_flags=bind_flags,
        )
        kernel = SimulatedXdpKernel(
            plan,
            [frame.data for frame in frames],
            segment_bytes=args.segment_bytes,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        session = execute_xdp_socket(plan, syscall=kernel)
    except (XdpExecError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    runtime_error: Exception | None = None
    decisions: list[LiveDecision] = []
    pump: XdpRingPump | None = None
    source: XdpPumpSource | None = None
    sink: XdpPumpSink | None = None
    path: LivePath | None = None
    bpf_kernel: SimulatedBpfKernel | None = None
    program_verdict: ReloadableProgramVerdictPath | None = None
    try:
        pump = XdpRingPump(session)
        source = XdpPumpSource(pump, idle_polls=args.idle_polls)
        path = LivePath(
            classifier,
            max_inflight_batches=args.max_inflight,
            max_consecutive_faults=args.quarantine_after,
        )
        if args.verdict_program:
            bpf_kernel = SimulatedBpfKernel()
            loader = program_session_loader(
                ifindex=1,
                map_slots=(
                    args.verdict_map_slots or DEFAULT_XDP_MAP_SLOTS
                ),
                verify=True,
                syscall=bpf_kernel,
                close_fd=bpf_kernel.close_fd,
            )
            program_verdict = ReloadableProgramVerdictPath(
                loader, generation=path.policy_generation
            )
            verdict_path = program_verdict
        elif args.verdict_map_slots is not None:
            verdict_path = VerdictShimPath(slots=args.verdict_map_slots)
        else:
            verdict_path = None
        sink = XdpPumpSink(source, verdict_path=verdict_path)
        decisions = run_xdp_adapter(
            source,
            sink,
            path,
            batch_size=args.batch_size,
            max_polls=args.max_polls,
            reloads=reload_rules or None,
        )
    except (
        XdpAdapterError,
        XdpExecError,
        BpfExecError,
        ValueError,
    ) as exc:
        runtime_error = exc
    close_error: XdpExecError | None = None
    try:
        session.close()
    except XdpExecError as exc:
        close_error = exc
    program_close_error: BpfExecError | None = None
    if program_verdict is not None:
        try:
            program_verdict.close()
        except BpfExecError as exc:
            program_close_error = exc
    if runtime_error is not None:
        print(f"error: {runtime_error}", file=sys.stderr)
        return 1
    if close_error is not None:
        print(f"error: {close_error}", file=sys.stderr)
        return 1
    if program_close_error is not None:
        print(f"error: {program_close_error}", file=sys.stderr)
        return 1
    assert pump is not None and source is not None
    assert sink is not None and path is not None

    source_stats = source.stats()
    sink_metrics = sink.metrics()
    pump_stats = pump.stats()
    kernel_stats = kernel.to_dict()
    live_metrics = path.metrics()
    program_document: dict[str, Any] | None = None
    if program_verdict is not None:
        assert bpf_kernel is not None
        program_document = {
            **program_verdict.to_dict(),
            "bpf_kernel": bpf_kernel.to_dict(),
        }

    samples: list[Any] = []
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.serve is not None
    ):
        samples = live_path_metrics(live_metrics, engine=engine, gpu=gpu_name)
        samples.extend(
            xdp_adapter_metrics(
                source_stats,
                sink_metrics,
                pump_stats,
                kernel_stats,
                engine=engine,
                include_build_info=False,
            )
        )
        if not _write_stage_exports(samples, args):
            return 1
    server, serving = _start_metrics_server(args, samples)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": engine,
            "gpu": gpu_name,
            "pcap": args.pcap,
            "rules": args.rules,
            "batch_size": args.batch_size,
            "max_polls": args.max_polls,
            "idle_polls": args.idle_polls,
            "segment_bytes": args.segment_bytes,
            "closed": session.closed,
            "source": source_stats,
            "sink": sink_metrics,
            "pump": pump_stats,
            "kernel": kernel_stats,
            **live_metrics,
            "decisions": [decision.to_dict() for decision in decisions],
        }
        if program_document is not None:
            document["verdict_program"] = program_document
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        show_generation = bool(reload_rules)
        for decision in decisions:
            print(
                format_live_decision_text(
                    decision, show_generation=show_generation
                )
            )
        if decisions:
            print()
        for line in format_live_metrics_lines(live_metrics, gpu_name):
            print(line)
        print(
            f"Adapter: {source_stats['frames_received']} frames received, "
            f"{sink_metrics['adapter_transmitted']} transmitted, "
            f"{sink_metrics['adapter_dropped_freed']} dropped/freed, "
            f"{sink_metrics['adapter_tx_full_drops']} tx-full drops, "
            f"{source_stats['receives']} receives, "
            f"{source_stats['in_flight']} in flight"
        )
        print(
            f"Pump: {pump_stats['rx_consumed']} RX consumed, "
            f"{pump_stats['tx_submitted']} TX submitted, "
            f"{pump_stats['completions_recycled']} completions recycled, "
            f"{pump_stats['chunks_freed']} chunks freed, "
            f"{pump_stats['free_chunks']} free / "
            f"{pump_stats['owned_chunks']} owned"
        )
        if (
            args.segment_bytes is not None
            or pump_stats["rx_segmented_frames"]
            or pump_stats["tx_segmented_frames"]
        ):
            segment_label = (
                f"{args.segment_bytes} bytes/chunk"
                if args.segment_bytes is not None
                else "multi-buffer"
            )
            print(
                f"Segments: {segment_label}, "
                f"{pump_stats['rx_frames']} RX frames "
                f"({pump_stats['rx_segmented_frames']} segmented), "
                f"{pump_stats['tx_frames']} TX frames "
                f"({pump_stats['tx_segmented_frames']} segmented)"
            )
        print(
            f"Simulated kernel: {kernel_stats['delivered']} delivered, "
            f"{kernel_stats['tx_consumed']} TX consumed, "
            f"{kernel_stats['completions_posted']} completions posted, "
            f"{kernel_stats['kicks']} kicks, {kernel_stats['polls']} polls, "
            f"closed {'yes' if kernel_stats['closed'] else 'no'}"
        )
        if program_document is not None:
            program_stats = program_document["program"]
            print(
                f"Verdict program: {program_stats['map_slots']} slots "
                f"(slot mask 0x{program_stats['slot_mask']:x}), "
                f"generation {program_document['generation']}, "
                f"map_fd {program_document['map_fd']}, "
                f"prog_fd {program_document['prog_fd']}, "
                f"link_fd {program_document['link_fd']}, "
                f"{sink_metrics['adapter_verdict_published']} published, "
                f"{sink_metrics['adapter_verdict_fail_closed_drops']} "
                f"fail-closed, closed "
                f"{'yes' if program_document['closed'] else 'no'}"
                + (
                    f", {program_document['reloads']} program "
                    f"reload(s), {program_document['load_failures']} "
                    "load failure(s)"
                    if program_document.get("reloads")
                    or program_document.get("load_failures")
                    else ""
                )
            )
        elif sink_metrics["adapter_verdict_map_slots"]:
            print(format_verdict_shim_line(sink_metrics, "adapter"))
    sys.stdout.flush()
    _wait_on_metrics_server(server, args)
    return 0


def format_xdp_program_lines(document: dict[str, Any]) -> list[str]:
    lines = [
        f"XDP verdict program: {document['insn_count']} instructions, "
        f"{document['program_size']} bytes",
        f"  map_fd: {document['map_fd']}",
        f"  map_slots: {document['map_slots']} (slot mask "
        f"0x{document['slot_mask']:x})",
        f"  generation: {document['generation']}",
        f"  value_size: {document['value_size']} bytes",
        "Disassembly:",
    ]
    for line in document["disassembly"]:
        lines.append(f"  {line}")
    if "output" in document:
        lines.append(
            f"Program written to {document['output']} "
            f"({document['program_size']} bytes)"
        )
    return lines


def format_xdp_load_lines(document: dict[str, Any]) -> list[str]:
    if "load" in document:
        program = document["program"]
        lines = [
            f"XDP program loaded: ifindex {document['ifindex']}, "
            f"generation {document['generation']}, map_fd "
            f"{document['map_fd']}, prog_fd {document['prog_fd']}, "
            f"link_fd {document['link_fd']}",
            f"  program: {program['insn_count']} instructions, "
            f"{program['program_size']} bytes, map_fd "
            f"{program['map_fd']}",
            f"  map: {program['map_slots']} slots (slot mask "
            f"0x{program['slot_mask']:x}), value size "
            f"{program['value_size']} bytes",
            "Disassembly:",
        ]
        for line in program["disassembly"]:
            lines.append(f"  {line}")
        return lines
    map_info = document["map"]
    prog = document["program"]
    link = document["link"]
    patch = document["map_fd_patch"]
    lines = [
        f"XDP load (dry run): ifindex {document['ifindex']}, "
        f"generation {document['generation']}, map slots "
        f"{map_info['slots']} (slot mask 0x{map_info['slot_mask']:x}), "
        f"value size {map_info['value_size']}",
        f"Map: {map_info['name']}, type {map_info['type_name']} "
        f"({map_info['type']}), max entries {map_info['slots']}, "
        f"bpf_attr {map_info['attr_size']} bytes",
        f"Program: {prog['name']}, type {prog['type_name']} "
        f"({prog['type']}), {prog['insn_count']} instructions "
        f"({prog['program_size']} bytes), license {prog['license']}, "
        f"map_fd placeholder {prog['map_fd_placeholder']}, "
        f"bpf_attr {prog['attr_size']} bytes",
        f"Link: ifindex {link['target_ifindex']}, attach type "
        f"{link['attach_type_name']} ({link['attach_type']}), "
        f"bpf_attr {link['attr_size']} bytes",
        f"Map fd patch: {patch['encoding']} {patch['mnemonic']} "
        f"immediate {patch['placeholder']} <- {patch['source']}",
        "FD flow:",
    ]
    for step in document["fd_flow"]:
        lines.append(f"  {step}")
    lines.append("Syscalls:")
    for index, call in enumerate(document["syscalls"], start=1):
        lines.append(
            f"  {index}. {call['name']} ({call['command']}): "
            f"{call['length']} bytes -> {call['result']}"
        )
    lines.append("Disassembly (map_fd placeholder):")
    for line in prog["disassembly"]:
        lines.append(f"  {line}")
    if "verification" in document:
        lines.append("Verification: passed")
        for line in format_xdp_verify_lines(document["verification"]):
            lines.append(f"  {line}")
    return lines


def format_xdp_verify_lines(document: dict[str, Any]) -> list[str]:
    lines = [
        f"XDP program verified: {document['insn_count']} instructions "
        f"({document['program_size']} bytes), map value "
        f"{document['value_size']} bytes",
    ]
    if "source" in document:
        lines.append(f"  source: {document['source']}")
    lines.extend([
        f"  reachable instructions: {document['reachable_insn_count']} "
        f"of {document['insn_count']}",
        f"  exits: {document['exit_count']}",
    ])
    names = document["exit_action_names"]
    for pc, code, name in zip(
        document["exit_pcs"], document["exit_actions"], names
    ):
        action = "unknown scalar" if code is None else f"{name} ({code})"
        lines.append(f"    pc {pc:04d} -> {action}")
    if document["helper_calls"]:
        calls = ", ".join(
            f"map_lookup at pc {pc:04d}" for pc in document["helper_calls"]
        )
        lines.append(f"  helper calls: {calls}")
    else:
        lines.append("  helper calls: none")
    map_fds = ", ".join(str(fd) for fd in document["map_fds"]) or "none"
    lines.append(f"  map fds: {map_fds}")
    lines.append(f"  stack bytes initialized: {document['stack_bytes']}")
    return lines


def _run_xdp_load(args: argparse.Namespace) -> int:
    options = {
        "map_slots": args.map_slots,
        "generation": args.generation,
        "map_flags": 0 if args.map_flags is None else args.map_flags,
        "map_name": args.map_name,
        "license": args.license,
        "prog_name": args.prog_name,
        "prog_flags": 0 if args.prog_flags is None else args.prog_flags,
        "verify": args.verify,
    }
    if args.dry_run:
        try:
            document = describe_xdp_program_load(args.ifindex, **options)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            json.dump(document, sys.stdout, indent=2)
            sys.stdout.write("\n")
        else:
            for line in format_xdp_load_lines(document):
                print(line)
        sys.stdout.flush()
        return 0
    try:
        session = load_xdp_program(args.ifindex, **options)
    except BpfExecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    document = session.to_dict()
    try:
        session.close()
    except BpfExecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    document["closed"] = True
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for line in format_xdp_load_lines(document):
            print(line)
    sys.stdout.flush()
    return 0


def _run_xdp_apply(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read rules file {args.rules}: {exc}", file=sys.stderr)
        return 1

    gpu_name: str | None = None
    if args.engine == "gpu":
        try:
            from .gpu import GpuUnavailableError, gpu_device_name

            classifier: Any = GpuBatchClassifier(
                ruleset, threads_per_block=args.threads
            )
        except ImportError as exc:
            print(
                f"error: GPU dependencies are not installed: {exc}",
                file=sys.stderr,
            )
            return 2
        except GpuUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        gpu_name = gpu_device_name()
        engine = "gpu-live"
    else:
        classifier = CpuBatchClassifier(ruleset)
        engine = "cpu-live"

    try:
        verdict_map = XdpVerdictMap(args.map_slots)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        frames = list(iter_pcap_frames_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read pcap file {args.pcap}: {exc}",
            file=sys.stderr,
        )
        return 1

    sink = VerdictMapSink(verdict_map)
    shim = XdpActionShim(verdict_map)
    path = LivePath(
        classifier,
        max_inflight_batches=args.max_inflight,
        max_consecutive_faults=args.quarantine_after,
    )
    results = run_xdp_actions(
        path,
        frames,
        batch_size=args.batch_size,
        verdict_map=verdict_map,
        sink=sink,
        shim=shim,
    )
    live_metrics = path.metrics()
    action_doc = xdp_action_metrics(verdict_map, sink, shim)

    samples: list[Any] = []
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.serve is not None
    ):
        samples = live_path_metrics(live_metrics, engine=engine, gpu=gpu_name)
        samples.extend(
            xdp_action_model_metrics(
                action_doc, engine=engine, include_build_info=False
            )
        )
        if not _write_stage_exports(samples, args):
            return 1
    server, serving = _start_metrics_server(args, samples)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": engine,
            "gpu": gpu_name,
            "pcap": args.pcap,
            "rules": args.rules,
            "batch_size": args.batch_size,
            **action_doc,
            **live_metrics,
            "actions": [result.to_dict() for result in results],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for result in results:
            print(format_xdp_action_text(result))
        if results:
            print()
        for line in format_live_metrics_lines(live_metrics, gpu_name):
            print(line)
        print(format_xdp_action_summary(action_doc))
        print(format_xdp_fail_closed_line(action_doc))
        print(format_verdict_map_line(action_doc))
    sys.stdout.flush()
    _wait_on_metrics_server(server, args)
    return 0


def _run_xdp_config(args: argparse.Namespace) -> int:
    try:
        plan = XdpSocketPlan(
            ifindex=args.ifindex,
            queue_id=args.queue,
            chunk_size=args.chunk_size,
            chunk_count=args.chunks,
            rx_ring_size=args.rx_ring_size,
            tx_ring_size=args.tx_ring_size,
            headroom=args.headroom,
            umem_addr=args.umem_addr,
            bind_flags=(
                XDP_COPY if args.bind_flags is None else args.bind_flags
            ),
            shared_umem_fd=args.shared_umem_fd,
            umem_flags=(
                0 if args.umem_flags is None else args.umem_flags
            ),
            tx_metadata_len=args.tx_metadata_len,
            page_size=args.page_size,
        )
        offsets = reference_mmap_offsets(2)
        document = plan.to_dict(
            offsets=offsets,
            umem_reg_version=args.umem_reg_version,
            offsets_source="reference-v2",
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for line in format_xdp_config_lines(document):
            print(line)
    sys.stdout.flush()
    return 0


def _run_xdp_exec(args: argparse.Namespace) -> int:
    try:
        plan = XdpSocketPlan(
            ifindex=args.ifindex,
            queue_id=args.queue,
            chunk_size=args.chunk_size,
            chunk_count=args.chunks,
            rx_ring_size=args.rx_ring_size,
            tx_ring_size=args.tx_ring_size,
            headroom=args.headroom,
            umem_addr=args.umem_addr,
            bind_flags=(
                XDP_COPY if args.bind_flags is None else args.bind_flags
            ),
            shared_umem_fd=args.shared_umem_fd,
            umem_flags=(
                0 if args.umem_flags is None else args.umem_flags
            ),
            tx_metadata_len=args.tx_metadata_len,
            page_size=args.page_size,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.dry_run:
        try:
            document = describe_xdp_socket(
                plan,
                umem_reg_version=args.umem_reg_version,
                query_statistics=args.query_statistics,
                query_options=args.query_options,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            json.dump(document, sys.stdout, indent=2)
            sys.stdout.write("\n")
        else:
            for line in format_xdp_exec_lines(document):
                print(line)
        sys.stdout.flush()
        return 0
    try:
        session = execute_xdp_socket(
            plan, umem_reg_version=args.umem_reg_version
        )
    except (XdpExecError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        if args.query_statistics:
            session.statistics()
        if args.query_options:
            session.options()
    except XdpExecError as exc:
        try:
            session.close()
        except XdpExecError:
            pass
        print(f"error: {exc}", file=sys.stderr)
        return 1
    try:
        session.close()
        document = session.to_dict()
    except XdpExecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for line in format_xdp_exec_session_lines(document):
            print(line)
    sys.stdout.flush()
    return 0


def _run_bpf_plan(args: argparse.Namespace) -> int:
    program = None
    if args.program is not None:
        try:
            with open(args.program, "rb") as handle:
                program = handle.read()
        except OSError as exc:
            print(f"error: cannot read program file: {exc}", file=sys.stderr)
            return 1
    try:
        plan = BpfXdpLoadPlan(
            map_slots=args.map_slots,
            value_size=args.value_size,
            map_flags=0 if args.map_flags is None else args.map_flags,
            map_name=args.map_name,
            program=program,
            insn_count=args.insn_count,
            license=args.license,
            prog_name=args.prog_name,
            prog_flags=0 if args.prog_flags is None else args.prog_flags,
            insns_addr=args.insns_addr,
            license_addr=args.license_addr,
            ifindex=args.ifindex,
        )
        document = plan.to_dict()
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for line in format_bpf_plan_lines(document):
            print(line)
    sys.stdout.flush()
    return 0


def _run_xdp_program(args: argparse.Namespace) -> int:
    try:
        program = build_verdict_program(
            map_fd=args.map_fd,
            map_slots=args.map_slots,
            generation=args.generation,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    document = program.to_dict()
    if args.output is not None:
        try:
            with open(args.output, "wb") as handle:
                handle.write(program.program)
        except OSError as exc:
            print(
                f"error: cannot write program file: {exc}",
                file=sys.stderr,
            )
            return 1
        document["output"] = args.output
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for line in format_xdp_program_lines(document):
            print(line)
    sys.stdout.flush()
    return 0


def _run_xdp_verify(args: argparse.Namespace) -> int:
    try:
        if args.allow_return.strip().lower() == "any":
            allowed = None
        else:
            allowed = parse_xdp_action_list(args.allow_return)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    kwargs: dict[str, Any] = {"value_size": args.value_size}
    if allowed is not None:
        kwargs["allowed_returns"] = allowed
    if args.expect_map_fd is not None:
        kwargs["expect_map_fd"] = args.expect_map_fd
    if args.max_insns is not None:
        kwargs["max_insns"] = args.max_insns
    if args.program is None:
        try:
            program: Any = build_verdict_program(
                map_fd=args.map_fd,
                map_slots=args.map_slots,
                generation=args.generation,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        source = "generated standard verdict program"
    else:
        try:
            with open(args.program, "rb") as handle:
                program = handle.read()
        except OSError as exc:
            print(
                f"error: cannot read program file {args.program}: {exc}",
                file=sys.stderr,
            )
            return 1
        source = args.program
    try:
        result = verify_xdp_program(program, **kwargs)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    document = result.to_dict()
    document["source"] = source
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for line in format_xdp_verify_lines(document):
            print(line)
    sys.stdout.flush()
    return 0


def _run_bpf_exec(args: argparse.Namespace) -> int:
    if args.program is None:
        print(
            "error: bpf-exec requires --program FILE with raw eBPF "
            "instruction bytes",
            file=sys.stderr,
        )
        return 2
    try:
        with open(args.program, "rb") as handle:
            program = handle.read()
    except OSError as exc:
        print(f"error: cannot read program file: {exc}", file=sys.stderr)
        return 1
    try:
        plan = BpfXdpLoadPlan(
            map_slots=args.map_slots,
            value_size=args.value_size,
            map_flags=0 if args.map_flags is None else args.map_flags,
            map_name=args.map_name,
            program=program,
            license=args.license,
            prog_name=args.prog_name,
            prog_flags=0 if args.prog_flags is None else args.prog_flags,
            ifindex=args.ifindex,
        )
        document = describe_bpf_load(plan) if args.dry_run else None
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.dry_run:
        if args.json:
            json.dump(document, sys.stdout, indent=2)
            sys.stdout.write("\n")
        else:
            for line in format_bpf_exec_lines(document):
                print(line)
        sys.stdout.flush()
        return 0
    try:
        session = execute_bpf_load(plan)
    except BpfExecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    document = session.to_dict()
    try:
        session.close()
    except BpfExecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    document["closed"] = True
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print(
            f"BPF loaded: ifindex {document['ifindex']}, map slots "
            f"{document['map']['slots']} (slot mask "
            f"0x{document['map']['slot_mask']:x}), value size "
            f"{document['map']['value_size']}"
        )
        print(
            f"Fds: map {document['map_fd']}, prog {document['prog_fd']}, "
            f"link {document['link_fd']} (closed on exit)"
        )
    sys.stdout.flush()
    return 0


def _run_bpf_info(args: argparse.Namespace) -> int:
    try:
        plan = BpfXdpLoadPlan(
            map_slots=args.map_slots,
            value_size=args.value_size,
            map_name=args.map_name,
            prog_name=args.prog_name,
            insn_count=args.insn_count,
            ifindex=args.ifindex,
        )
        map_info = (
            parse_map_info_hex(args.map_info_hex)
            if args.map_info_hex is not None
            else None
        )
        prog_info = (
            parse_prog_info_hex(args.prog_info_hex)
            if args.prog_info_hex is not None
            else None
        )
        document = describe_bpf_info(
            plan,
            map_info=map_info,
            prog_info=prog_info,
            pin_map=args.pin_map,
            pin_prog=args.pin_prog,
            get_path=args.get_path,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    identity = document["identity"]
    if identity is not None and not identity["ok"]:
        print(
            "error: kernel BPF object identity does not match the verdict "
            "plan: " + "; ".join(identity["mismatches"]),
            file=sys.stderr,
        )
        return 2
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for line in format_bpf_info_lines(document):
            print(line)
    sys.stdout.flush()
    return 0


def _run_dpdk_reta(args: argparse.Namespace) -> int:
    try:
        plan = DpdkRetaPlan(
            port_id=args.port,
            rx_queues=args.rx_queues,
            reta_size=args.reta_size,
            entries=args.entries,
            weights=args.weights,
        )
        document = describe_dpdk_reta(plan)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for line in format_dpdk_reta_lines(document):
            print(line)
    sys.stdout.flush()
    return 0


def _run_dpdk_rss(args: argparse.Namespace) -> int:
    try:
        if args.random_key:
            key = random_rss_key()
        elif args.key_seed is not None:
            key = derive_rss_key(args.key_seed)
        elif args.rss_key is not None:
            key = args.rss_key
        else:
            key = DEFAULT_RSS_KEY
        plan = DpdkRssHashPlan(
            port_id=args.port,
            rss_key=key,
            rss_hf=args.rss_hash,
            rss_hash_caps=args.rss_caps,
        )
        document = describe_dpdk_rss(plan)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for line in format_dpdk_rss_lines(document):
            print(line)
    sys.stdout.flush()
    return 0


def _dpdk_stats_hex(name: str, value: str) -> bytes:
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{name} must be hex bytes: {exc}") from exc


def _run_dpdk_stats(args: argparse.Namespace) -> int:
    try:
        plan = DpdkStatsPlan(
            port_id=args.port,
            reset_stats=args.reset_stats,
            link_nowait=args.link_nowait,
        )
        stats = None
        if args.stats_hex is not None:
            stats = unpack_eth_stats(
                _dpdk_stats_hex("--stats-hex", args.stats_hex)
            )
        previous = None
        if args.stats_prev_hex is not None:
            previous = unpack_eth_stats(
                _dpdk_stats_hex("--stats-prev-hex", args.stats_prev_hex)
            )
        link = None
        if args.link_hex is not None:
            link = unpack_eth_link(
                _dpdk_stats_hex("--link-hex", args.link_hex)
            )
        document = describe_dpdk_stats(
            plan,
            stats=stats,
            previous_stats=previous,
            link=link,
            expected_speed=args.expected_speed,
            require_full_duplex=args.require_full_duplex,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for line in format_dpdk_stats_lines(document):
            print(line)
    sys.stdout.flush()
    return 0


def _build_dpdk_init_plan(args: argparse.Namespace) -> DpdkInitPlan:
    eal = DpdkEalConfig(
        lcores=args.lcores,
        channels=args.channels,
        memory_mb=args.socket_mem,
        prefix=args.prefix,
        iova_mode=args.iova_mode,
        hugepage_dir=args.hugepage_dir,
        allow_devices=tuple(args.allow_device or ()),
        block_devices=tuple(args.block_device or ()),
        vdevs=tuple(args.vdev or ()),
        no_huge=args.no_huge,
        log_level=args.log_level,
    )
    mempool = DpdkMempoolConfig(
        name=args.mempool_name,
        num_mbufs=args.mbufs,
        cache_size=args.mbuf_cache,
        data_room_size=args.data_room,
        priv_size=args.mbuf_priv,
        socket_id=args.mempool_socket,
    )
    port = DpdkPortConfig(
        port_id=args.port,
        mtu=args.mtu,
        promiscuous=args.promiscuous,
        rx_offloads=args.rx_offloads,
        tx_offloads=args.tx_offloads,
        rss=args.rss,
        rss_hash_flags=args.rss_hash,
        rss_key=args.rss_key,
        rx_queues=args.rx_queues,
        tx_queues=args.tx_queues,
        rx_desc=args.rx_desc,
        tx_desc=args.tx_desc,
        mempool=args.mempool_name,
        socket_id=args.port_socket,
    )
    return DpdkInitPlan(eal=eal, mempools=[mempool], ports=[port])


def _run_dpdk_plan(args: argparse.Namespace) -> int:
    try:
        plan = _build_dpdk_init_plan(args)
        document = describe_dpdk_init(plan)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for line in format_dpdk_init_lines(document):
            print(line)
    sys.stdout.flush()
    return 0


def _run_dpdk_exec(args: argparse.Namespace) -> int:
    try:
        plan = _build_dpdk_init_plan(args)
        faults: dict[str, int] = {}
        for operation, code in args.fault or ():
            if operation in faults:
                raise ValueError(f"duplicate fault for {operation}")
            faults[operation] = code
        runtime = None
        if args.avail_ports is not None or faults:
            nb_ports = args.avail_ports
            if nb_ports is None:
                required = max(port.port_id for port in plan.ports) + 1
                nb_ports = max(1, required)
            runtime = SimulatedDpdkRuntime(
                nb_ports=nb_ports, fail_on=faults
            )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.dry_run:
        document = describe_dpdk_init(plan)
        if args.json:
            json.dump(document, sys.stdout, indent=2)
            sys.stdout.write("\n")
        else:
            for line in format_dpdk_init_lines(document):
                print(line)
        sys.stdout.flush()
        return 0
    try:
        session = execute_dpdk_plan(plan, runtime=runtime)
    except (DpdkExecError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        failed_session = getattr(exc, "session", None)
        if failed_session is not None and args.json:
            json.dump(failed_session.to_dict(), sys.stdout, indent=2)
            sys.stdout.write("\n")
            sys.stdout.flush()
        return 1
    try:
        session.close()
    except DpdkExecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        if args.json:
            json.dump(session.to_dict(), sys.stdout, indent=2)
            sys.stdout.write("\n")
            sys.stdout.flush()
        return 1
    document = session.to_dict()
    if args.json:
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for line in format_dpdk_exec_lines(document):
            print(line)
    sys.stdout.flush()
    return 0


def format_dpdk_burst_line(metrics: dict[str, Any]) -> str:
    line = (
        f"DPDK-BURST: port {metrics['dpdk_burst_port_id']}: "
        f"{metrics['dpdk_burst_frames_received']} received, "
        f"{metrics['dpdk_burst_enforced_passed']} transmitted, "
        f"{metrics['dpdk_burst_enforced_dropped']} dropped, "
        f"{metrics['dpdk_burst_tx_full_drops']} tx-full drops, "
        f"{metrics['dpdk_burst_frames_in_flight']} in flight, "
        f"{metrics['dpdk_burst_handles_in_flight']} handles in flight, "
        f"{metrics['dpdk_burst_rx_queues']} RX / "
        f"{metrics['dpdk_burst_tx_queues']} TX queues, "
        f"{metrics['dpdk_burst_rss_fallbacks']} RSS fallbacks"
    )
    extras: list[str] = []
    if metrics["dpdk_burst_tx_error_drops"]:
        extras.append(
            f"{metrics['dpdk_burst_tx_error_drops']} tx-error drops"
        )
    if metrics["dpdk_burst_runtime_errors"]:
        extras.append(
            f"{metrics['dpdk_burst_runtime_errors']} runtime errors"
        )
    if metrics["dpdk_burst_free_errors"]:
        extras.append(
            f"{metrics['dpdk_burst_free_errors']} free errors"
        )
    if metrics["dpdk_burst_segmented_frames"]:
        extras.append(
            f"{metrics['dpdk_burst_segmented_frames']} segmented"
        )
    for extra in extras:
        line += ", " + extra
    return line


def _run_dpdk_burst(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read rules file {args.rules}: {exc}",
            file=sys.stderr,
        )
        return 1

    gpu_name: str | None = None
    if args.engine == "gpu":
        try:
            from .gpu import GpuUnavailableError, gpu_device_name

            classifier: Any = GpuBatchClassifier(
                ruleset, threads_per_block=args.threads
            )
        except ImportError as exc:
            print(
                f"error: GPU dependencies are not installed: {exc}",
                file=sys.stderr,
            )
            return 2
        except GpuUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        gpu_name = gpu_device_name()
        engine = "gpu-live"
    else:
        classifier = CpuBatchClassifier(ruleset)
        engine = "cpu-live"

    try:
        plan = _build_dpdk_init_plan(args)
        faults: dict[str, int] = {}
        for operation, code in args.fault or ():
            if operation in faults:
                raise ValueError(f"duplicate fault for {operation}")
            faults[operation] = code
        nb_ports = args.avail_ports
        if nb_ports is None:
            required = max(port.port_id for port in plan.ports) + 1
            nb_ports = max(2, required)
        runtime = SimulatedDpdkRuntime(
            nb_ports=nb_ports,
            fail_on=faults,
            max_segments=args.mbuf_segments,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        frames = list(iter_pcap_frames_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read pcap file {args.pcap}: {exc}",
            file=sys.stderr,
        )
        return 1

    try:
        session = execute_dpdk_plan(plan, runtime=runtime)
    except (DpdkExecError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    decisions: list[LiveDecision] = []
    ingest_metrics: dict[str, Any] = {}
    live_metrics: dict[str, Any] = {}
    burst_doc: dict[str, Any] = {}
    status = 0
    try:
        try:
            for frame in frames:
                runtime.offer_rx_frame(args.port, frame)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            status = 2
        except DpdkRuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            status = 2
        except DpdkExecError as exc:
            print(f"error: {exc}", file=sys.stderr)
            status = 1
        if status == 0:
            try:
                source = DpdkBurstSource(
                    runtime, args.port, rx_queues=args.rx_queues
                )
                sink = DpdkBurstVerdictSink(
                    source, tx_queues=args.tx_queues
                )
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                status = 2
        if status == 0:
            path = LivePath(
                classifier,
                max_inflight_batches=args.max_inflight,
                max_consecutive_faults=args.quarantine_after,
            )
            loop = IngestLoop(
                source,
                path,
                ring_capacity=args.ring_capacity,
                batch_size=args.batch_size,
                sink=sink,
            )
            try:
                decisions = pump_dpdk_burst(loop, source)
            except DpdkExecError as exc:
                print(f"error: {exc}", file=sys.stderr)
                status = 1
            else:
                ingest_metrics = loop.metrics()
                live_metrics = path.metrics()
                burst_doc = dpdk_burst_metrics(runtime, source, sink)
    finally:
        try:
            session.close()
        except DpdkExecError as exc:
            if status == 0:
                print(f"error: {exc}", file=sys.stderr)
                status = 1
    if status != 0:
        return status

    samples: list[Any] = []
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.serve is not None
    ):
        samples = live_path_metrics(live_metrics, engine=engine, gpu=gpu_name)
        samples.extend(
            build_ingest_metrics(
                ingest_metrics, engine=engine, include_build_info=False
            )
        )
        samples.extend(
            dpdk_burst_model_metrics(
                burst_doc, engine=engine, include_build_info=False
            )
        )
        if not _write_stage_exports(samples, args):
            return 1
    server, serving = _start_metrics_server(args, samples)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": engine,
            "gpu": gpu_name,
            "pcap": args.pcap,
            "rules": args.rules,
            "batch_size": args.batch_size,
            **burst_doc,
            **ingest_metrics,
            **live_metrics,
            "decisions": [decision.to_dict() for decision in decisions],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for decision in decisions:
            print(format_live_decision_text(decision))
        if decisions:
            print()
        for line in format_live_metrics_lines(live_metrics, gpu_name):
            print(line)
        print(format_ingest_ring_line(ingest_metrics))
        print(format_dpdk_burst_line(burst_doc))
    sys.stdout.flush()
    _wait_on_metrics_server(server, args)
    return 0


def format_dpdk_mq_line(metrics: dict[str, Any]) -> str:
    line = (
        f"DPDK-MQ: {metrics['dpdk_mq_frames_received']} received, "
        f"{metrics['dpdk_mq_enforced_passed']} transmitted, "
        f"{metrics['dpdk_mq_enforced_dropped']} dropped, "
        f"{metrics['dpdk_mq_tx_full_drops']} tx-full drops, "
        f"{metrics['dpdk_mq_mbufs_in_use']} of "
        f"{metrics['dpdk_mq_pool_size']} x "
        f"{metrics['dpdk_mq_mbuf_size']}-byte mbufs in use, "
        f"{metrics['dpdk_mq_rx_queues']} RX / "
        f"{metrics['dpdk_mq_tx_queues']} TX queues, "
        f"{metrics['dpdk_mq_rss_fallbacks']} RSS fallbacks"
    )
    if metrics.get("dpdk_mq_segmented_frames"):
        line += f", {metrics['dpdk_mq_segmented_frames']} segmented"
    if metrics.get("dpdk_mq_tx_headroom_drains"):
        line += (
            ", "
            f"{metrics['dpdk_mq_tx_headroom_drains']} "
            "tx headroom drains"
        )
    return line


def _run_dpdk_replay(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read rules file {args.rules}: {exc}", file=sys.stderr)
        return 1

    gpu_name: str | None = None
    if args.engine == "gpu":
        try:
            from .gpu import GpuUnavailableError, gpu_device_name

            classifier: Any = GpuBatchClassifier(
                ruleset, threads_per_block=args.threads
            )
        except ImportError as exc:
            print(
                f"error: GPU dependencies are not installed: {exc}",
                file=sys.stderr,
            )
            return 2
        except GpuUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        gpu_name = gpu_device_name()
        engine = "gpu-live"
    else:
        classifier = CpuBatchClassifier(ruleset)
        engine = "cpu-live"

    try:
        port = DpdkPort(
            mbuf_size=args.mbuf_size,
            pool_size=args.pool_size,
            rx_desc_size=args.rx_desc_size,
            tx_desc_size=args.tx_desc_size,
            max_segments=args.mbuf_segments,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        frames = list(iter_pcap_frames_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read pcap file {args.pcap}: {exc}",
            file=sys.stderr,
        )
        return 1

    try:
        peer = DpdkPeer(port, frames)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    source = DpdkSource(port, peer)
    verdict_path = (
        VerdictShimPath(slots=args.verdict_map_slots)
        if args.verdict_map_slots is not None
        else None
    )
    try:
        sink = DpdkVerdictSink(
            source,
            verdict_path=verdict_path,
            tx_free_thresh=args.tx_free_thresh,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    path = LivePath(
        classifier,
        max_inflight_batches=args.max_inflight,
        max_consecutive_faults=args.quarantine_after,
    )
    loop = IngestLoop(
        source,
        path,
        ring_capacity=args.ring_capacity,
        batch_size=args.batch_size,
        sink=sink,
    )
    decisions = pump_dpdk(loop, source)

    ingest_metrics = loop.metrics()
    live_metrics = path.metrics()
    dpdk_doc = dpdk_metrics(port, peer, source, sink)

    samples: list[Any] = []
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.serve is not None
    ):
        samples = live_path_metrics(live_metrics, engine=engine, gpu=gpu_name)
        samples.extend(
            build_ingest_metrics(
                ingest_metrics, engine=engine, include_build_info=False
            )
        )
        samples.extend(
            dpdk_model_metrics(
                dpdk_doc, engine=engine, include_build_info=False
            )
        )
        if not _write_stage_exports(samples, args):
            return 1
    server, serving = _start_metrics_server(args, samples)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": engine,
            "gpu": gpu_name,
            "pcap": args.pcap,
            "rules": args.rules,
            "batch_size": args.batch_size,
            **dpdk_doc,
            **ingest_metrics,
            **live_metrics,
            "decisions": [decision.to_dict() for decision in decisions],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for decision in decisions:
            print(format_live_decision_text(decision))
        if decisions:
            print()
        for line in format_live_metrics_lines(live_metrics, gpu_name):
            print(line)
        print(format_ingest_ring_line(ingest_metrics))
        print(format_dpdk_line(dpdk_doc))
        if verdict_path is not None:
            print(format_verdict_shim_line(dpdk_doc, "dpdk"))
    sys.stdout.flush()
    _wait_on_metrics_server(server, args)
    return 0


def _run_dpdk_mq_replay(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read rules file {args.rules}: {exc}",
            file=sys.stderr,
        )
        return 1

    gpu_name: str | None = None
    if args.engine == "gpu":
        try:
            from .gpu import GpuUnavailableError, gpu_device_name

            classifier: Any = GpuBatchClassifier(
                ruleset, threads_per_block=args.threads
            )
        except ImportError as exc:
            print(
                f"error: GPU dependencies are not installed: {exc}",
                file=sys.stderr,
            )
            return 2
        except GpuUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        gpu_name = gpu_device_name()
        engine = "gpu-live"
    else:
        classifier = CpuBatchClassifier(ruleset)
        engine = "cpu-live"

    try:
        port = DpdkQueuePort(
            mbuf_size=args.mbuf_size,
            pool_size=args.pool_size,
            rx_queues=args.rx_queues,
            rx_desc_size=args.rx_desc_size,
            tx_queues=args.tx_queues,
            tx_desc_size=args.tx_desc_size,
            max_segments=args.mbuf_segments,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        frames = list(iter_pcap_frames_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read pcap file {args.pcap}: {exc}",
            file=sys.stderr,
        )
        return 1

    try:
        peer = DpdkQueuePeer(port, frames)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    source = DpdkQueueSource(port, peer)
    try:
        if args.verdict_map_slots is not None:
            sharded_map = ShardedVerdictMap(
                port.rx_queues, args.verdict_map_slots
            )
            sink = DpdkQueueVerdictSink(
                source,
                verdict_map=sharded_map,
                shim=ShardedActionShim(sharded_map),
                tx_free_thresh=args.tx_free_thresh,
            )
        else:
            sink = DpdkQueueVerdictSink(
                source, tx_free_thresh=args.tx_free_thresh
            )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    path = LivePath(
        classifier,
        max_inflight_batches=args.max_inflight,
        max_consecutive_faults=args.quarantine_after,
    )
    loop = IngestLoop(
        source,
        path,
        ring_capacity=args.ring_capacity,
        batch_size=args.batch_size,
        sink=sink,
    )
    decisions = pump_dpdk_queues(loop, source)

    ingest_metrics = loop.metrics()
    live_metrics = path.metrics()
    mq_doc = dpdk_queue_metrics(port, peer, source, sink)
    queues_doc = queue_metrics(port, peer, source)

    samples: list[Any] = []
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.serve is not None
    ):
        samples = live_path_metrics(live_metrics, engine=engine, gpu=gpu_name)
        samples.extend(
            build_ingest_metrics(
                ingest_metrics, engine=engine, include_build_info=False
            )
        )
        samples.extend(
            dpdk_queue_model_metrics(
                mq_doc, engine=engine, include_build_info=False
            )
        )
        if not _write_stage_exports(samples, args):
            return 1
    server, serving = _start_metrics_server(args, samples)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": engine,
            "gpu": gpu_name,
            "pcap": args.pcap,
            "rules": args.rules,
            "batch_size": args.batch_size,
            **mq_doc,
            **ingest_metrics,
            **live_metrics,
            "queues": queues_doc,
            "decisions": [decision.to_dict() for decision in decisions],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for decision in decisions:
            print(format_live_decision_text(decision))
        if decisions:
            print()
        for line in format_live_metrics_lines(live_metrics, gpu_name):
            print(line)
        print(format_ingest_ring_line(ingest_metrics))
        print(format_dpdk_mq_line(mq_doc))
        if args.verdict_map_slots is not None:
            print(format_sharded_verdict_line(mq_doc, "dpdk_mq"))
    sys.stdout.flush()
    _wait_on_metrics_server(server, args)
    return 0


def _run_dpdk_adapter(args: argparse.Namespace) -> int:
    if _serve_seconds_requires_serve(args):
        return 2
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read rules file {args.rules}: {exc}",
            file=sys.stderr,
        )
        return 1

    reload_specs = sorted(args.reload or [], key=lambda item: item[0])
    reload_rules: list[tuple[int, Any, str]] = []
    for index, reload_file in reload_specs:
        try:
            reload_rules.append(
                (index, load_rules_file(reload_file), reload_file)
            )
        except RuleError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(
                f"error: cannot read rules file {reload_file}: {exc}",
                file=sys.stderr,
            )
            return 1

    gpu_name: str | None = None
    if args.engine == "gpu":
        try:
            from .gpu import GpuUnavailableError, gpu_device_name

            classifier: Any = GpuBatchClassifier(
                ruleset, threads_per_block=args.threads
            )
        except ImportError as exc:
            print(
                f"error: GPU dependencies are not installed: {exc}",
                file=sys.stderr,
            )
            return 2
        except GpuUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        gpu_name = gpu_device_name()
        engine = "gpu-live"
    else:
        classifier = CpuBatchClassifier(ruleset)
        engine = "cpu-live"

    try:
        port = DpdkQueuePort(
            mbuf_size=args.mbuf_size,
            pool_size=args.pool_size,
            rx_queues=args.rx_queues,
            rx_desc_size=args.rx_desc_size,
            tx_queues=args.tx_queues,
            tx_desc_size=args.tx_desc_size,
            max_segments=args.mbuf_segments,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        frames = list(iter_pcap_frames_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"error: cannot read pcap file {args.pcap}: {exc}",
            file=sys.stderr,
        )
        return 1

    for index, _, _ in reload_rules:
        if index >= len(frames):
            print(
                f"error: reload index {index} is out of range for "
                f"{len(frames)} packets",
                file=sys.stderr,
            )
            return 2

    try:
        peer = DpdkQueuePeer(port, frames)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    source = DpdkQueueSource(port, peer)
    try:
        if args.verdict_map_slots is not None:
            sharded_map = ShardedVerdictMap(
                port.rx_queues, args.verdict_map_slots
            )
            sink = DpdkQueueVerdictSink(
                source,
                verdict_map=sharded_map,
                shim=ShardedActionShim(sharded_map),
                tx_free_thresh=args.tx_free_thresh,
            )
        else:
            sink = DpdkQueueVerdictSink(
                source, tx_free_thresh=args.tx_free_thresh
            )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    path = LivePath(
        classifier,
        max_inflight_batches=args.max_inflight,
        max_consecutive_faults=args.quarantine_after,
    )
    adapter = DpdkPumpAdapter(
        source,
        sink,
        path,
        batch_size=args.batch_size,
        max_polls=args.max_polls,
        reloads=reload_rules or None,
    )
    try:
        decisions = adapter.run()
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    live_metrics = path.metrics()
    adapter_doc = adapter.to_dict()
    mq_doc = dpdk_queue_metrics(port, peer, source, sink)
    queues_doc = queue_metrics(port, peer, source)

    samples: list[Any] = []
    if (
        args.prometheus
        or args.dashboard
        or args.otlp_file
        or args.serve is not None
    ):
        samples = live_path_metrics(live_metrics, engine=engine, gpu=gpu_name)
        samples.extend(
            dpdk_adapter_metrics(
                adapter.stats(), engine=engine, include_build_info=False
            )
        )
        samples.extend(
            dpdk_queue_model_metrics(
                mq_doc, engine=engine, include_build_info=False
            )
        )
        if not _write_stage_exports(samples, args):
            return 1
    server, serving = _start_metrics_server(args, samples)
    if not serving:
        return 1

    if args.json:
        document = {
            "engine": engine,
            "gpu": gpu_name,
            "pcap": args.pcap,
            "rules": args.rules,
            "batch_size": args.batch_size,
            "max_polls": args.max_polls,
            **mq_doc,
            **live_metrics,
            "adapter": adapter_doc,
            "queues": queues_doc,
            "decisions": [decision.to_dict() for decision in decisions],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        show_generation = bool(reload_rules)
        for decision in decisions:
            print(
                format_live_decision_text(
                    decision, show_generation=show_generation
                )
            )
        if decisions:
            print()
        for line in format_live_metrics_lines(live_metrics, gpu_name):
            print(line)
        print(
            f"Adapter: {adapter_doc['dpdk_adapter_frames_received']} frames "
            f"received, {adapter_doc['dpdk_adapter_receives']} receives, "
            f"{adapter_doc['dpdk_adapter_batches']} batches, "
            f"{adapter_doc['dpdk_adapter_submit_retries']} backpressure "
            f"retries, {adapter_doc['dpdk_adapter_reloads_applied']} reloads "
            f"applied, {adapter_doc['dpdk_adapter_frames_in_flight']} in "
            f"flight, stopped {adapter_doc['dpdk_adapter_stopped_by']}"
        )
        print(format_dpdk_mq_line(mq_doc))
        if args.verdict_map_slots is not None:
            print(format_sharded_verdict_line(mq_doc, "dpdk_mq"))
    sys.stdout.flush()
    _wait_on_metrics_server(server, args)
    return 0


def _run_gpu_parse(args: argparse.Namespace) -> int:
    try:
        frames = list(iter_pcap_frames_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read pcap file {args.pcap}: {exc}", file=sys.stderr)
        return 1

    try:
        from .gpu import GpuUnavailableError, gpu_device_name, parse_headers_gpu
    except ImportError as exc:
        print(f"error: GPU dependencies are not installed: {exc}", file=sys.stderr)
        return 2

    try:
        batch = parse_headers_gpu(
            [frame.data for frame in frames],
            threads_per_block=args.threads,
        )
    except GpuUnavailableError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        parsed = batch.parsed_count
        document = {
            "engine": "gpu-header-parser",
            "gpu": gpu_device_name(),
            "packets": batch.count,
            "parsed": parsed,
            "unparsed": batch.count - parsed,
            "headers": [
                _gpu_header_dict(frame, batch, position)
                for position, frame in enumerate(frames)
            ],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    for position, frame in enumerate(frames):
        print(format_gpu_header_text(frame, batch, position))
    if frames:
        print()
    parsed = batch.parsed_count
    print(f"GPU: {gpu_device_name() or 'unknown'}")
    print(f"Packets: {batch.count}")
    print(f"Parsed: {parsed}")
    print(f"Unparsed: {batch.count - parsed}")
    return 0


def _run_gpu_classify(args: argparse.Namespace) -> int:
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read rules file {args.rules}: {exc}", file=sys.stderr)
        return 1

    try:
        frames = list(iter_pcap_frames_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read pcap file {args.pcap}: {exc}", file=sys.stderr)
        return 1

    try:
        from .gpu import (
            GpuUnavailableError,
            classify_frames_gpu,
            gpu_device_name,
        )
    except ImportError as exc:
        print(f"error: GPU dependencies are not installed: {exc}", file=sys.stderr)
        return 2

    try:
        batch = classify_frames_gpu(
            [frame.data for frame in frames],
            ruleset,
            threads_per_block=args.threads,
        )
    except GpuUnavailableError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        document = {
            "engine": "gpu-classifier",
            "gpu": gpu_device_name(),
            "packets": batch.count,
            "default_action": ruleset.default_action,
            "default_hits": batch.default_hits,
            "rules": [
                {
                    "name": rule.name,
                    "action": rule.action,
                    "hits": int(batch.rule_hits[index]),
                }
                for index, rule in enumerate(ruleset.rules)
            ],
            "verdicts": [
                _gpu_verdict_dict(frame, batch, position)
                for position, frame in enumerate(frames)
            ],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    for position, frame in enumerate(frames):
        print(format_gpu_verdict_text(frame, batch, position))
    if frames:
        print()
    print(f"GPU: {gpu_device_name() or 'unknown'}")
    print(f"Packets: {batch.count}")
    print(f"Default ({ruleset.default_action}): {batch.default_hits}")
    for index, rule in enumerate(ruleset.rules):
        print(f"Rule {rule.name} ({rule.action}): {int(batch.rule_hits[index])}")
    return 0


def _run_gpu_bench(args: argparse.Namespace) -> int:
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read rules file {args.rules}: {exc}", file=sys.stderr)
        return 1

    try:
        list(iter_pcap_frames_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read pcap file {args.pcap}: {exc}", file=sys.stderr)
        return 1

    try:
        from .gpubench import (
            GpuUnavailableError,
            benchmark_gpu_classify,
            result_to_dict as gpu_bench_to_dict,
        )
    except ImportError as exc:
        print(f"error: GPU dependencies are not installed: {exc}", file=sys.stderr)
        return 2

    try:
        result = benchmark_gpu_classify(
            ruleset,
            args.pcap,
            batch_sizes=args.batch_sizes,
            repeats=args.repeat,
            warmup=args.warmup,
            threads_per_block=args.threads,
            rules_path=args.rules,
        )
    except GpuUnavailableError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        json.dump(gpu_bench_to_dict(result), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    print(format_gpu_bench_text(result))
    return 0


def _run_rulepack(args: argparse.Namespace) -> int:
    command = args.rulepack_command
    if command == "list":
        try:
            packs = discover_rule_packs(args.packs)
        except RulePackError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(
                f"error: cannot read rule packs directory {args.packs}: {exc}",
                file=sys.stderr,
            )
            return 1
        if args.json:
            document = {
                "packs_dir": args.packs,
                "count": len(packs),
                "packs": [rule_pack_to_dict(pack) for pack in packs],
            }
            json.dump(document, sys.stdout, indent=2)
            sys.stdout.write("\n")
            return 0
        print(f"Rule packs: {args.packs} ({len(packs)} found)")
        for pack in packs:
            line = (
                f"  {pack.name} v{pack.version}: {pack.rule_count} rules, "
                f"{pack.signature_count} signatures"
            )
            if pack.description:
                line += f" - {pack.description}"
            print(line)
        return 0

    if command == "show":
        try:
            pack = find_rule_pack(args.packs, args.name)
        except RulePackError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(
                f"error: cannot read rule packs directory {args.packs}: {exc}",
                file=sys.stderr,
            )
            return 1
        if args.json:
            json.dump(rule_pack_to_dict(pack), sys.stdout, indent=2)
            sys.stdout.write("\n")
            return 0
        print(f"Pack: {pack.name} v{pack.version}")
        if pack.description:
            print(f"Description: {pack.description}")
        print(f"Path: {pack.path}")
        if pack.ruleset is not None:
            print(
                f"Rules: {pack.rules_file} ({pack.rule_count} rules, "
                f"default {pack.ruleset.default_action})"
            )
            for rule in pack.ruleset.rules:
                print(f"  {rule.name} ({rule.action})")
        else:
            print("Rules: none")
        if pack.signatures is not None:
            print(
                f"Signatures: {pack.signatures_file} "
                f"({pack.signature_count} signatures)"
            )
            for signature in pack.signatures.signatures:
                print(
                    f"  {signature.name} ({signature.kind}, "
                    f"severity={signature.severity})"
                )
        else:
            print("Signatures: none")
        return 0

    if command == "validate":
        try:
            results = validate_rule_packs(args.packs)
        except RulePackError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(
                f"error: cannot read rule packs directory {args.packs}: {exc}",
                file=sys.stderr,
            )
            return 1
        failures = [result for result in results if not result.valid]
        for failure in failures:
            print(f"error: {failure.error}", file=sys.stderr)
        if failures:
            return 2
        if args.json:
            document = {
                "packs_dir": args.packs,
                "valid": True,
                "validated": len(results),
                "packs": [
                    rule_pack_to_dict(result.pack)
                    for result in results
                    if result.pack is not None
                ],
            }
            json.dump(document, sys.stdout, indent=2)
            sys.stdout.write("\n")
            return 0
        print(f"Validated {len(results)} rule packs in {args.packs}")
        for result in results:
            pack = result.pack
            assert pack is not None
            print(
                f"  {pack.name} v{pack.version}: {pack.rule_count} rules, "
                f"{pack.signature_count} signatures"
            )
        return 0

    print(f"error: unknown rulepack command {command!r}", file=sys.stderr)
    return 2


def _run_doctor(args: argparse.Namespace) -> int:
    from .setupcheck import doctor_exit_code, render_report, run_checks

    report = run_checks(gpu_required=args.require_gpu)
    if args.json:
        json.dump(report.to_dict(), sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print(render_report(report))
    return doctor_exit_code(report)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "pcap":
        return _run_pcap(args)
    if args.command == "bench":
        return _run_bench(args)
    if args.command == "bench-suite":
        return _run_bench_suite(args)
    if args.command == "flows":
        return _run_flows(args)
    if args.command == "nat":
        return _run_nat(args)
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "stream-scan":
        return _run_stream_scan(args)
    if args.command == "live-apply":
        return _run_live_apply(args)
    if args.command == "ingest":
        return _run_ingest(args)
    if args.command == "xdp-replay":
        return _run_xdp_replay(args)
    if args.command == "xdp-adapter":
        return _run_xdp_adapter(args)
    if args.command == "xdp-apply":
        return _run_xdp_apply(args)
    if args.command == "bpf-plan":
        return _run_bpf_plan(args)
    if args.command == "bpf-exec":
        return _run_bpf_exec(args)
    if args.command == "bpf-info":
        return _run_bpf_info(args)
    if args.command == "xdp-program":
        return _run_xdp_program(args)
    if args.command == "xdp-load":
        return _run_xdp_load(args)
    if args.command == "xdp-verify":
        return _run_xdp_verify(args)
    if args.command == "xdp-config":
        return _run_xdp_config(args)
    if args.command == "xdp-exec":
        return _run_xdp_exec(args)
    if args.command == "dpdk-plan":
        return _run_dpdk_plan(args)
    if args.command == "dpdk-exec":
        return _run_dpdk_exec(args)
    if args.command == "dpdk-reta":
        return _run_dpdk_reta(args)
    if args.command == "dpdk-rss":
        return _run_dpdk_rss(args)
    if args.command == "dpdk-stats":
        return _run_dpdk_stats(args)
    if args.command == "dpdk-replay":
        return _run_dpdk_replay(args)
    if args.command == "dpdk-mq-replay":
        return _run_dpdk_mq_replay(args)
    if args.command == "dpdk-adapter":
        return _run_dpdk_adapter(args)
    if args.command == "dpdk-burst":
        return _run_dpdk_burst(args)
    if args.command == "rulepack":
        return _run_rulepack(args)
    if args.command == "gpu-parse":
        return _run_gpu_parse(args)
    if args.command == "gpu-classify":
        return _run_gpu_classify(args)
    if args.command == "gpu-bench":
        return _run_gpu_bench(args)
    if args.command == "doctor":
        return _run_doctor(args)
    parser.error(f"unknown command {args.command!r}")
    return 2
