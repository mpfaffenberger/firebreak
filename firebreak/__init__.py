"""Firebreak: a GPU-accelerated firewall/IDS fast path.

Phase 0 ships the CPU reference engine: rule parsing, scalar packet
classification, classic pcap replay, and the ``firebreak pcap`` CLI.
Phase 1 starts with the GPU batch upload and header parser in
``firebreak.gpu`` and the ``firebreak gpu-parse`` CLI. Phase 2 starts
with the CPU reference flow table and connection tracking model in
``firebreak.flowtable`` and the ``firebreak flows`` CLI, and the NAT
stage in ``firebreak.nat`` with the ``firebreak nat`` CLI. Phase 3
starts with the CPU reference payload signature matcher in
``firebreak.signatures`` and the ``firebreak scan`` CLI, plus the GPU
literal-signature scanner in ``firebreak.gpusignatures``
(``firebreak scan --engine gpu``), TCP stream reassembly and
stream-level matching in ``firebreak.streams`` with the
``firebreak stream-scan`` CLI. Phase 4 live-path verdict
application and ingress live in ``firebreak.livepath`` and
``firebreak.ingest``, with the AF_XDP UMEM and descriptor-ring model
in ``firebreak.xdp`` and the ``firebreak xdp-replay`` CLI. Phase 5
starts with rule packs in
``firebreak.rulepacks`` and the ``firebreak rulepack`` CLI, plus
live-path telemetry exporters in ``firebreak.telemetry``.
Environment and packaging self-checks live in ``firebreak.setupcheck``
and the ``firebreak doctor`` CLI.
"""

__version__ = "0.1.0"
