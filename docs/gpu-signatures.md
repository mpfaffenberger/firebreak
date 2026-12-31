# Firebreak GPU literal signature scanner (Phase 3 fast path)

This document describes the GPU companion to the CPU reference payload
signature matcher (`firebreak.gpusignatures`, `firebreak scan --engine gpu`):
a Numba CUDA kernel that scans parsed packet payloads for literal `content`
and `hex` signatures, with the same header-predicate, `nocase`, and
earliest-match semantics as `firebreak.signatures.SignatureScanner`.

## Scope

- Supported signature kinds: literal `content` (UTF-8 bytes, optional ASCII
  `nocase`) and `hex`. Regex signatures stay CPU-only; a signature set
  containing a `regex` signature is rejected with `GpuSignatureError`.
- Header predicates use the exact rule-format predicate semantics (`src`,
  `dst`, `protocol`, `src_port`, `dst_port`, `tcp_flags`).
- Every literal signature is evaluated for every parsed packet with a
  non-empty payload, in signature file order. Each signature reports at most
  one match per packet: its earliest occurrence, with byte offset and pattern
  length. Unparsed packets and packets with no payload never match.
- Payload extraction and header parsing stay on the CPU reference path
  (`firebreak.pcap.parse_frame`) so payload bytes match `Packet.payload`
  exactly, including IPv4 total-length trimming, TCP options, UDP headers,
  ICMP/other payloads, and non-first fragments. The per-batch payload matrix
  and packet fields are uploaded to the GPU, where the matching kernel runs.

## API

`firebreak.gpusignatures` exposes:

- `compile_literal_signatures(signatures)` -> `LiteralSignatureTable` with a
  zero-padded `uint8` pattern matrix, pattern lengths, `nocase` flags, and the
  compiled header-predicate rule table in the same 12-column `int64` layout
  as the GPU classifier.
- `GpuSignatureScanner(signatures, threads_per_block=256, batch_size=256)`:
  `scan_packets(packets)`, `scan(packets)`, `summary()`, and the same counters
  as `SignatureScanner` (`packets`, `unparsed`, `packets_with_matches`,
  `total_matches`, `signature_hits`), plus `batches` for the number of GPU
  batches launched. Signature tables are uploaded once per scanner; each
  batch uploads only its packet payloads and header fields.
- `GpuSignatureError` when a regex signature is present.

## CLI

```powershell
python -m firebreak scan --signatures path\to\signatures.yaml --engine gpu path\to\trace.pcap
python -m firebreak scan --signatures path\to\signatures.yaml --engine gpu --batch-size 512 --threads 128 --json path\to\trace.pcap
```

`--engine gpu` uses the same text, JSON, `--alerts`, and
`--prometheus`/`--dashboard`/`--otlp-file` outputs as the default CPU engine,
with `engine="gpu-signatures"` in JSON and telemetry. Regex signatures exit
`2` with an error naming the CPU-only signatures; an unavailable GPU exits
`2` with the Numba CUDA setup message.

## Testing

`tests/test_gpu_signatures.py` differentially checks the GPU scanner against
`SignatureScanner` on the RTX 3090 host: fixture cases for content, hex,
`nocase`, header predicates, earliest offsets, unparsed/empty/non-first-fragment
packets, batching, a seeded randomized corpus, and CLI JSON/alert parity.
Run it with:

```powershell
python -m pytest tests/test_gpu_signatures.py -q
```

## Limits and follow-ups

- GPU scanning covers per-packet literal signatures only; regex matching and
  stream-level reassembly stay on the CPU reference.
- Each batch uploads the padded payload matrix; a live path that streams
  payloads directly from NIC memory and reusable pinned buffers is a later
  optimization, along with a GPU benchmark sweep for signature matching.
