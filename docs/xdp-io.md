# AF_XDP poll/sendto I/O layer (`firebreak.xdpio`)

`firebreak.xdpexec` ([xdp-exec.md](xdp-exec.md)) opens an AF_XDP socket,
registers UMEM, maps the four rings and binds, returning an open
`XdpSocketSession`. `firebreak.xdpabi` ([xdp-abi.md](xdp-abi.md)) provides
`XdpRingBuffer`, a byte-level view of one kernel-mapped ring.

`firebreak.xdpio` adds the two syscalls a real packet pump needs on top of
that session: the `poll()` readiness check and the `sendto()` wakeup kick.

## Usage

```python
from firebreak.xdpabi import XDP_COPY, XDP_USE_NEED_WAKEUP, XdpSocketPlan
from firebreak.xdpexec import execute_xdp_socket
from firebreak.xdpio import LinuxXdpIoSyscall, XdpSocketIo

plan = XdpSocketPlan(
    ifindex=2,
    chunk_count=2048,
    rx_ring_size=64,
    tx_ring_size=64,
    bind_flags=XDP_COPY | XDP_USE_NEED_WAKEUP,
)
boundary = LinuxXdpIoSyscall()
with execute_xdp_socket(plan, syscall=boundary) as session:
    io = XdpSocketIo(session)
    fill = io.ring("fill")
    start = fill.reserve(1)
    fill.write_addrs(start, [0])
    fill.submit(1)
    io.kick_if_needed("fill")
    result = io.poll(timeout_ms=0)
    if result.rx_ready:
        ...
```

`LinuxXdpIoSyscall` extends `LinuxXdpSocketSyscall` with `poll()` and
`sendto()`, so the same object can execute the setup and the I/O calls. The
boundary is a plain object with `poll(fd, events, timeout_ms)` and
`sendto(fd, data, flags, address)` methods (on top of the setup methods), so
tests and other hosts pass a simulated kernel.

## pollfd codec

- `pack_pollfd(fd, events)` encodes one 8-byte little-endian
  `struct pollfd` (`fd`, `events`, `revents=0`); `unpack_pollfd(data)`
  returns `(fd, events, revents)`. `XDP_POLLFD_SIZE` is 8.
- `poll_flag_names(bits)` maps an event mask to symbolic names
  (`POLLIN`, `POLLOUT`, `POLLERR`, `POLLHUP`, `POLLNVAL`), with unknown
  bits shown as `0x...`.
- `XdpPollResult` holds `fd`, `events`, `revents`, and `timeout_ms` and
exposes `timed_out` (`revents == 0`), `ready`, `rx_ready` (`POLLIN`),
  `tx_ready` (`POLLOUT`), `error` (`POLLERR`), `hangup` (`POLLHUP`),
  `invalid` (`POLLNVAL`), `flag_names`, and `to_dict()`.

## `XdpSocketIo`

`XdpSocketIo(session, syscall=None)` wraps an open `XdpSocketSession`. By
default it uses `session.syscall`; it requires a boundary that provides
callable `poll()` and `sendto()` methods, otherwise it raises `ValueError`.

- `kick(reason="wakeup")` issues the AF_XDP wakeup
  `sendto(fd, NULL, 0, MSG_DONTWAIT, NULL, 0)`, returns an
  `XdpWakeupRecord(fd, flags, bytes_sent, reason)`, and increments `kicks`.
  A syscall failure surfaces as `XdpSyscallError` with operation
  `sendto(AF_XDP kick)`; a malformed return value raises `XdpExecError`.
- `poll(events=POLLIN|POLLOUT, timeout_ms=0)` polls the socket and returns
  an `XdpPollResult`; it increments `polls`, `timed_out_polls` for timeout
  results, and `error_polls` when `revents` carries `POLLERR`, `POLLHUP`, or
  `POLLNVAL`. `events` may only request `POLLIN`/`POLLOUT` (the error bits
  are always reported in `revents`); `timeout_ms` is `-1` (block) or
  `0..2147483647`. Syscall failures surface as `XdpSyscallError` with
  operation `poll(AF_XDP)`.
- `ring(name)` returns the cached `XdpRingBuffer` view over the session's
  mapped `rx`, `tx`, `fill`, or `completion` ring region. `rx`/`tx` are
  `desc` rings sized by `rx_ring_size`/`tx_ring_size`; `fill`/`completion`
  are `addr` rings sized like `rx`/`tx`, all at the kernel-reported offsets.
  The view points at the real mapped memory (`ctypes` from the mapping
  address), so reserve/write/submit and peek/read/release operate in place.
  Unknown ring names raise `KeyError`.
- `kick_if_needed(ring_name, reason=None)` reads the ring's
  `XDP_RING_NEED_WAKEUP` flag (`XdpRingBuffer.needs_wakeup`) and kicks only
  when it is set, matching the libbpf `xsk_ring_prod__needs_wakeup()`
  pattern. With v1 `XDP_MMAP_OFFSETS` there is no flags field, so it never
  kicks.
- `stats()` returns `fd`, `closed`, `kicks`, `polls`, `timed_out_polls`,
  `error_polls`, attached `rings`, `last_kick`, and `last_poll`.

Every operation that touches the socket (`kick`, `poll`, `ring`, and
`kick_if_needed`) raises `XdpExecError` once the session is closed, since
the fd and mappings are gone.

## `LinuxXdpIoSyscall`

- Requires Linux (`XdpPlatformError` otherwise, like
  `LinuxXdpSocketSyscall`), loads libc through `ctypes`, and translates a
  failed call plus `errno` into `XdpSyscallError` (`poll(AF_XDP)` or
  `sendto(AF_XDP)`).
- `poll(fd, events, timeout_ms=0)` packs `struct pollfd`, calls libc
  `poll(1, timeout)`, and returns the `revents` the kernel wrote back.
- `sendto(fd, data=b"", flags=0, address=None)` passes a null buffer and
  zero length when `data` is empty (the AF_XDP kick form) and returns the
  sent byte count.

## Testing on the RTX 3090 host

The syscall boundary is injectable, so the layer is tested on Windows
against a simulated kernel whose `mmap` returns real allocated `ctypes`
buffers (`firebreak.xdpsim.SimulatedXdpKernel` is the reusable version for
the pump adapter and `firebreak xdp-adapter` CLI; see
[xdp-adapter.md](xdp-adapter.md)): tests write descriptors and UMEM addresses through the
`XdpRingBuffer` views attached by `ring()`, set `XDP_RING_NEED_WAKEUP` in
mapped ring memory, record `sendto()`/`poll()` calls, and cover the ctypes
wrapper with a fake libc, errno translation, argument validation, error
paths, and closed-session guards. See `tests/test_xdpio.py`.

## Out of scope

The AF_XDP ring packet pump loop lives in `firebreak.xdppump` (see
[xdp-pump.md](xdp-pump.md)); wiring the session and pump to
`XdpSource`/`XdpVerdictSink` in a live Linux adapter loop, multi-queue
sockets, real AF_XDP syscalls against a live kernel from the Windows host
(there is none), and real kernel program loading remain out of scope; the
eBPF instruction model/interpreter is in [xdp-program.md](xdp-program.md).
