"""Regenerate the dpdk-exec goldens from the Python reference.

Run from the repo root: python blood/parity/make_dpdk_exec_fixtures.py
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'blood' / 'fixtures'

KEY_HEX = '6d5a' * 20

FULL_ARGS = [
    '--lcores', '0-1',
    '--channels', '2',
    '--socket-mem', '256',
    '--prefix', 'fb0',
    '--iova-mode', 'pa',
    '--hugepage-dir', '/huge',
    '--allow-device', '0000:01:00.0',
    '--block-device', '0000:02:00.0',
    '--vdev', 'net_ring0',
    '--log-level', 'lib.eal:8',
    '--mempool-name', 'pool0',
    '--mbufs', '1023',
    '--mbuf-cache', '128',
    '--data-room', '2400',
    '--mbuf-priv', '8',
    '--mempool-socket', '1',
    '--port', '2',
    '--mtu', '9000',
    '--promiscuous',
    '--rx-queues', '2',
    '--tx-queues', '2',
    '--rx-desc', '128',
    '--tx-desc', '256',
    '--rx-offloads', 'ipv4-csum,rss-hash',
    '--tx-offloads', 'ipv4-csum,multi-segs',
    '--rss',
    '--rss-hash', 'tcp-ipv4,udp-ipv4',
    '--rss-key', KEY_HEX,
    '--port-socket', '3',
]

RSS_ARGS = [
    '--no-huge',
    '--mbufs', '511',
    '--mbuf-cache', '128',
    '--rx-queues', '2',
    '--rx-offloads', 'rss-hash',
    '--rss',
    '--rss-hash', 'tcp-ipv4',
    '--promiscuous',
]

MULTI_ARGS = [
    '--lcores', '0-3',
    '--port', '1',
    '--promiscuous',
    '--rx-queues', '2',
    '--tx-queues', '2',
    '--rx-desc', '128',
    '--tx-desc', '256',
    '--tx-offloads', 'ipv4-csum,multi-segs',
    '--mempool-socket', '-1',
    '--port-socket', '-1',
]

CASES = [
    ('dpdk-exec.default', []),
    ('dpdk-exec.full', FULL_ARGS),
    ('dpdk-exec.rss', RSS_ARGS),
    ('dpdk-exec.multi', MULTI_ARGS),
]

FAIL_CASES = [
    (
        'dpdk-exec.rollback-promisc',
        ['--promiscuous', '--fault', 'rte_eth_promiscuous_enable:EIO', '--json'],
    ),
    (
        'dpdk-exec.rollback-start',
        ['--fault', 'rte_eth_dev_start:ENODEV', '--json'],
    ),
    (
        'dpdk-exec.teardown-close',
        ['--fault', 'rte_eth_dev_close:EBUSY', '--json'],
    ),
    (
        'dpdk-exec.count-fail',
        ['--port', '3', '--avail-ports', '2', '--json'],
    ),
]


def run(args):
    return subprocess.run(
        [sys.executable, '-m', 'firebreak', 'dpdk-exec'] + args,
        cwd=ROOT,
        capture_output=True,
    )


def main():
    for slug, args in CASES:
        for suffix, extra in (
            ('.text.expected.txt', []),
            ('.json.expected.json', ['--json']),
        ):
            result = run(args + extra)
            if result.returncode != 0:
                raise SystemExit(
                    'dpdk-exec %s failed: %s'
                    % (slug, result.stderr.decode('utf-8', errors='replace'))
                )
            text = result.stdout.decode('utf-8').replace('\r\n', '\n')
            (FIXTURES / (slug + suffix)).write_text(
                text, encoding='utf-8', newline='\n'
            )
    for slug, args in FAIL_CASES:
        result = run(args)
        if result.returncode != 1:
            raise SystemExit(
                'dpdk-exec %s expected exit 1, got %d'
                % (slug, result.returncode)
            )
        text = result.stdout.decode('utf-8').replace('\r\n', '\n')
        err = result.stderr.decode('utf-8').replace('\r\n', '\n')
        (FIXTURES / (slug + '.json.expected.json')).write_text(
            text, encoding='utf-8', newline='\n'
        )
        (FIXTURES / (slug + '.stderr.expected.txt')).write_text(
            err, encoding='utf-8', newline='\n'
        )
    print('wrote dpdk-exec fixtures')


if __name__ == '__main__':
    main()
