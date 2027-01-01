"""Regenerate the dpdk-plan goldens from the Python reference.

Run from the repo root: python blood/parity/make_dpdk_plan_fixtures.py
"""
import os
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

CASES = [
    ('default', []),
    ('full', FULL_ARGS),
    (
        'rss',
        [
            '--no-huge',
            '--mbufs', '255',
            '--mbuf-cache', '128',
            '--rx-queues', '2',
            '--rx-offloads', 'rss-hash',
            '--rss',
            '--rss-hash', 'tcp-ipv4',
        ],
    ),
    (
        'multi',
        [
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
        ],
    ),
]


def main():
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT)
    for slug, args in CASES:
        variants = [
            (args, 'dpdk-plan.%s.text.expected.txt' % slug),
            (args + ['--json'], 'dpdk-plan.%s.json.expected.json' % slug),
        ]
        for extra, name in variants:
            result = subprocess.run(
                [sys.executable, '-m', 'firebreak', 'dpdk-plan'] + extra,
                cwd=ROOT,
                env=env,
                capture_output=True,
            )
            if result.returncode != 0:
                raise SystemExit(
                    'firebreak dpdk-plan failed (%d): %s'
                    % (
                        result.returncode,
                        result.stderr.decode('utf-8', 'replace'),
                    )
                )
            out = result.stdout.replace(b'\r\n', b'\n')
            (FIXTURES / name).write_bytes(out)
            print('%s (%d bytes)' % (name, len(out)))


if __name__ == '__main__':
    main()
