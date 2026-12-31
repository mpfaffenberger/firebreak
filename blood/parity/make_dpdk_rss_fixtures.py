'''Regenerate the dpdk-rss goldens from the Python reference.

Run from the repo root: python blood/parity/make_dpdk_rss_fixtures.py
'''
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'blood' / 'fixtures'

KEY_HEX = 'aa' * 40

CASES = [
    (
        'default',
        [],
    ),
    (
        'seed',
        ['--key-seed', 'rotate-2026', '--port', '2'],
    ),
    (
        'caps',
        [
            '--key-seed',
            'steer-2026',
            '--port',
            '3',
            '--rss-hash',
            'ipv4,tcp-ipv4,tcp-ipv6',
            '--rss-caps',
            'ipv4,tcp-ipv4,tcp-ipv6,udp-ipv4',
        ],
    ),
    (
        'key',
        [
            '--rss-key',
            KEY_HEX,
            '--port',
            '1',
            '--rss-hash',
            'ipv4,tcp-ipv4,udp-ipv4',
        ],
    ),
]


def main():
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT)
    for slug, args in CASES:
        variants = [
            (args, 'dpdk-rss.%s.text.expected.txt' % slug),
            (args + ['--json'], 'dpdk-rss.%s.json.expected.json' % slug),
        ]
        for extra, name in variants:
            result = subprocess.run(
                [sys.executable, '-m', 'firebreak', 'dpdk-rss'] + extra,
                cwd=ROOT,
                env=env,
                capture_output=True,
            )
            if result.returncode != 0:
                raise SystemExit(
                    'firebreak dpdk-rss failed (%d): %s'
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
