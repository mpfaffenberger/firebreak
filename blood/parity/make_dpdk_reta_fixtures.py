"""Regenerate the dpdk-reta goldens from the Python reference.

Run from the repo root: python blood/parity/make_dpdk_reta_fixtures.py
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'blood' / 'fixtures'

CASES = [
    (
        'default',
        [],
    ),
    (
        'entries',
        [
            '--port',
            '1',
            '--rx-queues',
            '2',
            '--reta-size',
            '4',
            '--entries',
            '0,1,1,0',
        ],
    ),
    (
        'weights',
        [
            '--port',
            '2',
            '--rx-queues',
            '3',
            '--reta-size',
            '16',
            '--weights',
            '2,1,1',
        ],
    ),
]


def main():
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT)
    for slug, args in CASES:
        variants = [
            (args, 'dpdk-reta.%s.text.expected.txt' % slug),
            (args + ['--json'], 'dpdk-reta.%s.json.expected.json' % slug),
        ]
        for extra, name in variants:
            result = subprocess.run(
                [sys.executable, '-m', 'firebreak', 'dpdk-reta'] + extra,
                cwd=ROOT,
                env=env,
                capture_output=True,
            )
            if result.returncode != 0:
                raise SystemExit(
                    'firebreak dpdk-reta failed (%d): %s'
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
