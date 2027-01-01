"""Regenerate the bpf-exec dry-run goldens from the Python reference.

Run from the repo root: python blood/parity/make_bpf_exec_fixtures.py
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'blood' / 'fixtures'

PROGRAM16 = str(FIXTURES / 'bpf-exec.program16.bin')
PROGRAM24 = str(FIXTURES / 'bpf-exec.program24.bin')


def _write_program(name, size):
    data = bytes(range(size))
    (FIXTURES / name).write_bytes(data)


def main():
    FIXTURES.mkdir(parents=True, exist_ok=True)
    _write_program('bpf-exec.program16.bin', 16)
    _write_program('bpf-exec.program24.bin', 24)
    cases = [
        ('default', ['--dry-run', '--program', PROGRAM16]),
        (
            'flags',
            [
                '--dry-run',
                '--program',
                PROGRAM24,
                '--ifindex',
                '7',
                '--map-slots',
                '32',
                '--value-size',
                '24',
                '--map-name',
                'mymap',
                '--prog-name',
                'myprog',
                '--license',
                'MIT',
            ],
        ),
        (
            'flags-only',
            [
                '--dry-run',
                '--program',
                PROGRAM16,
                '--map-flags',
                'no-prealloc,rdonly',
                '--prog-flags',
                'strict-alignment',
            ],
        ),
        (
            'wide',
            [
                '--dry-run',
                '--program',
                PROGRAM16,
                '--map-slots',
                '1024',
                '--ifindex',
                '3',
            ],
        ),
    ]
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT)
    for slug, args in cases:
        variants = [
            (args, 'bpf-exec.%s.text.expected.txt' % slug),
            (args + ['--json'], 'bpf-exec.%s.json.expected.json' % slug),
        ]
        for extra, name in variants:
            result = subprocess.run(
                [sys.executable, '-m', 'firebreak', 'bpf-exec'] + extra,
                cwd=ROOT,
                env=env,
                capture_output=True,
            )
            if result.returncode != 0:
                raise SystemExit(
                    'firebreak bpf-exec failed (%d): %s'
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
