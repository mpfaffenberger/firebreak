'''Regenerate the bench-suite goldens from the Python reference.

Run from the repo root: python blood/parity/make_bench_suite_fixtures.py
'''
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'blood' / 'fixtures'


def main():
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT)
    cases = [
        (['--suite', 'bench-suite.yaml'], 'bench-suite.text.expected.txt'),
        (
            ['--suite', 'bench-suite.yaml', '--json'],
            'bench-suite.json.expected.json',
        ),
    ]
    for extra, name in cases:
        result = subprocess.run(
            [sys.executable, '-m', 'firebreak', 'bench-suite'] + extra,
            cwd=FIXTURES,
            env=env,
            capture_output=True,
        )
        if result.returncode not in (0, 1):
            raise SystemExit(
                'firebreak bench-suite failed (%d): %s'
                % (result.returncode, result.stderr.decode('utf-8', 'replace'))
            )
        out = result.stdout.replace(b'\r\n', b'\n')
        (FIXTURES / name).write_bytes(out)
        print('%s (%d bytes, exit %d)' % (name, len(out), result.returncode))


if __name__ == '__main__':
    main()
