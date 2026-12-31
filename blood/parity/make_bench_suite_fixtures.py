'''Regenerate the bench-suite goldens from the Python reference.

Run from the repo root: python blood/parity/make_bench_suite_fixtures.py
'''
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'blood' / 'fixtures'


def _run(extra, required_codes):
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT)
    result = subprocess.run(
        [sys.executable, '-m', 'firebreak', 'bench-suite'] + extra,
        cwd=FIXTURES,
        env=env,
        capture_output=True,
    )
    if result.returncode not in required_codes:
        raise SystemExit(
            'firebreak bench-suite failed (%d): %s'
            % (result.returncode, result.stderr.decode('utf-8', 'replace'))
        )
    return result


def main():
    cases = [
        (['--suite', 'bench-suite.yaml'], 'bench-suite.text.expected.txt'),
        (
            ['--suite', 'bench-suite.yaml', '--json'],
            'bench-suite.json.expected.json',
        ),
    ]
    for extra, name in cases:
        result = _run(extra, (0, 1))
        out = result.stdout.replace(b'\r\n', b'\n')
        (FIXTURES / name).write_bytes(out)
        print('%s (%d bytes, exit %d)' % (name, len(out), result.returncode))
    exports = [
        ('--prometheus', 'bench-suite.expected.prom'),
        ('--dashboard', 'bench-suite.expected.html'),
        ('--otlp-file', 'bench-suite.expected.otlp.json'),
    ]
    extra = ['--suite', 'bench-suite.yaml']
    for flag, name in exports:
        extra.extend([flag, name])
    result = _run(extra, (1,))
    for _, name in exports:
        data = (FIXTURES / name).read_bytes().replace(b'\r\n', b'\n')
        (FIXTURES / name).write_bytes(data)
        print('%s (%d bytes, exit %d)' % (name, len(data), result.returncode))


if __name__ == '__main__':
    main()
