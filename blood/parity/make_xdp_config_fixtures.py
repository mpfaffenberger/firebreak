import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'blood' / 'fixtures'

# (fixture prefix, xdp-config arguments) pairs. Each set writes a
# `<prefix>.text.expected.txt` and a `<prefix>.json.expected.json` fixture
# generated from the Python reference CLI (the parity oracle).
CASES = [
    ('xdp-config.default', []),
    (
        'xdp-config.shared-txmeta',
        [
            '--ifindex', '2',
            '--queue', '1',
            '--chunk-size', '4096',
            '--chunks', '512',
            '--rx-ring-size', '256',
            '--tx-ring-size', '64',
            '--headroom', '64',
            '--umem-addr', '8192',
            '--page-size', '8192',
            '--bind-flags', 'shared-umem,sg',
            '--shared-umem-fd', '7',
            '--umem-flags', 'tx-metadata',
            '--tx-metadata-len', '32',
        ],
    ),
    ('xdp-config.v1', ['--ifindex', '3', '--umem-reg-version', '1']),
]


def run_reference(args):
    proc = subprocess.run(
        [sys.executable, '-m', 'firebreak', 'xdp-config', *args],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    return proc.stdout.decode('utf-8').replace('\r\n', '\n')


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for prefix, args in CASES:
        (OUT / f'{prefix}.text.expected.txt').write_text(
            run_reference(args), encoding='utf-8', newline=''
        )
        (OUT / f'{prefix}.json.expected.json').write_text(
            run_reference(args + ['--json']), encoding='utf-8', newline=''
        )
    print(f'wrote {len(CASES) * 2} xdp-config fixtures')


if __name__ == '__main__':
    main()
