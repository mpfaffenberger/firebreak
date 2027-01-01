"""Regenerate the dpdk-stats goldens from the Python reference.

Run from the repo root: python blood/parity/make_dpdk_stats_fixtures.py
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'blood' / 'fixtures'

sys.path.insert(0, str(ROOT))

from firebreak.dpdkstats import EthLink, EthStats, pack_eth_link, pack_eth_stats  # noqa: E402

STATS_A = EthStats(
    ipackets=100,
    opackets=90,
    ibytes=6400,
    obytes=5760,
    imissed=3,
    ierrors=2,
    oerrors=1,
    rx_nombuf=4,
    q_ipackets=(10, 20, 0, 5) + (0,) * 12,
    q_opackets=(20, 40, 0, 10) + (0,) * 12,
    q_ibytes=(1000, 2000, 0, 500) + (0,) * 12,
    q_obytes=(2000, 4000, 0, 1000) + (0,) * 12,
    q_errors=(0, 0, 1) + (0,) * 13,
)
STATS_SMALL = EthStats(
    ipackets=2,
    opackets=1,
    ibytes=128,
    obytes=64,
)
LINK_UP = EthLink(speed=10000, duplex='full', autoneg=True, up=True)
LINK_DEGRADED = EthLink(speed=1000, duplex='half', autoneg=True, up=True)
LINK_DOWN = EthLink(speed=0, duplex='half', autoneg=False, up=False)

STATS_A_HEX = pack_eth_stats(STATS_A).hex()
STATS_SMALL_HEX = pack_eth_stats(STATS_SMALL).hex()
LINK_UP_HEX = pack_eth_link(LINK_UP).hex()
LINK_DEGRADED_HEX = pack_eth_link(LINK_DEGRADED).hex()
LINK_DOWN_HEX = pack_eth_link(LINK_DOWN).hex()

CASES = [
    ('default', []),
    ('plan', ['--port', '3', '--reset-stats', '--link-nowait']),
    (
        'snapshot',
        [
            '--stats-hex',
            STATS_A_HEX,
            '--stats-prev-hex',
            STATS_SMALL_HEX,
            '--link-hex',
            LINK_UP_HEX,
            '--expected-speed',
            '10000',
            '--require-full-duplex',
        ],
    ),
    (
        'degraded',
        [
            '--stats-hex',
            STATS_A_HEX,
            '--link-hex',
            LINK_DEGRADED_HEX,
            '--expected-speed',
            '10000',
            '--require-full-duplex',
        ],
    ),
    (
        'down',
        ['--link-hex', LINK_DOWN_HEX],
    ),
]


def main():
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT)
    for slug, args in CASES:
        variants = [
            (args, 'dpdk-stats.%s.text.expected.txt' % slug),
            (args + ['--json'], 'dpdk-stats.%s.json.expected.json' % slug),
        ]
        for extra, name in variants:
            result = subprocess.run(
                [sys.executable, '-m', 'firebreak', 'dpdk-stats'] + extra,
                cwd=ROOT,
                env=env,
                capture_output=True,
            )
            if result.returncode != 0:
                raise SystemExit(
                    'firebreak dpdk-stats failed (%d): %s'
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
