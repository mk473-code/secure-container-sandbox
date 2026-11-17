"""Run applicable tests without invoking unavailable/parked image tests.

Excluded class is reported, not silently counted as passing. Use --full on a
configured laptop to include the existing integration class without modifying it.
"""
import argparse
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item


if __name__ == '__main__':
    args = argparse.ArgumentParser()
    args.add_argument('--full', action='store_true')
    options = args.parse_args()
    tests = list(flatten(unittest.defaultTestLoader.discover('tests')))
    excluded = [t for t in tests if 'SecurityGateIntegrationTestCase' in t.id() and not options.full]
    for test in excluded:
        print('NOT RUN (existing Docker/image integration; parked/environment):', test.id())
    selected = unittest.TestSuite(t for t in tests if t not in excluded)
    result = unittest.TextTestRunner(verbosity=2).run(selected)
    sys.exit(not result.wasSuccessful())
