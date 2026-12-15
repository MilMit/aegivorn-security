"""Run individual release gates from Github Actions or a standalone checkout."""

from copy import deepcopy
from pathlib import Path
import sys
import unittest

from aegivorn_intelligence.contracts import canonical, compile_dataset, decode, read
from aegivorn_lab.evaluation import evaluate
from aegivorn_threat_feed import publisher

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = ROOT / 'resources/advisories.json'


def run(gate, output, version):
    data = decode(read(CANDIDATE))
    registry = publisher.registry()
    if gate in ('normalize', 'build'):
        return publisher.prepare(CANDIDATE, version, '1.0.0-beta.2', '2.0.0', output)
    if gate == 'sources':
        assert all(isinstance(row.get('category'), str) and row.get('trust') for row in registry.values())
        report = {'sources': len(registry), 'admitted': sum(row['redistribution_approved'] for row in registry.values())}
    elif gate == 'licenses':
        compiled, _ = compile_dataset(data, registry, version)
        assert compiled['license'] == 'GPL-2.0-or-later'
        report = {'approved_compilation': compiled['license'], 'excluded_sources': sum(not row['redistribution_approved'] for row in registry.values())}
    elif gate == 'deduplicate':
        duplicate = deepcopy(data)
        duplicate['advisories'].append(duplicate['advisories'][0])
        compiled, count = compile_dataset(duplicate, registry, version)
        assert count == 1
        report = {'advisory_ranges': len(compiled['advisories']), 'duplicates_removed_in_fixture': count}
    elif gate in ('false-positives', 'benchmark'):
        compiled, _ = compile_dataset(data, registry, version)
        report = evaluate(compiled)
    elif gate == 'signatures':
        suite = unittest.defaultTestLoader.discover(str(ROOT / 'intelligence'), pattern='test_*.py')
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        if not result.wasSuccessful() or not result.testsRun:
            raise ValueError('Signature or release verification tests failed')
        report = {'tests': result.testsRun, 'passed': True}
    else:
        raise ValueError('Unknown gate')
    output.mkdir()
    publisher.write_new(output / 'result.json', canonical(dict(report, gate=gate)) + b'\n')
    return report


if __name__ == '__main__':
    run(sys.argv[1], Path(sys.argv[2]), int(sys.argv[3]))
