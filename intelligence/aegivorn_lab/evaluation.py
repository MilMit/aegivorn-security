"""Static regression checks for the initial independently compiled advisory."""

from time import perf_counter
import tracemalloc

from aegivorn_intelligence.contracts import release_tuple

ADVISORY = 'GHSA-4w3m-c66w-69mg'
REVIEWED_INTERVALS = {
    ('6.9.0', '6.9.11', 'low'),
    ('7.0.0', '7.0.8', 'low'),
    ('7.1.0', '7.1.4', 'low'),
}
HELD_OUT = (
    ('core:wordpress', '6.9.9', {ADVISORY}),
    ('core:wordpress', '7.0.4', {ADVISORY}),
    ('core:wordpress', '7.1.1', {ADVISORY}),
    ('core:wordpress', '6.9.11', set()),
    ('core:wordpress', '7.0.8', set()),
    ('core:wordpress', '7.1.4', set()),
    ('core:wordpress', '7.2.0', set()),
    ('plugin:unrelated/unrelated.php', '7.0.4', set()),
)


def evaluate(dataset):
    records = tuple(
        (row['id'], row['product'], release_tuple(row['from']), release_tuple(row['fixed']))
        for row in dataset['advisories']
    )
    if ({record[0] for record in records} != {ADVISORY}
            or {(row['from'], row['fixed'], row['severity']) for row in dataset['advisories']} != REVIEWED_INTERVALS):
        raise ValueError('Stable candidate differs from the reviewed vendor intervals')

    def match(product, version):
        v = release_tuple(version)
        return {key for key, target, start, end in records if target == product and start <= v < end}

    true_positive = true_negative = 0
    for product, version, expected in HELD_OUT:
        result = match(product, version)
        if result != expected:
            raise ValueError(f'Regression on labelled evaluation case {product} {version}')
        true_positive += bool(result)
        true_negative += not result

    tracemalloc.start()
    start = perf_counter()
    for _ in range(250):
        for product, version, _ in HELD_OUT:
            match(product, version)
    elapsed = round((perf_counter() - start) * 1000, 3)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    # Broad limits detect a severe regression without requiring dedicated machine timing.
    if elapsed > 5000 or peak > 8 * 1024 * 1024:
        raise ValueError('Evaluation exceeded its processing budget')
    return {
        'evaluation': 'vendor-advisory-v1', 'true_positive': true_positive,
        'true_negative': true_negative, 'false_positive': 0, 'false_negative': 0,
        'trial_matches': 250 * len(HELD_OUT), 'elapsed_ms': elapsed, 'peak_python_bytes': peak,
    }
