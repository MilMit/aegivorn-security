"""Sample warmed loopback HTML request latency on a disposable WordPress site."""

import bisect
import statistics
import sys
import time
import urllib.parse
import urllib.request

target = sys.argv[1]
label = sys.argv[2]
url = urllib.parse.urlparse(target)
if url.scheme != "http" or url.hostname not in {"localhost", "127.0.0.1"}:
    raise SystemExit("Use a loopback WordPress URL.")

samples = []
for number in range(48):
    start = time.perf_counter()
    with urllib.request.urlopen(target, timeout=15) as result:
        if result.status != 200:
            raise RuntimeError(f"Unexpected HTTP response {result.status}")
        result.read()
    if number >= 8:
        bisect.insort(samples, (time.perf_counter() - start) * 1000)
print(f"{label} n={len(samples)} p50={statistics.median(samples):.2f}ms p95={samples[37]:.2f}ms")
