"""Linux-only synthetic backend smoke load. One shared journal, two readers."""
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import resource
import signal
import sqlite3
from statistics import median
import tempfile
from time import perf_counter

from midnight_mandate.app import MandateApp
from midnight_mandate.merkle import (
    create_journal_checkpoint, create_journal_inclusion_proof,
    verify_journal_inclusion_proof,
)


def main():
    signal.alarm(30)
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (20, 21))
    with tempfile.TemporaryDirectory() as tmp:
        with closing(MandateApp(tmp)) as app:
            for i in range(10):
                app.create_mandate(owner=f'synthetic-{i}', agent=f'agent-{i}')
            cp = create_journal_checkpoint(app.conn)
        uri = (Path(tmp) / 'mandate.sqlite3').as_uri() + '?mode=ro'

        def read(i):
            start = perf_counter()
            try:
                with closing(sqlite3.connect(uri, uri=True, timeout=1)) as conn:
                    conn.execute('BEGIN')
                    proof = create_journal_inclusion_proof(conn, 1 + i % cp['leaf_count'])
                    ok = verify_journal_inclusion_proof(proof, cp['merkle_root'])
                error = None if ok else 'proof mismatch'
            except Exception as exc:
                error = type(exc).__name__
            return (perf_counter() - start) * 1000, error

        start = perf_counter()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(read, range(100)))
        elapsed = perf_counter() - start
        times = sorted(t for t, _ in results)
        errors = [e for _, e in results if e]
        print(json.dumps(dict(attempts=len(times), workers=2, leaves=cp['leaf_count'],
                              median_ms=median(times), p95_ms=times[94], p99_ms=times[98],
                              successes_per_second=(len(times)-len(errors))/elapsed,
                              error_rate=len(errors)/len(times), errors=sorted(set(errors)),
                              peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)))
        return int(bool(errors))


if __name__ == '__main__':
    raise SystemExit(main())
