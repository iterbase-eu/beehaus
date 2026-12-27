#!/usr/bin/env python3
"""Speed benchmark: 5,000 synthetic files, no-change refresh < 3s, 95/100 searches < 200ms."""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from beehaus import config, search, writer


def main() -> int:
    file_count = 5000
    topics = [
        "wireguard", "sqlite", "backup", "traefik", "billing",
        "scheduler", "metrics", "storage", "routing", "indexing",
        "latency", "caching", "parser", "authflow", "webhook",
        "cluster", "replica", "snapshot", "rollback", "pipeline",
    ]
    with tempfile.TemporaryDirectory(prefix="beehaus-bench-") as tmp:
        base = Path(tmp)
        docs = base / "docs"
        db_dir = base / "db"
        for bucket in range(25):
            (docs / f"pkg_{bucket:02d}").mkdir(parents=True, exist_ok=True)

        t_gen = time.monotonic()
        for i in range(file_count):
            topic_a = topics[i % len(topics)]
            topic_b = topics[(i * 7 + 3) % len(topics)]
            bucket = i % 25
            path = docs / f"pkg_{bucket:02d}" / f"doc_{i:04d}.md"
            path.write_text(
                f"# Service {topic_a} module {i:04d}\n\n"
                f"## Overview\n"
                f"Component doc_{i:04d} handles {topic_a} and {topic_b} workloads.\n"
                f"Configured port {8000 + (i % 500)} with retry policy alpha_{i % 100}.\n",
                encoding="utf-8",
            )
        gen_s = time.monotonic() - t_gen

        reg = config.default_config([{"id": "bench", "root": str(docs), "kind": "doc", "visibility": "local"}])

        t_init = time.monotonic()
        first = writer.reindex(db_dir, reg)
        init_s = time.monotonic() - t_init

        t_noop = time.monotonic()
        noop = writer.reindex(db_dir, reg)
        noop_s = time.monotonic() - t_noop

        db_file = db_dir / "index.db"
        queries = []
        for i in range(100):
            ta = topics[i % len(topics)]
            tb = topics[(i * 3 + 1) % len(topics)]
            if i % 5 == 0:
                queries.append({"query": f"{ta} {tb}", "ranking": "hybrid"})
            elif i % 5 == 1:
                queries.append({"query": f"doc_{i * 17 % file_count:04d}", "ranking": "bm25"})
            elif i % 5 == 2:
                queries.append({"query": f"{ta} alpha_{i % 100}", "ranking": "recent"})
            elif i % 5 == 3:
                queries.append({"query": f"({ta} OR {tb}) AND retry", "syntax": "boolean", "ranking": "hybrid"})
            else:
                queries.append({"query": f"{ta} {tb} zzzabsentterm", "ranking": "hybrid"})

        latencies_ms = []
        for req in queries:
            t0 = time.perf_counter()
            search.internal_search(db_file, req, reg)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        latencies_ms.sort()
        p50 = latencies_ms[49]
        p95 = latencies_ms[94]
        p99 = latencies_ms[98]
        mx = latencies_ms[-1]
        under_200 = sum(1 for ms in latencies_ms if ms < 200.0)

        print(f"files={first['indexed']} unchanged={noop['unchanged']} gen_s={gen_s:.3f} init_s={init_s:.3f}")
        print(f"noop_refresh_s={noop_s:.3f} (limit < 3.000s)")
        print(
            f"search_100_ms: p50={p50:.2f} p95={p95:.2f} p99={p99:.2f} max={mx:.2f} "
            f"under_200ms={under_200}/100 (limit >= 95/100)"
        )

        ok = noop_s < 3.0 and under_200 >= 95
        print("BENCH: PASS" if ok else "BENCH: FAIL")
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
