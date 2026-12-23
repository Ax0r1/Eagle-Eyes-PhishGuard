#!/usr/bin/env python3
"""Independent job worker process (v6).

Usage:  python scripts/worker.py [--once]

Consumes analyse / feed_ingest / report jobs from Redis when REDIS_URL
is set (docker-compose `worker` service), otherwise from the in-process
fallback queue (useful only for one-shot drains). Handlers are the real
engines in app.jobs.default_handlers.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.jobs import default_handlers, get_queue, run_worker  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true",
                        help="drain the queue and exit")
    args = parser.parse_args()
    job_queue = get_queue()
    print(json.dumps({"worker_queue_status": job_queue.status()}),
          flush=True)
    processed = run_worker(default_handlers(), job_queue=job_queue,
                           once=args.once)
    print(json.dumps({"processed": processed}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
