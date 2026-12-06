"""Entrypoint for `make run`: executes the Gatekeeper benchmark and prints summary."""

import json
import os

from gatekeeper.benchmark import run_benchmark


def main() -> None:
    num_calls = int(os.environ.get("GATEKEEPER_NUM_CALLS", "100000"))
    seed = int(os.environ.get("GATEKEEPER_SEED", "2026"))
    report = run_benchmark(num_calls=num_calls, seed=seed, out_dir="out")
    print("=== Gatekeeper Benchmark Summary ===")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
