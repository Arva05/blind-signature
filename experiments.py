"""Experiments reported in the RSA blind-signature whistleblowing paper.

Default experiment sizes match the paper:
- 100 functional trials
- 1,000 blindings of the same message
- 20 issuance sessions, producing a 20 x 20 ambiguity matrix
- 100 guessed-signature and 100 modified-report trials
- 30 performance repetitions for 1024, 2048, 3072, and 4096-bit RSA

The functional counts should match the paper. Timing values depend on the
machine and therefore will not exactly match the paper's test environment.
"""
from __future__ import annotations

import argparse
import csv
import json
import platform
import statistics
import time
from pathlib import Path
from typing import Any, Callable

from blind_rsa import (
    blind,
    generate_keys,
    hash_message,
    sign_blinded,
    transcript_is_consistent,
    unblind,
    verify,
)


def timed_ms(function: Callable[..., Any], *args: Any) -> tuple[Any, float]:
    start = time.perf_counter_ns()
    result = function(*args)
    elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
    return result, elapsed_ms


def experiment_functionality(trials: int = 100) -> dict[str, int]:
    public_key, private_key = generate_keys(2048)
    valid = 0
    equal_to_direct = 0

    for index in range(trials):
        report = f"functional-report-{index}".encode("utf-8")
        message_rep = hash_message(report, public_key[1])
        blinded_message, r = blind(message_rep, public_key)
        blinded_signature = sign_blinded(blinded_message, private_key)
        signature = unblind(blinded_signature, r, public_key)

        valid += int(verify(message_rep, signature, public_key))
        direct_signature = pow(message_rep, private_key[0], private_key[1])
        equal_to_direct += int(signature == direct_signature)

    return {
        "blind_path_verified": valid,
        "equal_to_direct_rsa": equal_to_direct,
        "trials": trials,
    }


def experiment_blinded_uniqueness(sessions: int = 1000) -> dict[str, int]:
    public_key, _ = generate_keys(2048)
    message_rep = hash_message(b"the same report", public_key[1])
    values = [blind(message_rep, public_key)[0] for _ in range(sessions)]
    return {
        "distinct_blinded_values": len(set(values)),
        "sessions": sessions,
    }


def experiment_unlinkability_matrix(sessions: int = 20) -> dict[str, int]:
    public_key, private_key = generate_keys(2048)
    transcripts: list[tuple[int, int]] = []
    final_pairs: list[tuple[int, int]] = []

    for index in range(sessions):
        report = f"ambiguity-report-{index}".encode("utf-8")
        message_rep = hash_message(report, public_key[1])
        blinded_message, r = blind(message_rep, public_key)
        blinded_signature = sign_blinded(blinded_message, private_key)
        signature = unblind(blinded_signature, r, public_key)

        transcripts.append((blinded_message, blinded_signature))
        final_pairs.append((message_rep, signature))

    consistent = 0
    for blinded_message, blinded_signature in transcripts:
        for message_rep, signature in final_pairs:
            consistent += int(
                transcript_is_consistent(
                    blinded_message,
                    blinded_signature,
                    message_rep,
                    signature,
                    public_key,
                )
            )

    return {
        "consistent_pairs": consistent,
        "total_pairs": sessions * sessions,
        "sessions": sessions,
    }


def experiment_negative_tests(trials: int = 100) -> dict[str, int]:
    public_key, private_key = generate_keys(2048)
    guessed_accepted = 0
    modified_accepted = 0

    for index in range(trials):
        report = f"original-report-{index}".encode("utf-8")
        message_rep = hash_message(report, public_key[1])

        guessed_signature = index + 2
        guessed_accepted += int(
            verify(message_rep, guessed_signature, public_key)
        )

        blinded_message, r = blind(message_rep, public_key)
        blinded_signature = sign_blinded(blinded_message, private_key)
        signature = unblind(blinded_signature, r, public_key)
        modified_rep = hash_message(report + b"-modified", public_key[1])
        modified_accepted += int(
            verify(modified_rep, signature, public_key)
        )

    return {
        "guessed_signatures_accepted": guessed_accepted,
        "modified_reports_accepted": modified_accepted,
        "trials": trials,
    }


def experiment_performance(
    sizes: tuple[int, ...] = (1024, 2048, 3072, 4096),
    repetitions: int = 30,
) -> list[dict[str, float | int]]:
    rows: list[dict[str, float | int]] = []

    for bits in sizes:
        public_key, private_key = generate_keys(bits)
        message_rep = hash_message(b"blind-signature benchmark", public_key[1])
        values: dict[str, list[float]] = {
            "blind": [],
            "sign": [],
            "unblind": [],
            "verify": [],
        }

        for _ in range(repetitions):
            (blinded_message, r), elapsed = timed_ms(
                blind,
                message_rep,
                public_key,
            )
            values["blind"].append(elapsed)

            blinded_signature, elapsed = timed_ms(
                sign_blinded,
                blinded_message,
                private_key,
            )
            values["sign"].append(elapsed)

            signature, elapsed = timed_ms(
                unblind,
                blinded_signature,
                r,
                public_key,
            )
            values["unblind"].append(elapsed)

            _, elapsed = timed_ms(
                verify,
                message_rep,
                signature,
                public_key,
            )
            values["verify"].append(elapsed)

        row: dict[str, float | int] = {
            "bits": bits,
            "repetitions": repetitions,
        }
        for operation, samples in values.items():
            row[f"{operation}_mean_ms"] = statistics.mean(samples)
            row[f"{operation}_stdev_ms"] = statistics.stdev(samples)
        rows.append(row)

    return rows


def write_csv(rows: list[dict[str, float | int]], path: Path) -> None:
    if not rows:
        raise ValueError("No performance rows were produced")
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repetitions", type=int, default=30)
    parser.add_argument(
        "--sizes",
        type=int,
        nargs="+",
        default=[1024, 2048, 3072, 4096],
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("results"),
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    summary = {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "functionality": experiment_functionality(),
        "blinded_uniqueness": experiment_blinded_uniqueness(),
        "transcript_ambiguity": experiment_unlinkability_matrix(),
        "negative_tests": experiment_negative_tests(),
    }

    performance = experiment_performance(
        sizes=tuple(args.sizes),
        repetitions=args.repetitions,
    )

    summary_path = args.output_dir / "experiment_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    csv_path = args.output_dir / "performance_results.csv"
    write_csv(performance, csv_path)

    print(json.dumps(summary, indent=2))
    print("Performance results:")
    for row in performance:
        print(row)
    print("Wrote:", summary_path.resolve())
    print("Wrote:", csv_path.resolve())


if __name__ == "__main__":
    main()
