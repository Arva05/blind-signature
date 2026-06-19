"""Plot performance_results.csv with the labels used in the paper."""
from __future__ import annotations

import argparse
import csv
from pathlib import Path

import matplotlib.pyplot as plt


def read_rows(path: Path) -> list[dict[str, float]]:
    with path.open(newline="", encoding="utf-8") as source:
        return [
            {key: float(value) for key, value in row.items()}
            for row in csv.DictReader(source)
        ]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("results/performance_results.csv"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("results/performance_chart.png"),
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    rows = read_rows(args.input)
    if not rows:
        raise ValueError("The CSV file has no data rows")

    bits = [row["bits"] for row in rows]
    fig, ax = plt.subplots(figsize=(7.2, 4.4))
    ax.plot(bits, [row["blind_mean_ms"] for row in rows], marker="o", label="Blind")
    ax.plot(bits, [row["sign_mean_ms"] for row in rows], marker="o", label="Sign")
    ax.plot(bits, [row["unblind_mean_ms"] for row in rows], marker="o", label="Unblind")
    ax.plot(bits, [row["verify_mean_ms"] for row in rows], marker="o", label="Verify")
    ax.set_xlabel("RSA modulus size (bits)")
    ax.set_ylabel("Mean time (ms, log scale)")
    ax.set_yscale("log")
    ax.grid(True, which="both", linewidth=0.5)
    ax.legend()
    fig.tight_layout()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(args.output, dpi=300, bbox_inches="tight")
    print("Wrote:", args.output.resolve())


if __name__ == "__main__":
    main()
