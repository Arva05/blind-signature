# RSA Blind Signatures for Anonymous Whistleblowing

This repository contains the prototype and experiments described in the paper
**"Implementation of RSA Blind Signatures in an Anonymous and Verifiable Digital Whistleblowing System."**

## Important security warning

The implementation uses **textbook RSA over a SHA-256 digest** so that the
blind-signature algebra can be inspected directly. It is not RSABSSA and must
not be used for live whistleblowing reports, personal data, or production
security. A deployed implementation should follow RFC 9474 and use a reviewed
cryptographic library.

## Installation

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
# .venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

## Run the three-party demonstration

```bash
python whistleblowing_sim.py
```

Expected behaviour:

- the registered member obtains a valid signature;
- the modified report fails verification;
- an outsider is denied by the authority.

## Run the paper experiments

```bash
python experiments.py
python plot_results.py
```

The default parameters match the paper:

- 100 functional runs;
- 1,000 blindings of one report;
- a 20 x 20 transcript-output matrix;
- 100 guessed signatures and 100 modified reports;
- 30 repetitions for 1024, 2048, 3072, and 4096-bit RSA.

Generated files are written to `results/`.

Performance varies across machines. The exact timing values printed in the
paper are preserved in `results/paper_reference_results.csv`; new runs should
be expected to produce different timing values while retaining the same
functional counts.

To recreate a chart from the paper's reference timing table:

```bash
python plot_results.py \
  --input results/paper_reference_results.csv \
  --output results/paper_reference_chart.png
```

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Repository layout

```text
blind_rsa.py                 Core textbook RSA blind-signature operations
whistleblowing_sim.py       Three-party protocol simulation
experiments.py              Experiments reported in the paper
plot_results.py             Performance chart generator
tests/test_blind_rsa.py     Correctness and ambiguity checks
results/paper_reference_results.csv
requirements.txt
```

## Scope and limitations

The prototype demonstrates:

- correct blinding, signing, unblinding, and public verification;
- report-integrity failure after modification;
- algebraic ambiguity between issuance transcripts and final signatures;
- the performance cost of increasing the RSA modulus.

It does not provide:

- RFC 9474 encoding and validation;
- network anonymity;
- protection against compromised endpoints;
- one-report-per-member enforcement;
- a formal proof of unforgeability.
