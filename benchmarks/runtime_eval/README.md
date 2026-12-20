# Local stdio benchmark suite 0.3.0

**Measured target** [mcp-runtime-guard 0.2.0, commit 210f7fe](https://github.com/AIOADAA/mcp-runtime-guard/tree/210f7fe). The suite version identifies the evaluation harness. It does not imply that a new proxy release has shipped. The baseline is an unmodified MIT-licensed Python source file with its original license.

## Run offline

Extract the whole directory. Use Python 3.11 or newer from the directory containing run.py. No package installation or network access is needed.

```text
python -B verify.py
python -B test_bench.py
python -B run.py --pairs 1500 --warmup 100 --seed 20261221 --out fresh
python -B verify.py fresh
python -B compare.py evidence/report.json fresh/report.json
```

The output directory must be new. Repeat with seed 731 and a different output directory for the second run. To evaluate a trusted candidate with the same CLI and audit contract, add --target PATH_TO_PROXY_PY to run.py. Pass that path as the second positional argument to verify.py after the report directory. The harness executes the specified Python program as the current user. Do not supply untrusted code. The peer only returns fixtures over stdio. Paths and command markers inside RPC data are never acted on.

run.py exits 0 for a completed measurement, 1 for an execution or measurement error, and 2 with --gate when there is a policy discrepancy. The bundled baseline has known discrepancies. compare.py flags newly worsened verdicts against a matching dataset and harness. A tools/list request creates a fresh pin in every case. A second list or call then tests the labeled boundary. This is a focused JSON-RPC exercise, not a full MCP negotiation, runtime sandbox, or model evaluation.

## Evidence

The two runs in evidence/ and repeat/ produced identical functional outcomes on 85 unique fixtures. Under strict mode, 52 of 55 deny-labeled cases were blocked for the expected reason. All three extended Base64 cases passed. Of 30 benign controls, 24 were preserved and six were blocked. Four were punctuation in search text, one was a prohibition containing an instruction marker, and one was a joined emoji. The controls deliberately stress policy boundaries. A 6/30 result is specific to these examples.

A client block requires absence of the evaluated request in the peer trace. A response block requires a recorded request and a withheld result. Duplicate keys must produce a matching audit event and closed session. An unexplained timeout, failed bootstrap, or unrelated crash is an error. A response block cannot undo prior server activity. The runner checks response identity and content and performs a limited plain-canary audit check. It deletes raw temporary sessions. The reports retain decisions and raw timing pairs.

Each fixed-size query is sent serially to both a direct and a proxied long-lived peer in randomized order. Time covers the write through receipt of the line. It includes proxy audit writes and excludes process startup, catalog pinning, warmups and parsing by the driver. For each query size 100 warm-up pairs preceded 1,500 recorded pairs per run. Each delta is the paired proxy time minus the direct time in nanoseconds. Negative observations are retained. Percentiles use nearest rank in milliseconds. Compare raw samples and machine metadata before drawing conclusions.

## Dataset and limitations

fixtures.py generates cases.json. Fields are id, family, side, value, label, reason and scope. Duplicate-key stimuli are serialized at the wire layer because a Python dictionary cannot store two identical names. The contract group covers ordinary checks plus benign controls. The extended group is an aspirational policy for encoded synthetic data. Strict mode may deliberately reject a benign input. These labels describe desired behavior for the benchmark.

The suite is implementation-informed, synthetic and single-host. The fixture peer and reference comparison share code. No independent labels, natural input distribution, concurrency measurements, external server, real secret or live threat is involved. Use held-out controls and independent review before generalizing. For a different profile, define separate expected transformations first. Do not treat masked or audit-only forwarding as a strict-mode block.
