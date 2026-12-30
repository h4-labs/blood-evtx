# Security Policy

## Threat Model & Authority Boundary

`blood-evtx` is designed to parse untrusted, corrupted, or attacker-crafted Windows `.evtx` forensic evidence safely:

- **`core/` (`deps: []`, `caps: []`, `test_caps: []`)** — Zero filesystem, network, process, environment, clock, random, or FFI authority enforced by the Blood `0.0.27` compiler.
- **`cli/` (`caps: [.Fs, .Stdio, .Env]`)** — Minimal host boundary solely for reading user-specified `.evtx`/rule files, writing stdout/stderr, and reading `std.os.args()`. Zero `.Net`, `.Process`, or `allow_ffi`.
- **`wasm/` (`caps: []`, 0 host imports)** — Freestanding `wasm32-unknown-unknown` binary executed offline inside the browser with empty import object `{}`.
- **Built-in parser defenses:** bounds-checked binary readers, cyclic template-reference guards, `MAX_BINXML_DEPTH = 32`, per-record `ExpansionBudget` (`MAX_TEMPLATE_EXPANSIONS = 4096`, `MAX_EXPANDED_TOKENS = 65536` against CWE-776 DAG amplification), stale-template GUID validation in chunk slack, keyed `std.SecureMap` (SipHash-1-3) for record deduplication, and CWE-1236 CSV formula neutralization.

## Limitations

Blood `0.0.27` is pre-alpha. `blood-evtx` is a pre-1.0 (`v0.x`) defensive triage tool and not a certified forensic acquisition suite. Always preserve original evidence images and verify SHA-256 acquisition hashes independently.

## Reporting a Vulnerability

Please report vulnerabilities privately via GitHub Private Vulnerability Reporting on `h4-labs/blood-evtx`.
