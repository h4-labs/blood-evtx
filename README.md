# blood-evtx

Zero-authority Windows EVTX parser, chunk-slack carver, anti-forensic tamper detector, process-tree reconstructor, stateful cross-event correlator (`EVTX-CORR-001..015`), and MITRE-tagged Sigma v2 engine (30 rules + ReDoS-proof Thompson NFA `|re`) written in pure **Blood `0.0.28`** (`deps: []`, `caps: []` core).

## Why this architecture is unique

- **Compiler-proven zero-authority parser (`core/`):** declares `deps: []`, `caps: []`, and `test_caps: []`. Untrusted, corrupted, or attacker-crafted `.evtx` evidence literally cannot touch the filesystem, network, process table, environment, clock, random source, or native FFI.
- **Minimal-authority CLI & MCP server (`cli/`):** declares `caps: [.Fs, .Stdio, .Env]` (`.Env` solely for `std.os.args()`). Verified by 9 compile-time negative-control packages (`tests/run_leak_controls.sh`).
- **Exhaustive state-machine verification + mutant-kill proofs (`verify-models`):**
  - `chunk_walker`: `570` adversarial `(offset, record_size)` transitions verified strictly monotonic (`mutant_caught=true`).
  - `cache_cycles`: all `625` directed 4-node pointer graphs (`2,500` start states) verified terminating (`mutant_caught=true`).
  - `expansion_budget`: shallow DAG (Billion Laughs / CWE-776), wide-template, and depth-33 cases strictly bounded (`mutant_caught=true`).
- **Freestanding zero-import WebAssembly workbench (`wasm/`):** compiles bit-for-bit reproducibly to `blood-evtx.wasm` (**0 host imports**, `722,220 B` raw), powering the 7-tab offline drag-and-drop workbench at [h4-labs.github.io/blood-evtx](https://h4-labs.github.io/blood-evtx/) (`web/index.html`, strict CSP, zero bytes leave the browser, built-in HTML dossier export).
- **Forensic & defensive hardening:**
  - Pure-Blood IEEE 802.3 CRC32 verification for `ElfFile\0` headers and every `ElfChnk\0` header + events region.
  - Chunk-slack carving past `free_space_offset` with keyed `std.SecureMap` (SipHash-1-3) deduplication, stale-template GUID prefix validation, and readable `EventID`/`Channel` gating (`provenance: "allocated" | "slack" | "recovered"`).
  - Process-tree reconstruction (`core/proctree.blood`) from Sysmon EventID `1` and Security `4688` (hex & decimal PIDs, `ProcessGuid` primary + `computer|pid` fallback, cycle-safe traversal) flagging suspicious lineage chains (`PTREE-001..004`).
  - Linear-time Thompson NFA regex engine (`core/regex.blood`) powering Sigma v2 `|re` with bounded pattern/state/input caps — zero backtracking, immune to CWE-1333 ReDoS.
  - Chronologically sorted unified Markdown `timeline` merging Sigma hits with timestamp-linked anomalies via bottom-up merge sort (`O(n log n)`).
  - Exact 100-ns Windows `FILETIME` ISO-8601 UTC formatting, braced uppercase GUIDs, multi-subauthority SIDs (`S-1-...`), surrogate-safe UTF-16LE, and Windows-1252 decoding.
  - Per-record `ExpansionBudget` (`MAX_TEMPLATE_EXPANSIONS = 4096`, `MAX_EXPANDED_TOKENS = 65536`), `MAX_BINXML_DEPTH = 32`, and cyclic template-reference guards (`EVTX-TAMPER-007`).
  - Standalone zero-script HTML forensics dossier (`--format html`): strict CSP (`default-src 'none'; style-src 'unsafe-inline';`), full HTML escaping, KPI cards, inline SVG severity bar chart, and bounded (64-row) Correlations, Process Tree alerts, Sigma v2 hits, Anomalies, and Chunk Integrity tables.
  - CWE-1236 spreadsheet formula neutralization in CSV exports.

> **Note:** Blood `0.0.28` is pre-alpha and `blood-evtx` is pre-1.0 (`v0.x`). Always preserve original forensic images and verify acquisition hashes independently.

## Verified metrics (`v0.10.0`)

| Metric | Value |
| --- | --- |
| Release binary (`blood-evtx`) | `939,072 B`, ELF64 PIE |
| WebAssembly (`blood-evtx.wasm`) | `722,220 B` raw, **0 host imports**, reproducible SHA-256 `d251cb43f0083c0d66c0f8e89fbfcaab5b6c7c441f49f84f80565ce6f67866e5` |
| Compiler checks (`blood check`, `blood lint`) | `ok: check`, **`0` lint findings** (`0` errors, `0` warnings, `0` advice) |
| Unit, formal model, and property tests | `26/26` pass (`BLOOD_NO_VERDICT_CACHE=1 blood test`, incl. `30` Sigma v2 rules, `EVTX-CORR-001..015`, ReDoS, `|re`, process tree, timeline sort, zero-script HTML XSS test) + `3/3` × `20` seeds |
| Compile-time capability leak controls | `9/9` rejected with `service_wiring` |
| MCP stdio test suite | `16/16` checks pass (protocol `2026-07-28`, **9** read-only tools, HTML dossier, JSON-RPC errors `-32600/-32601/-32602/-32700`) |
| Multi-host corpus throughput | `220` files (`53.28 MiB`) in `1.34s` (`39.9 MiB/s`), `0` errors; `55` stress files (`13.32 MiB`) in `0.24s` (`55.6 MiB/s`) |
| Self-audit via `h4-labs/blood-sbom` | `blood_evtx_core`: `none/none`, `blood_evtx_wasm`: `none/none`, `blood_evtx`: `Env,Fs,Stdio` (`0` over-privileged) |

## Real attack EVTX corpus results (`EVTX-ATTACK-SAMPLES` subset)

Measured end-to-end with `./blood-evtx info <FILE> --format json` (process startup included):

| Sample | Size (B) | Valid Chunks | Alloc | Slack Carved | Errors | Sigma Hits | Anomalies | Time |
| --- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `CA_DCSync_4662.evtx` | `69632` | `1/1` | `3` | `0` | `0` | `3` | `0` | `1.8 ms` |
| `CA_hashdump_4663_4656_lsass_access.evtx` | `69632` | `1/1` | `2` | `0` | `0` | `2` | `0` | `1.6 ms` |
| `DE_104_system_log_cleared.evtx` | `69632` | `1/1` | `1` | `0` | `0` | `1` | `1` | `1.4 ms` |
| `DE_1102_security_log_cleared.evtx` | `1118208` | `2/2` | `112` | `0` | `0` | `1` | `1` | `3.2 ms` |
| `DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx` | `69632` | `1/1` | `6` | `0` | `0` | `4` | `0` | `1.4 ms` |
| `DE_Powershell_CLM_Disabled_Sysmon_12.evtx` | `69632` | `1/1` | `1` | `0` | `0` | `1` | `0` | `1.2 ms` |
| `LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx` | `69632` | `1/1` | `6` | `0` | `0` | `2` | `1` | `1.2 ms` |
| `LM_5145_Remote_FileCopy.evtx` | `1118208` | `10/10` | `869` | `19` | `0` | `888` | `19` | `13.5 ms` |
| `Network_Service_Guest_added_to_admins_4732.evtx` | `69632` | `1/1` | `2` | `0` | `0` | `2` | `1` | `1.3 ms` |
| `exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx` | `69632` | `1/1` | `8` | `0` | `0` | `3` | `0` | `1.3 ms` |
| `test1.evtx` (0-byte corrupt) | `0` | `0/0` | `0` | `0` | `0` | `0` | `1` | `1.0 ms` |

Notable real catches: **19 deleted/unallocated `EventID 5145` records carved** from chunk slack in `LM_5145_Remote_FileCopy.evtx`, `EVTX-TAMPER-001` log-clearing alerts on `104`/`1102`, and a **74s header/event timestamp skew** (`EVTX-TAMPER-005`) in `Network_Service_Guest_added_to_admins_4732.evtx`.

## Built-in rules & Sigma v2 engine

- **8 anti-forensic / integrity rules (`EVTX-TAMPER-001..008`):** log clearing (`1102`/`104`), chunk CRC32 mismatch, file header/trailing corruption, `EventRecordID` gaps, header vs `TimeCreated` skew / backward jumps, slack-carved record recovery, blocked hostile BinXML (cycles, depth, CWE-776 DAG), and corrupt framing.
- **30 MITRE-tagged Sigma v2 YAML rules** parsed and evaluated natively (plus custom `--rules FILE|DIR`, `--tag <TAG>`, `--min-severity <LVL>`, and `blood-evtx tags`): supports `|contains`, `|startswith`, `|endswith`, `|all`, `|cased`, `|base64offset` (all 3 byte-shift alignments), `|cidr` (IPv4), `|exists`, `|re` (linear-time Thompson NFA, ReDoS-proof), numeric comparisons (`|gt`/`|gte`/`|lt`/`|lte`), list/map selections, and boolean conditions (`and`/`or`/`not`/`(...)`/`1 of`/`all of`).
- **15 stateful cross-event correlation rules (`EVTX-CORR-001..015`):** brute-force (`>= 3 × 4625`) → logon (`4624`), RC4 Kerberoasting (`4769` `0x17`, excluding machine `$`/`krbtgt`), service install (`7045`) + process execution (`4688`/`1`), log clear (`1102`/`104`/`EVTX-TAMPER-001`) + process execution, account creation (`4720`) + privileged group modification (`4728`/`4732`/`4756`), LogonType 9 `NewCredentials` + process execution (`4624` Type 9 + `4688`/`1`), AS-REP Roasting / RC4 TGT downgrade (`4768` `PreAuthType=0` or `0x17`, excluding machine `$`/`krbtgt`), scheduled task + process execution (`4698`/`106` + `4688`/`1`), and LSASS access + outbound network (`Sysmon 10`/`4656`/`4663` + `Sysmon 3`/`5156`).
- **4 process-tree lineage rules (`PTREE-001..004`):** Office/browser/script host spawning shell/LOLBin, chained shell/LOLBin execution, encoded/remote-fetch command lines, and core Windows process (`services.exe`/`svchost.exe`/`winlogon.exe`/`lsass.exe`) spawning shells/LOLBins.

## Quickstart

```bash
# Build native release CLI (Blood 0.0.28)
blood build main --release -o blood-evtx

# Inspect integrity, carve deleted slack records, detect Sigma v2 + anomalies
./blood-evtx info Security.evtx --format summary
./blood-evtx detect Security.evtx --format sarif
./blood-evtx detect Security.evtx --format html > dossier.html
./blood-evtx carve Security.evtx --format jsonl
./blood-evtx anomalies Security.evtx --skew-secs 60 --format json
./blood-evtx timeline Security.evtx --rules ./custom-sigma-rules/
./blood-evtx proc-tree Sysmon.evtx --format text
./blood-evtx scan-dir ./host_triage_evtx/ --format json
./blood-evtx parse Security.evtx --format csv   # CWE-1236 formula-safe

# Run formal invariant verifiers & mutant-kill proofs
./blood-evtx verify-models

# Read-only stdio MCP server (9 tools) & rule docs
./blood-evtx mcp
./blood-evtx correlate Security.evtx --format text
./blood-evtx rules
./blood-evtx explain EVTX-TAMPER-001

# Build freestanding 0-import WebAssembly workbench
(cd wasm && blood build --target wasm32-unknown-unknown --emit cdylib -o ../web/blood-evtx.wasm)
```

## MCP tools (read-only stdio JSON-RPC 2.0)

`evtx_info`, `evtx_parse`, `evtx_carve_slack`, `evtx_detect_sigma`, `evtx_anomalies`, `evtx_timeline`, `evtx_process_tree`, `evtx_correlate`, `evtx_explain_rule`.

## License

Apache-2.0 — see [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
