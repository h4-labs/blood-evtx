# blood-evtx

**Parse Windows `.evtx` logs, carve torn/slack records, detect tampering, and run Sigma v2 rules in one fast offline binary — or drop a file right into your browser with zero bytes uploaded.**

Pure Blood `0.0.30`, zero external dependencies, `220` files (`53 MB`) scanned in `1.34s`.

**[Open Browser Studio](https://h4-labs.github.io/blood-evtx/)** · **[Releases](https://github.com/h4-labs/blood-evtx/releases/latest)**

![blood-evtx browser studio blocking synthetic BinXML template bomb offline](docs/studio.png)

## Install in 10 Seconds

```bash
# Linux (x86_64 / arm64, SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/h4-labs/blood-evtx/main/install.sh | sh

# Homebrew (Linux x86_64 / arm64)
brew install h4-labs/tap/blood-evtx

# Or build from source with Blood 0.0.30
(cd cli && blood build --release -o ../blood-evtx)
```

## Quick Start

```bash
blood-evtx scan Security.evtx --format text
blood-evtx scan-dir ./evtx-logs --format sarif --min-severity medium
blood-evtx diff baseline.evtx incident.evtx --format svg > delta.svg
blood-evtx mcp                                # 10-tool read-only stdio MCP server
```

## What It Does

- **EVTX Parser & Slack Carver:** strict IEEE CRC32 validation, torn-chunk recovery, chunk slack carving, BinXML cycle/depth/expansion guards, and odd UTF-16 safety.
- **Tamper & Correlation:** `EVTX-TAMPER-001..008` (cleared logs, skew, BinXML loops), Sysmon `1` / Security `4688` process trees (`PTREE-001..004`), and `EVTX-CORR-001..015` (brute-force → logon, Kerberoasting, Defender disable, `4719` audit tamper, LSASS/WinRM/DCOM).
- **Sigma v2:** `38` built-in MITRE-tagged rules with linear-time Thompson NFA regexes (`|re`, ReDoS-proof).
- **Temporal Diff & Exports:** `diff` between captures with Delta SVG, SARIF 2.1.0, JUnit XML, formula-safe CSV, `in-toto` Statement v1, and offline HTML dossiers.
- **Isolated Core:** `core/` and `wasm/` declare `caps: []` and `deps: []`, enforced by the Blood compiler.

## Limitations

- Built-in Sigma coverage (`38` rules) is intentionally compact compared to full Hayabusa/Chainsaw rulesets.
- Prebuilt release archives target Linux `x86_64` and `arm64` (build from source with Blood `0.0.30` on macOS/Windows, or use the browser studio).
- Blood's `std.crypto` is pre-alpha and unaudited; SHA-256 digests are used for integrity checks only.

## License

Apache-2.0
