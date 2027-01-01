// Verifies blood-evtx.wasm has 0 host imports and executes cleanly in Node.js with {}.
import assert from "node:assert/strict";
import fs from "node:fs";

const wasmPath = process.argv[2] || "web/blood-evtx.wasm";
const evtxPath = process.argv[3] || "";
const bytes = fs.readFileSync(wasmPath);

const mod = await WebAssembly.compile(bytes);
const imports = WebAssembly.Module.imports(mod);
assert.equal(imports.length, 0, `expected 0 imports, got ${JSON.stringify(imports)}`);
console.log(`PASS [1/4]: 0 host imports (${bytes.length} bytes)`);

async function runCall(inputBytes, filename, fmt) {
  const inst = await WebAssembly.instantiate(mod, {});
  const w = inst.exports;
  if (typeof w.__wasm_call_ctors === "function") {
    w.__wasm_call_ctors();
  }
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const fn = enc.encode(filename);
  const fm = enc.encode(fmt);
  const inLen = Math.max(1, inputBytes.length);
  const fnLen = Math.max(1, fn.length);
  const fmLen = Math.max(1, fm.length);
  const inP = w.blood_alloc(inLen, 16) >>> 0;
  const fnP = w.blood_alloc(fnLen, 16) >>> 0;
  const fmP = w.blood_alloc(fmLen, 16) >>> 0;
  let outCap = Math.max(131072, inputBytes.length * 4);
  let outP = w.blood_alloc(outCap, 16) >>> 0;
  let trapped = false;
  try {
    new Uint8Array(w.memory.buffer, inP, inputBytes.length).set(inputBytes);
    new Uint8Array(w.memory.buffer, fnP, fn.length).set(fn);
    new Uint8Array(w.memory.buffer, fmP, fm.length).set(fm);
    let n = w.bevtx_analyze(inP, inputBytes.length, fnP, fn.length, fmP, fm.length, outP, outCap);
    if (n < 0) {
      const needed = -n;
      w.blood_free(outP, outCap);
      outCap = needed + 64;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bevtx_analyze(inP, inputBytes.length, fnP, fn.length, fmP, fm.length, outP, outCap);
    }
    assert.ok(n >= 0, `bevtx_analyze returned ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (err) {
    trapped = true;
    throw err;
  } finally {
    // Blood 0.0.27+ retires a wasm32 instance after a trap; skip blood_free on trap.
    if (!trapped) {
      w.blood_free(inP, inLen);
      w.blood_free(fnP, fnLen);
      w.blood_free(fmP, fmLen);
      w.blood_free(outP, outCap);
    }
  }
}

async function runDiffCall(baseStr, headStr, fmt) {
  const inst = await WebAssembly.instantiate(mod, {});
  const w = inst.exports;
  if (typeof w.__wasm_call_ctors === "function") {
    w.__wasm_call_ctors();
  }
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const bb = enc.encode(baseStr);
  const hb = enc.encode(headStr);
  const fm = enc.encode(fmt);
  const bLen = Math.max(1, bb.length);
  const hLen = Math.max(1, hb.length);
  const fLen = Math.max(1, fm.length);
  const bP = w.blood_alloc(bLen, 16) >>> 0;
  const hP = w.blood_alloc(hLen, 16) >>> 0;
  const fP = w.blood_alloc(fLen, 16) >>> 0;
  let outCap = Math.max(131072, (bb.length + hb.length) * 4);
  let outP = w.blood_alloc(outCap, 16) >>> 0;
  let trapped = false;
  try {
    new Uint8Array(w.memory.buffer, bP, bb.length).set(bb);
    new Uint8Array(w.memory.buffer, hP, hb.length).set(hb);
    new Uint8Array(w.memory.buffer, fP, fm.length).set(fm);
    let n = w.bevtx_diff(bP, bb.length, hP, hb.length, fP, fm.length, outP, outCap);
    if (n < 0) {
      const needed = -n;
      w.blood_free(outP, outCap);
      outCap = needed + 64;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bevtx_diff(bP, bb.length, hP, hb.length, fP, fm.length, outP, outCap);
    }
    assert.ok(n >= 0, `bevtx_diff returned ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (err) {
    trapped = true;
    throw err;
  } finally {
    if (!trapped) {
      w.blood_free(bP, bLen);
      w.blood_free(hP, hLen);
      w.blood_free(fP, fLen);
      w.blood_free(outP, outCap);
    }
  }
}

const rulesOut = JSON.parse(await runCall(new Uint8Array(0), "rules", "rules"));
assert.equal(rulesOut.tamper_rules.length, 8);
assert.equal(rulesOut.sigma_rules.length, 38);
console.log(`PASS [2/6]: rules JSON (8 tamper + 38 sigma)`);

const badOut = JSON.parse(await runCall(new Uint8Array([1, 2, 3, 4]), "bad.evtx", "json"));
assert.equal(badOut.file_header.valid_magic, false);
console.log(`PASS [3/6]: malformed input rejected safely`);

if (evtxPath && fs.existsSync(evtxPath)) {
  const evtx = new Uint8Array(fs.readFileSync(evtxPath));
  const rep = JSON.parse(await runCall(evtx, evtxPath, "json"));
  assert.equal(rep.file_header.valid_magic, true);
  assert.ok(rep.stats.allocated_records + rep.stats.slack_records > 0);
  const pt = JSON.parse(await runCall(evtx, evtxPath, "proctree-json"));
  assert.equal(pt.schema, "blood-evtx-proctree/v1");
  const junitOut = await runCall(evtx, evtxPath, "junit");
  assert.ok(junitOut.includes("<testsuites name=\"blood-evtx\">") && junitOut.includes("</testsuites>"));
  const htmlOut = await runCall(evtx, evtxPath, "html");
  assert.ok(htmlOut.includes("default-src 'none'; style-src 'unsafe-inline';"));
  assert.ok(htmlOut.includes("<svg") && !htmlOut.includes("<script"));
  console.log(`PASS [4/6]: real EVTX + proctree + html in 0-import wasm32 (alloc=${rep.stats.allocated_records}, slack=${rep.stats.slack_records}, sigma=${rep.sigma_hits.length}, anom=${rep.anomalies.length}, procs=${pt.nodes.length}, alerts=${pt.alerts.length}, html=${htmlOut.length}B)`);
} else {
  const junitOut = await runCall(new Uint8Array([1, 2, 3, 4]), "bad.evtx", "junit");
  assert.ok(junitOut.includes("<testsuites name=\"blood-evtx\">"));
  const htmlOut = await runCall(new Uint8Array([1, 2, 3, 4]), "bad.evtx", "html");
  assert.ok(htmlOut.includes("default-src 'none'; style-src 'unsafe-inline';") && !htmlOut.includes("<script"));
  console.log(`PASS [4/6]: html dossier verified on fallback input (no file arg)`);
}

// Verify bevtx_diff (JSON + zero-script SVG + XSS escaping + invalid JSON error).
const baseRep = JSON.stringify({
  schema: "blood-evtx-report/v1",
  source: "dc<1>.evtx",
  sigma_hits: [{ rule_id: "SIGMA-001", title: "Old Hit", level: "high", computer: "DC01", event_id: 4688 }],
  correlations: [],
  anomalies: [],
});
const headRep = JSON.stringify({
  schema: "blood-evtx-report/v1",
  source: "dc<2>.evtx",
  sigma_hits: [{ rule_id: "SIGMA-002", title: "<script>alert(1)</script>", level: "critical", computer: "DC01", event_id: 10 }],
  correlations: [{ rule_id: "EVTX-CORR-001", title: "Chain", severity: "high", computer: "DC01" }],
  anomalies: [{ rule_id: "LOG_GAP", chunk_index: 1, message: "gap", severity: "medium" }],
});
const diffJson = JSON.parse(await runDiffCall(baseRep, headRep, "json"));
assert.equal(diffJson.schema, "blood-evtx-diff/v1");
assert.equal(diffJson.verdict, "mixed");
assert.equal(diffJson.introduced_count, 3);
assert.equal(diffJson.fixed_count, 1);
assert.equal(diffJson.persisted_count, 0);
const diffSvg = await runDiffCall(baseRep, headRep, "svg");
assert.ok(diffSvg.includes("<svg") && diffSvg.includes("</svg>"));
assert.ok(diffSvg.includes('data-verdict="mixed"'));
assert.ok(!diffSvg.includes("<script") && diffSvg.includes("&lt;script&gt;") && diffSvg.includes("dc&lt;1&gt;.evtx"));
const diffSarif = JSON.parse(await runDiffCall(baseRep, headRep, "sarif"));
assert.equal(diffSarif.version, "2.1.0");
assert.equal(diffSarif.runs[0].results.length, 3);
assert.match(diffSarif.runs[0].results[0].partialFingerprints.primaryLocationLineHash, /^[0-9a-f]{64}$/);
const diffJunit = await runDiffCall(baseRep, headRep, "junit");
assert.ok(diffJunit.includes('<testsuites name="blood-evtx-diff" tests="4" failures="3"') && !diffJunit.includes("<script>"));
const diffIntoto = JSON.parse(await runDiffCall(baseRep, headRep, "intoto"));
assert.equal(diffIntoto._type, "https://in-toto.io/Statement/v1");
assert.equal(diffIntoto.predicateType, "https://h4-labs.github.io/blood-evtx/predicates/evtx-diff/v1");
assert.match(diffIntoto.subject[0].digest.sha256, /^[0-9a-f]{64}$/);
const repIntoto = JSON.parse(await runCall(new Uint8Array([1, 2, 3, 4]), "bad.evtx", "intoto"));
assert.equal(repIntoto._type, "https://in-toto.io/Statement/v1");
assert.equal(repIntoto.predicateType, "https://h4-labs.github.io/blood-evtx/predicates/evtx-report/v1");
assert.match(repIntoto.subject[0].digest.sha256, /^[0-9a-f]{64}$/);
console.log(`PASS [5/6]: bevtx_diff JSON + SVG + SARIF 2.1.0 + JUnit XML + in-toto v1 (verdict=${diffJson.verdict}, intro=${diffJson.introduced_count}, fixed=${diffJson.fixed_count}, svg=${diffSvg.length}B)`);

const diffErr = JSON.parse(await runDiffCall("{bad", headRep, "json"));
assert.ok(typeof diffErr.error === "string" && diffErr.error.length > 0);
console.log(`PASS [6/6]: bevtx_diff rejects malformed JSON safely (${diffErr.error})`);
console.log("ALL WASM32 NODE RUNTIME TESTS PASSED");
