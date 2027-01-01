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

const rulesOut = JSON.parse(await runCall(new Uint8Array(0), "rules", "rules"));
assert.equal(rulesOut.tamper_rules.length, 8);
assert.equal(rulesOut.sigma_rules.length, 38);
console.log(`PASS [2/4]: rules JSON (8 tamper + 38 sigma)`);

const badOut = JSON.parse(await runCall(new Uint8Array([1, 2, 3, 4]), "bad.evtx", "json"));
assert.equal(badOut.file_header.valid_magic, false);
console.log(`PASS [3/4]: malformed input rejected safely`);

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
  console.log(`PASS [4/4]: real EVTX + proctree + html in 0-import wasm32 (alloc=${rep.stats.allocated_records}, slack=${rep.stats.slack_records}, sigma=${rep.sigma_hits.length}, anom=${rep.anomalies.length}, procs=${pt.nodes.length}, alerts=${pt.alerts.length}, html=${htmlOut.length}B)`);
} else {
  const junitOut = await runCall(new Uint8Array([1, 2, 3, 4]), "bad.evtx", "junit");
  assert.ok(junitOut.includes("<testsuites name=\"blood-evtx\">"));
  const htmlOut = await runCall(new Uint8Array([1, 2, 3, 4]), "bad.evtx", "html");
  assert.ok(htmlOut.includes("default-src 'none'; style-src 'unsafe-inline';") && !htmlOut.includes("<script"));
  console.log(`PASS [4/4]: html dossier verified on fallback input (no file arg)`);
}
console.log("ALL WASM32 NODE RUNTIME TESTS PASSED");
