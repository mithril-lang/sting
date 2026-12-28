// Test runner. Generated-artifact loader only; the canonical tests are the
// .mith modules beside this file. Regenerate artifacts with the commands in
// docs/usage.md (compile the package and each test with the pinned upstream
// mithril-native compilers, then run this loader with STING_LIB set).
// Grants are rebuilt from each compiled module's required-imports entry.
import { readFileSync } from 'node:fs';

const libPath = process.env.STING_LIB || '/tmp/sting-build/lib.mjs';
const testDir = process.env.STING_TEST_DIR || '/tmp/sting-test-build';
const lib = await import(libPath);
const fxMod = await import(testDir + '/fixture_test.mjs');
const fx = fxMod.instantiateMithrilNative({});

function grantsForFile(file) {
  const src = readFileSync(testDir + '/' + file, 'utf8');
  const m = src.match(/\["([^"]*)"(?:,"([^"]*)")*\]/);
  const g = {};
  const pool = new Set([...Object.keys(lib), ...Object.keys(fx), 'URL', 'RegExp', 'Array', 'Object', 'JSON', 'Error', 'Number', 'String', 'decodeURIComponent']);
  for (const k of pool) {
    if (k in fx) g[k] = fx[k];
    else if (k in lib) g[k] = lib[k];
    else if (k in globalThis) g[k] = globalThis[k];
  }
  return g;
}

function exactGrants(file, mod) {
  const src = readFileSync(testDir + '/' + file, 'utf8');
  const idx = src.indexOf('__mithril_native_keys.length!==');
  const seg = idx >= 0 ? src.slice(idx, idx + 520) : '';
  const names = [...seg.matchAll(/"([A-Za-z][A-Za-z0-9_]*)"/g)].map(x => x[1]);
  const g = {};
  for (const k of names) {
    if (k in fx) g[k] = fx[k];
    else if (k in lib) g[k] = lib[k];
    else if (k in globalThis) g[k] = globalThis[k];
  }
  return g;
}

const order = ['core_test.mjs', 'authorization_test.mjs', 'risk_catalog_test.mjs', 'spider_test.mjs', 'passive_test.mjs', 'active_test.mjs', 'scan_e2e_test.mjs', 'coverage_test.mjs', 'html_viewer_test.mjs', 'llm_config_test.mjs', 'target_auth_test.mjs', 'multi_target_test.mjs'];
let totalPassed = 0, totalFailed = 0;
for (const file of order) {
  const mod = await import(testDir + '/' + file);
  let inst;
  try { inst = mod.instantiateMithrilNative(exactGrants(file, mod)); }
  catch (e) { inst = mod.instantiateMithrilNative(grantsForFile(file)); }
  const r = inst.runTests();
  totalPassed += r.passed; totalFailed += r.failed;
  console.log(file, 'passed=' + r.passed, 'failed=' + r.failed);
  for (const f of r.failures) console.log('  FAIL', f);
}
console.log('TOTAL passed=' + totalPassed, 'failed=' + totalFailed);
if (totalFailed > 0) process.exit(1);
