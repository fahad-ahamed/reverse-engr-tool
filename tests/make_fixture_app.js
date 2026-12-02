#!/usr/bin/env node
// ===========================================================================
// make_fixture_app.js - Universal RE Toolkit v1.5 fixture builder.
//
// Builds tests/fixture_app/ - a miniature Electron-style app containing
// EVERY file class the full-codebase recovery handles:
//   package.json, readable main.js + lib/util.js, a MINIFIED dist bundle,
//   a REAL .jsc (vm.Script.createCachedData), an svg, a fake native
//   binary, and a vendor node_modules file (must be excluded).
// It also captures the bundle's REAL runtime stdout by executing it, so
// the expected values in fixture_expected.json are measured, not guessed.
// No npm packages needed - Node built-ins only.
// ===========================================================================
'use strict';
const vm = require('vm');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.join(__dirname, 'fixture_app');
fs.rmSync(ROOT, { recursive: true, force: true });
const W = (rel, data) => {
  const p = path.join(ROOT, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, data);
  return p;
};

// ---------------------------------------------------------------- readable
W('package.json', JSON.stringify({
  name: 'fixture-app', version: '3.1.4', main: 'main.js',
  description: 'v1.5 full-codebase recovery fixture'
}, null, 2) + '\n');

const MAIN_SRC = `// FIXTURE MAIN - readable original (MAIN_MARKER_5510)
const { adder } = require('./lib/util.js');
function runFixtureMain(seedValueK9) {
  return "MAIN_OUT_3311 " + adder(seedValueK9);
}
console.log(runFixtureMain(20));
`;
W('main.js', MAIN_SRC);

const UTIL_SRC = `// FIXTURE UTIL - readable original (UTIL_MARKER_6620)
function adder(baseValueL4) {
  return baseValueL4 + 22;
}
exports.adder = adder;
`;
W('lib/util.js', UTIL_SRC);

W('assets/logo.svg', '<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><rect width="8" height="8" fill="#FIXTURE_SVG_8830"/></svg>\n');
W('README.md', '# fixture-app\n\nORIGINAL_TEXT_MARKER_9940\n');
W('native/addon.node', Buffer.from([0x7f, 0x00, 0x00, 0x00, 0x00, 0xBA, 0xAD, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF]));

// vendor file - MUST be excluded by the recovery
W('node_modules/dep/index.js', '// VENDOR_MARKER_1177 - must NOT appear in CODEBASE-RECOVERED\nmodule.exports = 1;\n');

// ---------------------------------------------------------------- minified
// pretty source, then minified into ONE line (the way a bundler ships it).
// Padded with inert functions so the single line is bundle-sized (>1200
// chars) like a real dist asset - the sniff threshold must not be gamed.
const BUNDLE_PRETTY = [
  '// FIXTURE BUNDLE - minified dist asset (BUNDLE_COMMENT_2250)',
  'function bundleGreet_recoverMe(n) {',
  '  return "BUNDLE_STR_Q5" + n;',
  '}',
  'const bundleArrow_recoverMe = (x) => x * 3;',
  'console.log("BUNDLE_OUT_777 " + bundleGreet_recoverMe(1) + bundleArrow_recoverMe(2));',
].join('\n');
let bundlePad = '';
for (let i = 0; i < 40; i++) {
  bundlePad += 'function bundlePadF' + i + '_recoverMe(){return "BUNDLE_PAD_STR_' + i + '";}\n';
}
const bundleMin = (BUNDLE_PRETTY + '\n' + bundlePad)
  .replace(/^\/\/.*$/m, '')
  .split('\n').map(s => s.trim()).filter(Boolean).join(' ') + ';';
const bundlePath = W('dist/bundle.min.js', bundleMin);

// measure the REAL stdout of the minified bundle (ground truth, not guessed)
const bundleStdout = execFileSync(process.execPath, [bundlePath],
  { encoding: 'utf8' });

// -------------------------------------------------------------------- .jsc
// REAL V8 code cache from a KNOWN source (same technique as make_ground_truth)
const ENGINE_SRC = `// ENGINE SOURCE - compiled to .jsc (ENGINE_COMMENT_3390)
const ENGINE_SECRET_A1 = "engine_string_Zeta_8821";
function engineFunction_recoverMe(capturedArgM8) {
  var engineLocalCapturedN2 = "engine_inner_Eta_4432";
  return function engineClosure_recoverMe() {
    return capturedArgM8 + engineLocalCapturedN2 + ENGINE_SECRET_A1;
  };
}
if (typeof globalThis !== "undefined") {
  console.log("ENGINE_EXEC_OK_6622");
}
`;
// truth copy lives OUTSIDE the fixture tree (tests/out/) so the recovery
// tree cannot "cheat" by containing the original source itself
fs.mkdirSync(path.join(__dirname, 'out'), { recursive: true });
const engineOut = path.join(__dirname, 'out', 'engine_truth.js');
fs.writeFileSync(engineOut, ENGINE_SRC);
const script = new vm.Script(ENGINE_SRC, { filename: 'engine.js' });
W('engine/engine.jsc', script.createCachedData());
const engineStdout = execFileSync(process.execPath, [engineOut], { encoding: 'utf8' });

// ---------------------------------------------------------------- expected
const expected = {
  originals: ['package.json', 'main.js', 'lib/util.js', 'assets/logo.svg', 'README.md'],
  binary_skipped: ['native/addon.node'],
  vendor_must_be_absent: ['node_modules', 'VENDOR_MARKER_1177'],
  bundle: {
    src: 'dist/bundle.min.js',
    beautified: 'dist/bundle.min.js.beautified.js',
    must_contain: ['bundleGreet_recoverMe', 'bundleArrow_recoverMe',
      'BUNDLE_STR_Q5', 'BUNDLE_OUT_777', 'bundlePadF7_recoverMe',
      'BUNDLE_PAD_STR_7'],
    must_be_absent: ['BUNDLE_COMMENT_2250'],   // comment was stripped pre-minify
    runtime_stdout: bundleStdout,
  },
  engine: {
    jsc: 'engine/engine.jsc',
    pseudo_must_contain: ['engine_string_Zeta_8821', 'engine_inner_Eta_4432',
      'engineFunction_recoverMe', 'engineClosure_recoverMe',
      'engineLocalCapturedN2', 'capturedArgM8'],
    must_be_absent: ['ENGINE_COMMENT_3390'],   // comment stripped at compile
    source_length: Buffer.byteLength(ENGINE_SRC, 'utf8'),
    runtime_stdout: engineStdout,
  },
};
fs.writeFileSync(path.join(__dirname, 'fixture_expected.json'),
  JSON.stringify(expected, null, 1));

console.log('fixture app OK: bundle stdout=%j engine stdout=%j engine_src=%dB',
  bundleStdout.trim(), engineStdout.trim(), expected.engine.source_length);
