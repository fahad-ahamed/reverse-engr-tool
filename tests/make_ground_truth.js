#!/usr/bin/env node
// ===========================================================================
// make_ground_truth.js - Universal RE Toolkit v1.4 test fixture builder.
//
// Compiles a KNOWN source (with comments, formatting, distinctive local
// variable / parameter names, string literals) into a real V8 code cache
// (.jsc) using vm.Script.createCachedData() - the exact same format bytenode
// ships. Writes expected.json so run_tests.py can measure what survives.
// No npm packages needed - Node built-ins only.
// ===========================================================================
'use strict';
const vm = require('vm');
const fs = require('fs');
const path = require('path');

const SOURCE = `// GROUND TRUTH SOURCE - v1.4 recovery matrix test
/* BLOCK_COMMENT_MARK_4410 recoverable only from original source */
const GREETING_PREFIX = "STRING_LITERAL_ALPHA_7391";
const ENDPOINT = "https://api.example.invalid/v1/recover-probe";
const ENV_LIKE = "PROBE_ENV_VAR_9911";
function outerFunction_recoverMe(uniqueParamX1) {
  var uniqueLocalQ7 = "inner_string_Omega_5150";
  // uniqueLocalQ7 & uniqueParamX1 are CAPTURED by the closure below ->
  // their names survive in the serialized ScopeInfo (ground-truth fact).
  function innerFunction_recoverMe(uniqueParamY2) {
    return uniqueParamX1 + uniqueLocalQ7 + uniqueParamY2;
  }
  const anonArrow_recoverMe = (arrowParamZ3) => arrowParamZ3 * 2;
  return innerFunction_recoverMe(1) + anonArrow_recoverMe(2);
}
if (typeof globalThis !== "undefined") {
  console.log("EXEC_MARKER_OK_2048");
}
`;

const out = (n) => path.join(__dirname, n);
fs.writeFileSync(out('test_source.js'), SOURCE);

// true source spans (start = offset of function '(', end = one past '}')
function spanOfBraced(fname) {
  const i = SOURCE.indexOf(fname);
  const j = SOURCE.indexOf('(', i);
  const k0 = SOURCE.indexOf('{', j);
  let depth = 0;
  for (let k = k0; k < SOURCE.length; k++) {
    if (SOURCE[k] === '{') depth++;
    else if (SOURCE[k] === '}') { depth--; if (!depth) return [j, k + 1]; }
  }
}
function spanOfArrow(fname) {           // expression-body arrow
  const i = SOURCE.indexOf(fname);
  const start = SOURCE.indexOf('(', i);
  const tail = SOURCE.indexOf('arrowParamZ3 * 2;');
  return [start, tail + 'arrowParamZ3 * 2'.length];
}

const script = new vm.Script(SOURCE, { filename: 'test_source.js' });
const cached = script.createCachedData();
fs.writeFileSync(out('test.jsc'), cached);

const expected = {
  source_length: Buffer.byteLength(SOURCE, 'utf8'),
  cache_bytes: cached.length,
  required_strings: [
    'STRING_LITERAL_ALPHA_7391',
    'https://api.example.invalid/v1/recover-probe',
    'PROBE_ENV_VAR_9911',
    'inner_string_Omega_5150',
    'EXEC_MARKER_OK_2048',
  ],
  expected_functions: [
    'outerFunction_recoverMe',
    'innerFunction_recoverMe',
    'anonArrow_recoverMe',
  ],
  // closure-captured names survive in ScopeInfo (empirically proven)
  captured_names_present: ['uniqueLocalQ7', 'uniqueParamX1'],
  // non-captured names / comments never reach the cache
  must_be_absent: [
    'uniqueParamY2', 'arrowParamZ3',
    'BLOCK_COMMENT_MARK_4410', 'GROUND TRUTH SOURCE',
  ],
  spans_expected: {
    outerFunction_recoverMe: spanOfBraced('outerFunction_recoverMe'),
    innerFunction_recoverMe: spanOfBraced('innerFunction_recoverMe'),
    anonArrow_recoverMe: spanOfArrow('anonArrow_recoverMe'),
  },
  runtime_stdout: 'EXEC_MARKER_OK_2048\n',
};
fs.writeFileSync(out('expected.json'), JSON.stringify(expected, null, 1));
console.log('ground truth OK: source=%dB cache=%dB spans=%j',
            expected.source_length, expected.cache_bytes,
            expected.spans_expected);
