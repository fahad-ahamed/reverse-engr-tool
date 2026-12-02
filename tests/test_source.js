// GROUND TRUTH SOURCE - v1.4 recovery matrix test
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
