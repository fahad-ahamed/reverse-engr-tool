# TEST REPORT - Universal RE Toolkit v1.4 verification suite

All numbers below come from executed checks (ground-truth cache,
node --check, node runtime compare, byte-exact round trips).

| Test | Result |
|---|---|
| T0 Node.js available for ground-truth build | PASS ✅ |
| T0b ground-truth .jsc built (vm.Script.createCachedData, --no-lazy) | PASS ✅ |
| T1 .jsc recovery matrix (ground truth) | PASS ✅ |
| T2 beautifier: syntax (node --check) + semantics + real bundle + ASI | PASS ✅ |
| T3 deobfuscator: escapes + concat + fromCharCode | PASS ✅ |
| T4 source-map recovery: synthetic round-trip (byte-exact) | PASS ✅ |
| T5 real-tree scan (Archer app, no false positives) | PASS ✅ |

## T0 Node.js available for ground-truth build - PASS

    node: /usr/bin/node

## T0b ground-truth .jsc built (vm.Script.createCachedData, --no-lazy) - PASS

    exit=0
    ground truth OK: source=846B cache=1616B spans={"outerFunction_recoverMe":[308,764],"innerFunction_recoverMe":[555,634],"anonArrow_recoverMe":[665,699]}

## T1 .jsc recovery matrix (ground truth) - PASS

    cache: magic=0xC0DE0689 layout=V8 13.4-era (32B header) file=1616B payload=1584B
    source byte length: cache=846 expected=846 -> EXACT MATCH
    string literals recovered: 5/5 (100.0%)
       STRING_LITERAL_ALPHA_7391                      FOUND
       https://api.example.invalid/v1/recover-probe   FOUND
       PROBE_ENV_VAR_9911                             FOUND
       inner_string_Omega_5150                        FOUND
       EXEC_MARKER_OK_2048                            FOUND
    function names recovered: 3/3 -> ['outerFunction_recoverMe', 'innerFunction_recoverMe', 'anonArrow_recoverMe']
    SFI source spans: 3 recovered, 3/3 TRUE spans matched exactly -> ['outerFunction_recoverMe', 'innerFunction_recoverMe', 'anonArrow_recoverMe']
    closure-captured variable names (ScopeInfo): 2/2 present -> ['uniqueLocalQ7', 'uniqueParamX1']
       uniqueParamY2                ABSENT (stripped at compile) 
       arrowParamZ3                 ABSENT (stripped at compile) 
       BLOCK_COMMENT_MARK_4410      ABSENT (stripped at compile) 
       GROUND TRUTH SOURCE          ABSENT (stripped at compile) 

## T2 beautifier: syntax (node --check) + semantics + real bundle + ASI - PASS

    minified: 564 bytes (1 line), beautified: 16 lines
    node --check minified  : PASS
    node --check beautified: PASS
    semantic equivalence   : orig='EXEC_MARKER_OK_2048' beautified='EXEC_MARKER_OK_2048' expected='EXEC_MARKER_OK_2048' -> MATCH
    REAL bundle: index-BdtxjHPm.js (7151.6 KB) -> beautified 7696.2 KB, node --check: PASS
    ASI regression (no-semicolon multi-line): node --check PASS, stdout orig='5' beaut='5' -> MATCH

## T3 deobfuscator: escapes + concat + fromCharCode - PASS

    decoded source contains 'Hello World!': True
    node --check deobfuscated: PASS
    stdout obfuscated : "Hello World!OKsingle 'quotes' kept\n"
    stdout deobfuscated: "Hello World!OKsingle 'quotes' kept\n"
    semantic equivalence: MATCH

## T4 source-map recovery: synthetic round-trip (byte-exact) - PASS

    selftest: map valid=True
      version: 3 (valid V3)
      sources: 3 | sourcesContent: 3 | empty: 0
      completeness: 100%% (every named source has content)
      extracted: {'sources': 3, 'written': 3, 'empty': 0, 'missing': 0, 'bytes': 165, 'langs': {'javascript': 2, 'typescript': 1}}

## T5 real-tree scan (Archer app, no false positives) - PASS

    hosts with sourceMappingURL: 2
    inline maps: 0 | sidecar: 0 | loose: 0 | missing refs: 2
    verdict: app ships NO usable maps (reported honestly)

## VERDICT

7/7 tests passed -> 100% PASS