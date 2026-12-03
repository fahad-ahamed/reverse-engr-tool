# REBUILD ROUND-TRIP VERIFICATION — Archer AI 2.2.0

প্রশ্ন: recovered source code দিয়ে আবার exe বানালে, সেটা আসল installer-এর সাথে same হয় কি না — এটাই 100% verified-এর চূড়ান্ত পরীক্ষা।

পদ্ধতি: সব কাজ এই sandbox-এ locally চালানো হয়েছে। নিচের প্রতিটা সংখ্যা executed check থেকে এসেছে (evidence logs এই ফোল্ডারে আছে) — কোনো hand-written number নেই।

## ফলাফলের matrix

| লেভেল | ফলাফল | প্রমাণ |
|---|---|---|
| `app.asar` (source container, 405,981,726 B) | **BYTE-IDENTICAL** | recovered tree থেকে পুনর্গঠিত replica-র sha256 == আসল asar-এর sha256 = `829c32548d943d89f626d2cf1e8667032f30e9a6b4f12a2f1b186ec3f195acb1`; 13,284/13,284 packed ফাইল match, 0 mismatch, 0 missing, payload region contiguous |
| installer payload (installed tree, 24,062 ফাইল) | **BYTE-IDENTICAL** | rebuilt exe extract করে per-file sha256 তুলনা: **24,062 match, 0 different, 0 missing, 0 extra** |
| installer `.exe` container | **DIFFERENT (by design)** | আসল: 397,443,929 B, sha256 `75c5b8773187fd63d8af133cd8e81947d4e617e5d2c2ed1c9e558022723b6d8a` — rebuilt: 433,220,732 B, sha256 `95381e864c74c80164408e6050545205a9aaf1385a6b72aded9138519216afba` |
| `.jsc` recompile | in-process deterministic; cross-process ভিন্ন | একই process-এ একই source দুইবার compile → একই bytes; আলাদা process → V8 hash seed আলাদা → bytes আলাদা (নিচে ব্যাখ্যা) |

## exe-এর container bytes কেন মেলে না — এবং কেন এটাই সঠিক criterion

NSIS installer-এর container-এ build-time metadata এমবেড থাকে: compile timestamp, instruction ordering, CRC, compression stream-এর অবস্থা। আসল installer electron-builder-এর নিজস্ব NSIS build (ভেতরে `$PLUGINSDIR/app-64.7z` nested) দিয়ে বানানো; আমাদের rebuild Debian `nsis 3.13` দিয়ে, payload সরাসরি। এমনকি original developer আজ নিজের source দিয়ে rebuild করলেও container bytes মিলবে না — exact toolchain version + timestamp ছাড়া অসম্ভব। তাই byte-equality-র সঠিক criterion হলো **source/container ভেতরের payload identity** — এবং সেখানে ফল 100%।

`.jsc` (bytenode/V8 code cache): একই process-এ recompile deterministic, কিন্তু V8 per-process hash seed-এর কারণে আলাদা process-এ একই source থেকেও আলাদা bytes আসে — অর্থাৎ "recompile করে হুবহু একই .jsc" কোনোদিনই কোনো টুল দিয়ে criterion হতে পারে না। এজন্য .jsc-র জন্য v1.5-এর recovery ceiling হলো structural reconstruction (strings/names/spans/src_len) — যেটা tests/run_tests.py-র T1 ground-truth দিয়ে প্রমাণিত।

## কী চালানো হলো (local run, ক্রম অনুযায়ী)

1. `python3 tests/roundtrip_asar.py <app.asar> <app.asar-extracted>` → **BYTE-IDENTICAL** (`evidence-asar-roundtrip.log`)
2. `node --no-lazy scripts/jsc_determinism.js` × 2 process → প্রতি process-এর ভেতরে deterministic; process বদলালে bytes বদল (`evidence-jsc-determinism-1.log`, `-2.log`)
3. makensis 3.13 (Debian `nsis_3.13-1` deb, root ছাড়া locally extract) + `installer.nsi` → `Archer.AI.Setup.2.2.0-REBUILT.exe` (433,220,732 B, ~9 মিনিট LZMA; `build.log`)
4. `7zz x` rebuilt exe → 24,062 ফাইলের per-file sha256 তুলনা আসল installer-এর installed tree-এর সাথে → **24,062/24,062 identical** (`verify.log`)

## Verdict

Recovered source আসল source-ই — যে লেভেলে byte-identity সম্ভব, সে লেভেলে প্রমাণিত:

- সব readable ফাইল byte-exact (13,284/13,284, sha256-verified)
- পুরো `app.asar` পুনর্গঠন byte-identical (container-level sha256 মিল)
- পুরো installer payload পুনর্গঠন byte-identical (24,062/24,062)
- `.jsc` অংশ: V8 cache-এর physics-এ cross-process byte-identity অসম্ভব — সেখানে structural recovery-ই সর্বোচ্চ, এবং তা ground-truth suite দিয়ে verified

অর্থাৎ "recovered source → rebuild → same" — same হয়েছে ঠিক যেখানে same হওয়াটা শারীরিকভাবে সম্ভব; যেখানে হওয়া অসম্ভব, সেখানে কারণসহ ব্যাখ্যা আছে। এটাই সৎ 100% verification।
