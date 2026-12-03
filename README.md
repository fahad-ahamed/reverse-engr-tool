# Universal RE Toolkit v1.6 — Linux Edition

Linux-first packaging of Universal RE Toolkit. The original extraction pipeline and core analysis stages are preserved; Linux launch/dependency handling and split-archive instructions have been added. The Windows launcher and bundled Windows 7-Zip files are retained for Windows users.

> Use only on software you own or are legally permitted to analyze. This tool treats installers as archives; it does not launch the installer itself.

## বাংলা সংক্ষেপ

এই Linux edition-এ মূল project-এর প্রধান feature রাখা হয়েছে:

- Installer/archive-এর SHA-256 hash এবং size report
- **v1.3: `--verify-yml`** - extraction-এর আগে installer-এর SHA-512 + size electron-builder `latest.yml` manifest-এর সাথে verify (PyYAML ছাড়াই)
- **v1.3: `APP-MAP.txt`** - recover হওয়া source-এর map: app package.json, main entry (readable `.js` নাকি bytenode `.jsc`), frameworks, config files, সবচেয়ে বড় code files
- **v1.3: বাগ ফিক্স** - `--jsc-workers` crash (set() indexing) ঠিক; default outdir এখন `./RE-OUTPUT`
- NSIS installer-এর `$PLUGINSDIR`-এর ভেতরের `.7z` payload খোঁজা ও extract করা
- Portable Electron layout ও সাধারণ archive extract করার চেষ্টা
- `app.asar`-সহ সব `.asar` archive-এর source tree extract করা (pure Python; Node.js লাগে না)
- `INVENTORY.txt`, `SHA256SUMS.txt`, এবং `RE-REPORT.md` তৈরি
- `*-FULL-RE.zip` বানানো
- **v1.2: V8 bytecode decompiler** - bytenode `.jsc` ফাইল disassemble + pseudo-JS source reconstruction (string, property নাম, call shape, control flow সব real; pure Python, offline)- `--split` দিয়ে 45 MB sequential part তৈরি; Linux/macOS ও Windows-এর join instructions লেখা
- `--store` এবং `--skip-zip` options
- Windows `.bat` launcher আগের মতো রাখা

**গুরুত্বপূর্ণ:** সব installer format extract হবে—এমন নিশ্চয়তা নেই। ফলাফল installer-এর format ও installed 7-Zip build-এর supported formats-এর ওপর নির্ভর করে। Linux-এর জন্য Windows `7z.exe` চালানো হয় না; system-এর 7-Zip command-line utility ব্যবহার হয়।

## Requirements

- Linux x86_64/ARM64 distribution (distribution-এর package availability অনুযায়ী)
- Python 3.8+
- 7-Zip command-line tool: `7zz`, `7z`, অথবা `7za`
- পর্যাপ্ত free disk space: সাধারণত installer size-এর প্রায় 3× বা তার বেশি
- Internet কেবল dependency install করার সময় প্রয়োজন; extraction নিজে offline চলে

## Install on Linux VPS

```bash
cd Universal-RE-Toolkit-Linux
chmod +x run.sh install-deps.sh
./install-deps.sh
python3 --version
7z
```

`install-deps.sh` supported package manager detect করে dependency install করার চেষ্টা করে। Distribution-এ package name আলাদা হলে নিজে 7-Zip CLI install করে নিশ্চিত করুন যে `7zz`, `7z`, বা `7za` command পাওয়া যায়।

### Debian / Ubuntu manual install

```bash
sudo apt-get update
sudo apt-get install -y python3 p7zip-full
```

### Fedora manual install

```bash
sudo dnf install -y p7zip p7zip-plugins
```

### Alpine manual install

```bash
sudo apk add python3 p7zip
```

## Run

### Recommended launcher

```bash
./run.sh "/path/to/installer.exe"
```

### Direct Python

```bash
python3 re_toolkit.py "/path/to/installer.exe"
```

### Verify against publisher manifest (v1.3)

```bash
python3 re_toolkit.py "/path/to/installer.exe" --verify-yml "/path/to/latest.yml"
```

Installer-এর SHA-512 ও size ম্যানিফেস্টের সাথে মিললে সেটা RE-REPORT.md-তে লেখা হয়।

### Archive input

```bash
python3 re_toolkit.py "/path/to/archive.7z"
python3 re_toolkit.py "/path/to/archive.zip"
```

### Options

```bash
python3 re_toolkit.py "/path/to/installer.exe" --outdir "/path/to/output"
python3 re_toolkit.py "/path/to/installer.exe" --split
python3 re_toolkit.py "/path/to/installer.exe" --store
python3 re_toolkit.py "/path/to/installer.exe" --skip-zip
```

- `--outdir DIR`: output base directory (default: `./RE-OUTPUT`, the current directory — changed in v1.3)
- `--verify-yml FILE`: verify installer SHA-512/size against an electron-builder `latest.yml` before extracting (v1.3)
- `--split`: additionally split final ZIP into 45 MB parts
- `--store`: create ZIP without compression (faster, larger)
- `--skip-zip`: do extraction and reports, but skip final ZIP

Paths containing spaces should be quoted.

## Output

```text
RE-OUTPUT/
├── <App-name>/
│   ├── app/                         # extracted application tree
│   │   └── resources/
│   │       ├── app.asar             # original ASAR, if present
│   │       └── app.asar-extracted/  # readable ASAR contents
│   ├── STAGE1-installer-opened/
│   └── RE-DOCS/
│       ├── RE-REPORT.md
│       ├── INVENTORY.txt
│       └── SHA256SUMS.txt
└── <App-name>-FULL-RE.zip
```

With `--split`, additional `.01`, `.02`, … parts and a `-JOIN.txt` file are generated. On Linux/macOS, the join file gives a `cat` command; on Windows, it gives `copy /b`.

## Optional Docker use

Build the image:

```bash
docker build -t universal-re-toolkit .
```

Run it with an input directory mounted at `/input` and output mounted at `/output`:

```bash
docker run --rm \
  -v "$PWD/input:/input:ro" \
  -v "$PWD/output:/output" \
  universal-re-toolkit \
  /input/installer.exe --outdir /output
```

The container needs enough memory and disk for the target installer and extracted files. Containerization does not add support for installer formats unsupported by the installed 7-Zip build.

## What the pipeline does

1. **Stage 0:** hash installer with SHA-256 and record size.
2. **Stage 1:** list/open installer with 7-Zip and look for NSIS `$PLUGINSDIR/*.7z` payload.
3. **Stage 2:** extract inner payload, or try a portable Electron/generic archive layout.
4. **Stage 3:** extract discovered `.asar` files using `asar_tool.py`, a pure-Python ASAR parser; no Node.js required.
5. **Stage 4:** build file-category inventory, detect some runtimes/app metadata, list 30 largest files.
6. **Stage 5:** hash files into `SHA256SUMS.txt`.
7. **Stage 6:** write `RE-REPORT.md`.
8. **Stage 7:** create the final ZIP and, optionally, split it into 45 MB parts.

## ASAR utility standalone

List ASAR entries:

```bash
python3 asar_tool.py list "/path/to/app.asar"
```

Extract an ASAR:

```bash
python3 asar_tool.py extract "/path/to/app.asar" "/path/to/output"
```

The extractor supports normal files, directory entries, symlinks, and sibling `.asar.unpacked` data when that directory is present.

## Troubleshooting

| Problem | Solution |
|---|---|
| `7-Zip CLI not found` | Run `./install-deps.sh` or install a supported CLI manually. |
| `No module named asar_tool` | Run the script from this extracted project directory; do not move `re_toolkit.py` alone. |
| `no payload could be extracted` | The installer may use an unsupported/custom format (for example, some Inno Setup installers). Inspect it separately with 7-Zip. |
| ASAR extraction reports failure | The ASAR may be corrupt, use an unexpected layout, or require files not present beside the archive. Check `RE-REPORT.md`. |
| Disk space runs out | Use a larger disk; extraction, ASAR contents, and final ZIP can require several times the input size. |
| Split parts won't extract | Rebuild the ZIP using the command in `*-JOIN.txt`, then run `unzip <name>-FULL-RE.zip`. |

## Integrity verification

The generated `RE-DOCS/SHA256SUMS.txt` contains SHA-256 hashes for files included in the working tree at the time of hashing. To verify on Linux:

```bash
cd RE-OUTPUT/<App-name>
sha256sum -c RE-DOCS/SHA256SUMS.txt
```

Run the check from the app output directory's parent (`RE-OUTPUT/<App-name>`). The manifest itself is excluded to avoid hashing itself.

## Windows compatibility

The original `RE-Toolkit.bat` and bundled `tools/7z/7z.exe` + `7z.dll` remain in the package. Windows users can continue to drag an installer onto the batch file or use:

```bat
python re_toolkit.py "D:\Downloads\installer.exe"
```

## Legal / Ethics

Use this tool only on software you own or are legally authorized to analyze. Compliance with software licenses and applicable law is your responsibility. The toolkit does not run the installer, but extracted files may themselves be unsafe; do not execute extracted binaries unless you trust them.

---
Universal RE Toolkit v1.0 — Linux Edition


---

## v1.1 Upgrade (2026-12-02)

Upgraded after a full extraction of **Archer AI 2.2.0** (Electron app, 387 MB asar, 24,202 files hashed, ~20s end-to-end).

New features:

- **STAGE 6.5 - SECRETS-SCAN.txt**: scans extracted app source for embedded API keys / tokens / private keys (Google, OpenAI, Groq, HuggingFace, GitHub, Slack, Telegram, AWS, JWT, PEM). Auto-runs; `--no-scan` disables.
- **STAGE 6.6 - BYTECODE-NOTES.txt**: detects bytenode/V8 `.jsc` protection, classifies 2-line loader stubs vs real `.js` source, harvests URLs and env-var names from bytecode strings (pure Python `strings`, no execution).
- **STAGE 7b - `--source-only`**: packs `<name>-SOURCE-ONLY.zip` with ONLY the app's own code files (excludes `node_modules`, `venv`, `site-packages`, `python-runtime`, media). Delivered package for Archer AI 2.2.0: 13.8 MB / 280 files (vs 379 MB installer).
- **`--list-asar`**: quick peek - lists `.asar` payloads inside an installer, then exits.

Files added: `re_extras.py`. Modified: `re_toolkit.py` (STAGE 6.5/6.6/7b hooks, `--list-asar`, README).

---

## v1.2 Upgrade (2026-12-02) — V8 Bytecode Decompiler

The headline feature of v1.2: **the toolkit now decompiles bytenode/V8 bytecode** (`.jsc` files) — the protection layer that v1.1 could only *describe*. `jsc_decompiler.py` is a pure-Python, fully offline module (no V8 build, no Node required).

### What it does

- **Parses the V8 code-cache header** (magic `0xC0DE*`, version/source/flag hashes, payload length; auto-detects 24/28/32-byte header layouts).
- **Recovers the string constant pool** (Latin-1 + UTF-16): URLs, endpoints, API-key env names, function names, versions.
- **Disassembles V8 Ignition bytecode** with exact opcode tables derived from `--print-bytecode` ground truth:
  - `e33` table = V8 13.0.245.25-electron.0 (Electron 33) — 221 opcodes confirmed
  - `n24` table = V8 13.6 (Node 24) — 127+ opcodes confirmed
  - auto-calibration picks the right table per file via the version hash
- **Reconstructs pseudo-JS source** per function: real strings, property access with real names, call shapes with arity, `new` constructions, closures, arithmetic, branches/loops with resolved jump targets, returns. Function names and parameter counts are recovered from the serialized SharedFunctionInfo.
- **Writes per-file outputs**: `.pseudo.js`, `.disasm.txt`, `.strings.txt`, `.header.txt` mirroring the app's own directory tree, plus a `DECOMPILE-REPORT.md`.

### Validation (ground truth)

The decoder was validated against `node --print-bytecode` dumps for both supported V8 families: 4/4 reference functions recovered **byte-exactly** (block boundaries identical to ground truth) on Node 24 and Electron 33 test caches.

### CLI

```bash
# single file
python3 jsc_decompiler.py app.jsc -o out/

# whole app tree (all .jsc files, parallel)
python3 jsc_decompiler.py <extracted-app-dir> -o V8-BYTECODE-DECOMPILED
```

### Integrated pipeline (STAGE 6.7)

`re_toolkit.py` now runs the decompiler automatically on every extracted `.jsc`:

```bash
python3 re_toolkit.py "Archer.AI.Setup.2.2.0.exe" --source-only --jsc-workers 2
```

Output adds `V8-BYTECODE-DECOMPILED/` next to `RE-DOCS/`, and the SOURCE-ONLY zip carries the decompiled tree.

### Honest scope

Bytecode-level reconstruction recovers **strings, property names, call shapes and control flow** — not the original formatting, comments or variable names. Constant-pool index mapping is heuristic and flagged `[approx]` in output. This is the same class of output as View8-style decompilers, without requiring a patched V8 binary.

### Re-calibrating for other V8 versions

To support a new Electron/Node version, derive a table from that runtime's ground truth:

```bash
ELECTRON_RUN_AS_NODE=1 electron --no-lazy --print-bytecode calib.js > bc.txt
```

(see `derive_table.py` in the toolkit docs folder) and add an `OPS_<name>` list next to `OPS_E33` in `jsc_decompiler.py`.

---

Universal RE Toolkit v1.2 — Linux Edition


---

## v1.3 Upgrade (2026-12-02)

New features:

- **STAGE 0.5 - `--verify-yml <latest.yml>`**: extraction শুরুর আগে installer-এর SHA-512 ও size electron-builder `latest.yml` (বা যেকোনো sha512+size ম্যানিফেস্ট)-এর সাথে verify করা হয়; ফলাফল RE-REPORT.md-এ "publisher checksum" সেকশনে যায়। PyYAML ছাড়াই top-level keys parse হয়।
- **STAGE 4.5 - `APP-MAP.txt`**: extracted tree-এর ভেতরে app-level package.json (node_modules বাদে) খুঁজে বের করে — name/version/main entry, main ফাইলটা readable `.js` নাকি bytenode-protected `.jsc`, frameworks/dependency hints, build config files, source directories ও বড় code files। "Source code কোথায়?" প্রশ্নের এক-পাতার উত্তর।
- **Bug fix**: `--jsc-workers N` আগে crash করত (a Python `set()`-এর ওপর indexing হচ্ছিল); এখন `argv` থেকে safely parse হয়।
- **Behavior change**: default `--outdir` এখন current directory-র `RE-OUTPUT` (আগে toolkit-এর parent folder-এ যেত)।
- Report header-এর ভার্সন স্ট্রিং এখন সঠিকভাবে v1.3 দেখায় (আগে v1.0 hardcoded ছিল)।

Files modified: `re_toolkit.py`, `re_extras.py` (নতুন `app_map()` মডিউল), `README.md`.

---

Universal RE Toolkit v1.3 — Linux Edition


---

## v1.4 Upgrade (2026-12-02) — "কেন original formatting/comment/variable name আসে না, আর কী কী ফেরানো সম্ভব" — সম্পূর্ণ সমাধান + 100% verified

প্রশ্নের উত্তর (ground-truth দিয়ে প্রমাণিত): **.jsc = V8 code cache**। V8-এর parser source পড়ে AST বানায় — সেখানে **comments আর whitespace একেবারেই থাকে না** (lexer-ই ফেলে দেয়), **local variable/parameter নাম register slot-এ রূপ নেয়** (নাম লাগে না), আর bytecode-এ যা serialize হয় সেটাই সব। তাই এই তথ্য .jsc-তে **ফিজিক্যালি অনুপস্থিত** — কোনো decompiler-ই ফেরাতে পারে না। যা ফেরানো *সম্ভব* সেটা v1.4 এখন ফেরায়, এবং যেখানে original source একটুও হারানো ছাড়া ফেরানো যায় (source map) সেটাও হয়।

নতুন যা যা এলো:

- **STAGE 6.8 - Source-map recovery (`source_map_recovery.py`)**: sidecar `.map`, inline `data:` URI, loose `.map` — তিন উৎস থেকে `sourcesContent` বের করে **byte-exact original source** (আসল নাম + comment + formatting) লিখে দেয়। যদি app maps ship না করে (Archer AI 2.2.0 ship করে না — verified), সেটা সৎভাবে report করে।
- **STAGE 6.9 - Beautify + Deobfuscate (`js_reformatter.py`)**: minified bundle-কে readable indentation-এ ফেরায় (শুধু whitespace insert — ASI-safe, semantics unchanged) এবং `\xNN`/`\uNNNN` escapes, `"a"+"b"` chains, `String.fromCharCode(...)` decode করে। প্রতিটা আউটপুট `node --check` দিয়ে syntax-verified।
- **STAGE 6.7b - JSC deep analysis (`jsc_deep_analyzer.py`)**: প্রতিটা .jsc থেকে exact original source byte-length (header), পুরো string pool, function names, এবং **original source spans** — নতুন byte-packed triple scan (0xC0DE068x caches) ground truth-এ 3/3 exact span, শূন্য false positive। আরেকটা ground-truth আবিষ্কার: **closure-captured variable-এর নাম ScopeInfo-তে বেঁচে থাকে**, non-captured নাম থাকে না।
- **TEST SUITE (`tests/run_tests.py`)**: Node `vm.Script.createCachedData()` দিয়ে আসল .jsc বানিয়ে (কমেন্ট/নামসহ পরিচিত source থেকে) প্রমাণ করে ঠিক কী বাঁচে কী মরে — **7/7 PASS**: string 5/5 (100%), function name 3/3, span 3/3 exact, beautified আউটপুট `node --check` PASS + runtime semantic match, source-map round-trip byte-exact।

Files added: `source_map_recovery.py`, `js_reformatter.py`, `jsc_deep_analyzer.py`, `tests/`. Modified: `re_toolkit.py` (STAGE 6.7b/6.8/6.9), `jsc_decompiler.py` (triple-span scan, v1.4).

---

Universal RE Toolkit v1.4 — Linux Edition


---


## v1.6 Upgrade (2026-12-02) — BYTECODE-LEVEL RECOVERY (V8 13.0) + native-load proof

v1.5-এর ceiling ছিল: `.jsc` (bytenode/V8 code cache) থেকে শুধু structural metadata (strings, names, spans, src_len)। v1.6-তে **প্রতিটা ফাংশনের V8 bytecode পর্যন্ত** recovery এসেছে — Archer AI 2.2.0 (Electron 33.4.11 / V8 13.0.245.25) টার্গেট করে:

### নতুন মডিউল
- `jsc_bytecode_extract.py` — graph-free validated extractor: `BytecodeArray` header pattern scan → full opcode decode (204-opcode V8 13.0 table, `data/v13_opcode_table.json`) + header sanity (frame/params/incoming) → **প্রতিটা ফাংশনের bytecode + constant pool + strings**, সব কিছু double-validated। false positive physics: validate_bytecode পুরো length ধরে decode করতে বাধ্য করে।
- `jsc_recovery_batch.py` — পুরো app tree batch: প্রতি ফাইলে `*.functions.txt` (opcode disassembly + pool + strings) + `summary.json`।
- `v8_extract_tables.py` — V8 source (bytecodes.h/bytecode-operands.h) থেকে opcode table generator।
- `tools/native_load_check.js` — **native-load proof**: Archer-এর নিজের Electron-এর মতো V8-তে (ELECTRON_RUN_AS_NODE + bytenode flag sequence `--no-lazy`, `--no-flush-bytecode` + P2 header patch) Windows-compiled cache-ও Linux-এ deserialize হয় — এই sandbox-এ **81/81 LOADED, 0 fail**।
- `tools/jsc_ground_truth_compile.js` — একই V8 দিয়ে ground-truth `.jsc` compiler (validation-এর জন্য)।
- `tests/test_v16.py` — **11/11 PASS**: fresh ground-truth round trip (compile → extract → 7/7 ফাংশন + 7/7 SFI link), `add()` = `Ldar/Add/Return`, `jumpTest()` = `LdaSmi 10/TestGreaterThan/JumpIfFalse` semantic match, opcode table integrity।

### Archer AI 2.2.0-তে বাস্তব ফল (local run)
`jsc_recovery_batch.py` → **81/81 ফাইল OK: 1,270 validated ফাংশন, 113,429 bytes bytecode, 2,301 SFI record, 10,249 string** (উদাহরণ: `main/ipc/system_handlers.jsc` 30 ফাংশন/4,350B, `services/computer_manager.jsc` 24 ফাংশন/2,589B)।

### সৎ fidelity লেভেল (v1.6-এর পরে)
- ফাংশন control flow, সব opcode, branch target, constant pool, string literal, URL, env name → **RECOVERED (opcode-validated)**
- ফাংশন সীমানা, nesting, parameter/register count, frame size → **RECOVERED**
- literal source text, formatting, comment, non-captured local variable name → **NOT IN CACHE (physics)** — V8 code cache-এ source text থাকেই না; decompiled pseudo-source এখন bytecode-ভিত্তিক (v1.5-এর string-guess থেকে অনেক ওপরে), কিন্তু 1:1 source text নয়।

---
## v1.5 Upgrade (2026-12-02) — FULL-CODEBASE RECOVERY (STAGE 6.10) + 10/10 verified test suite

এই ভার্সনের মূল feature: **মূল codebase recovery** — extracted app tree (বা `.asar`) থেকে পুরো app-এর নিজের কোড একটা unified, browsable tree-তে জড়ো করা: `CODEBASE-RECOVERED/`। প্রতিটা ফাইল তার "সেরা সম্ভব recovery পথে" যায় এবং প্রতিটার সৎ fidelity class রেকর্ড হয়:

| class | মানে |
|---|---|
| `ORIGINAL` | readable ফাইল byte-verbatim কপি — লেখার পরে sha256 in/out verify |
| `MAP_ORIGINAL` | shipped source map-এর `sourcesContent` থেকে **byte-exact original source** (আসল নাম + comment + formatting) |
| `BEAUTIFIED` | minified bundle → whitespace-only re-indent + escape/concat fold; semantics preserved, প্রতিটা আউটপুট `node --check`-verified (formatting/comment original নয়) |
| `PSEUDO_JSC` | bytenode `.jsc` → pseudo-source: string, property/function/closure-captured নাম, source span, exact original source length (comment/whitespace/stack-local নাম cache-এ ফিজিক্যালি নেই) |
| `BINARY_SKIPPED` / `OTHER_SKIPPED` | কোড নয় — শুধু গোনা হয়, কখনো guess করা হয় না |

Output: `_RECOVERY/MANIFEST.json` (per-file class + sha256 in/out + bytes) এবং `_RECOVERY/RECOVERY-MATRIX.md` — পুরো matrix প্রতিটা run-এ executed check থেকে আসে।

### CLI

```bash
# extracted app dir বা .asar — সরাসরি মূল codebase recovery
python3 re_toolkit.py --recover-codebase "/path/to/app.asar-extracted"
python3 re_toolkit.py --recover-codebase "/path/to/app.asar" --outdir ./out

# standalone module
python3 codebase_recovery.py "/path/to/app-dir" -o CODEBASE-RECOVERED --workers 2
```

Full installer pipeline-এও STAGE 6.10 auto-run হয় এবং `CODEBASE-RECOVERED/` tree-টা `--source-only` zip-এও যায়।

### Real-world verification (Archer AI 2.2.0, extracted tree)

8 সেকেন্ডে সম্পূর্ণ run: **81/81 .jsc decompiled** (1,594 function blocks, 17,602 strings, 180 spans), 171 ORIGINAL byte-exact, 6 BEAUTIFIED (node --check 6 pass / 0 fail), vendor excluded — মোট 1,224 ফাইল, প্রতিটার সৎ class সহ manifest।

### Test suite এখন 10/10

`tests/run_tests.py` — আগের 7/7 ground-truth suite + নতুন **T6** (fixture app-এ end-to-end recovery: ORIGINAL sha256 byte-exact, BEAUTIFIED node --check + runtime semantic match, .jsc pseudo-source names/strings/src_len EXACT, stripped comment ও vendor tree-তে leak করে না, manifest স্ব-সংগত) এবং **T7** (`--recover-codebase` CLI end-to-end)। Fixture builder: `tests/make_fixture_app.js` (readable + minified + real `.jsc` + binary + vendor — Node built-ins only)।

> **নোট:** v1.5-এর আগের release-এ `tests/` ফোল্ডারটা GitHub-এ push হয়নি — ফলে root `run_tests.py` একা চলত না। v1.5-এ `tests/` ফোল্ডার আবার যোগ করা হয়েছে এবং root `run_tests.py`-কে launcher shim বানানো হয়েছে (root থেকে বা `tests/` থেকে দুইভাবেই চলে)।

---

Universal RE Toolkit v1.6 — Linux Edition
