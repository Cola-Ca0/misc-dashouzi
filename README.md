# misc-dashouzi · misc大手子 v1.7.1

**English** · [中文](README.zh-CN.md)

A single-file, zero-dependency, offline-by-default CTF **misc** analysis tool. Double-click the HTML, drop a file in. Nothing to install, no server, no telemetry.

```bash
# Get it
curl -LO https://github.com/Cola-Ca0/misc-dashouzi/releases/latest/download/misc-dashouzi.html
# or just download the asset from Releases and open it in a browser
```

- Self-test: `misc-dashouzi.html?selftest=1`
- Built-in samples: `misc-dashouzi.html?demo=1` (`demo=N` picks the N-th sample)

> The UI is in Chinese (the author's working language). The analysis output — offsets, declared vs. actual values, hex, notes — is readable regardless.

---

## The idea: six layers, one hard rule

Every misc challenge we solved fell into one of six hiding layers. The tool audits all of them in one pass:

| Layer | Where it hides | What the tool does |
|---|---|---|
| L0 identity | Lying extensions, container-in-container | Magic-number detection, real type vs. extension |
| L1 structure | Data after IEND/EOI, lying length fields, duplicate chunks, BMP palette gap | Chunk/segment walk with `declared vs actual` reconciliation |
| L2 compressed streams | Double zlib, `unused_data`, padding, multiple IDATs | Whole-file signature scan + exact-`consumed` inflate |
| L3 metadata | EXIF XP fields, second EXIF in APP13, thumbnails, tEXt/iTXt/XMP, COM | Full segment parse — not just the first block |
| L4 pixels | RGB / channel / bit / order / packing LSB | Multi-dimensional scan + scored ranking + bit-plane viewer |
| L5 visual | Text drawn in the image, code rain, symbol ciphers | Bit-plane and artifact preview, human in the loop |

One rule runs through all six: **declared quantity ≠ actual quantity**.

## What it covers

**Images** — PNG / JPEG / GIF / BMP / ICO / SVG / TIFF / WebP / TGA / PSD / PCX (baseline TIFF pixels: raw / PackBits / LZW / Deflate, predictor 2)
- PNG: chunks, CRC, dimension recovery from IHDR-CRC and IDAT length, double zlib, extra scanlines, tEXt/zTXt/iTXt (with nested hex/base58/base64), palette (PLTE) analysis, Adam7, APNG frames, fake chunk names one letter off, ASCII in broken CRC fields, data after IEND
- JPEG: segments, EXIF (all XP\* tags, UserComment, GPS, IFD1 thumbnail), multiple EXIF blocks, entropy-data MCU self-check
- BMP / GIF / ICO / SVG: header-vs-file-size reconciliation, palette gap, per-frame LZW decode, interlaced frames, embedded base64 images
- LSB: every channel order (including A-first four-channel orders), bit1+bit2 combinations, row/column order, MSB/LSB packing — scored and ranked
- Drawn-text detection and 2D FFT spectrum (grid watermarks, periodic noise, frequency-domain hiding)

**Codes** — QR (versions 1–40, L/M/Q/H, byte/numeric/alnum/kanji) and 1D barcodes (**EAN-13, EAN-8, Code128, Code39**) — decoded in-tool, no zbarimg needed. Barcode decoding is validated by check digit / mod-103 / start-stop characters, so it fails closed rather than producing garbage.

**Repairs** — the part that saves the most time
- **Damaged magic**: first byte deleted, first few bytes deleted, or one byte wrong. The tool guesses the format, verifies structurally, and offers "repair and re-analyze" — the original file is never modified
- **Lying dimensions**: BMP (pixel-region length ÷ aligned row width), JPEG (SOF sampling × DRI restart intervals → MCU count → factor pairs), PNG (IHDR CRC / IDAT length), GIF (LZW decodes more rows than declared). One click rewrites the header and re-analyzes

**Audio** — WAV (PCM 8/16/24/32-bit, per-sample and per-byte LSB, waveform, FFT spectrum, Morse, DTMF), MP3 (ID3v2.2/2.3/2.4, APIC, ID3v1, frame-header bit channels), FLAC (STREAMINFO, Vorbis comments, PICTURE, APPLICATION, non-zero PADDING)

**Traffic** — PCAP / PCAPNG: TCP reassembly across reordering and wraparound, DNS, HTTP, **HTTP object extraction** (Content-Length / chunked / multipart → separate artifacts), USB HID keyboard traffic, ICMP/ICMPv6 payloads, TTL anomalies, trailing data

**Containers** — ZIP (central directory, data descriptors, method 14 LZMA, ZIP64), TAR, RAR (RAR4/RAR5 file tables, stored extraction), 7Z (LZMA/LZMA2 members, Delta/x86 BCJ, compressed headers), bzip2, XZ (LZMA2 + Delta), MP4/MOV box trees, OLE2 compound documents (stream extraction), PDF (objects, incremental updates, embedded files, images, /JS, Flate/ASCII85/LZW filters). Embedded containers found mid-file are carved out and analyzed recursively.

**Encoding** — an in-page codec toolbox: Base16/32/36/45/58/58Check/62/64/64URL/85/85(IPv6)/Z85/91/92/100, binary/octal/decimal bytes, URL, HTML entities, quoted-printable, Unicode escapes, UUencode, ROT13/47, Atbash, Morse, Bacon, A1Z26 — encode and decode both ways. Custom Base alphabets are supported (bit-stream for 2/4/8/16/32/64-char tables, big-integer otherwise). **Encoding brute force** runs every decoder plus ROT1–25/Atbash, six common custom tables, two-layer combinations and the 3-level auto chain, then ranks by readability and flag hits. Everything runs in-page with no companion bridge.

**Crypto** — the "Crypto 求解" mode, three sub-pages:
- **RSA toolbox**: paste `n / e / c` (decimal or `0x`), optional `p, q, d, dp, dq`, or a PEM key (SPKI / PKCS#1 / PKCS#8, public or private). Auto-tries known p/q, dp/dq leak, small-e root, Wiener, trial division / perfect square / Fermat / Pollard rho / Pollard p−1, prime n; derives d and decrypts (strips PKCS#1 v1.5). Every attempt reports success or the reason it failed. Multi-row mode (`n e c` per line) covers shared prime factors, common modulus and broadcast (CRT + root)
- **Classical solvers**: Vigenère auto (every key length 1–20, per-column chi-square, ranked by quadgram score), monoalphabetic substitution (annealed hill-climb + greedy polish, seeded and reproducible), brute-force Caesar / affine / rail fence. The quadgram table keeps word boundaries (`src/17-quadgrams.js`, generated by `tools/gen-quadgrams.py`)
- **XOR**: single-byte auto, repeating-key auto (normalized Hamming key-length ranking), crib-drag known-plaintext; input as UTF-8 / hex / Base64 / local file
- Beaufort, Autokey and 3×3 Hill were added to the cipher tool

**Web scanning** — the "Web 扫描" tab (runs inside the local companion; the HTML itself stays offline), two sub-pages:
- **Directory scan** (dirsearch-style): target URL, dictionary (common = 377 built-in paths / full = reads the local dirsearch `db/dicc.txt` at runtime / custom = paste or upload a `.txt`), optional extra extensions, threads, timeout, soft-404 baseline filter; results show status, size, time and redirect Location; progress bar and stop
- **Port scan**: host, presets (80 common ports / 1–1024 / 1–65535 / custom ranges), threads, timeout; TCP connect, open ports with service name and banner
- Companion endpoints `/api/scan/start|status|stop`; `/api/status` now reports `scan` info (common ports, dictionary availability)

**Archive password recovery** — the "压缩包破解" (archive cracker) tab: pure in-browser **ZipCrypto** (traditional PKWARE ZIP encryption) recovery with three attack types:
- **Dictionary** — paste / upload `.txt/.dic` (≤64 MB, up to 1,000,000 lines), a built-in weak-password list (~190 entries), "collect clues from the analysis" (EXIF XP tags, ZIP comments, filenames, EXIF values, short strings, quoted words in titles), or a local ARCHPR dictionary read at runtime through the companion (`pinyin_all`, `keyboard_all`, `digit_and_letter_top1000`, `StrongPassword`, `english.dic`, `dict.txt` — first N lines only, default 600,000, never the whole 140 MB file)
- **Brute force** — digits / lowercase / uppercase / symbols / space / custom charset, min–max length (1–32)
- **Mask** — `?` is a placeholder: typing `????` creates four placeholders and the editor shows one type selector per placeholder (digit, lowercase, uppercase, symbols, printable ASCII, lowercase/uppercase hex, custom `?1–?4`, or a literal `?`), plus an "apply to all" selector. Explicit `?d` / `?l` / `?u` / `?s` / `?a` / `?h` / `?H` / `?1–?4` shorthands still work for an isolated `?`; a run of `?` is always all placeholders. `\?` is a literal `?`, `\\` a literal backslash, and a backslash escapes the following character; anything else is literal (non-ASCII encoded as UTF-8). The editor shows candidate count, first/last candidate range, charset size / dedup hints and position-aware errors
- Multi-worker pool (default CPU count, up to 16, auto single-thread for entries >16 MB), live progress / rate / ETA, stop at any time; falls back to time-sliced main-thread work when Workers are unavailable. A check-byte hit is always confirmed by full decryption + decompression + CRC, so the 1/256 false-positive rate never surfaces a wrong password
- On a hit: "decrypt and extract with this password" → entries can be downloaded, analyzed directly, or downloaded and analyzed; encrypted-ZIP findings in the analyzer get a one-click "去爆破" button
- **Pseudo-encryption** detection and one-click repair (local header / central directory flag mismatch, or data that decrypts as plaintext): clears bit 0 and re-analyzes
- Scope: ZIP traditional encryption only (methods 0 / 8 / 14, including bit-3 data-descriptor entries). WinZip AES (method 99), strong encryption, encrypted central directories, RAR and 7z are recognized and pointed to external tools (hashcat `-m 13600`, external ARCHPR, bkcrack) instead of being half-cracked
- Companion 0.8.0: `/api/wordlists` and `/api/wordlist?name=&limit=` list/read the local ARCHPR dictionaries (whitelist + line-by-line streaming; `MDZ_ARCHPR_DIR` overrides the directory)

**Reverse engineering** — the "逆向分析" tab (static only, never executes the sample):
- **Structure parsing** for PE (PE32 / PE32+, COFF long section names), ELF (32/64, LE/BE; PT_LOAD synthesized map when section-less) and Mach-O (thin / fat, LC_MAIN / LC_UNIXTHREAD entry, LC_SYMTAB symbols): section/segment tables, entry point (VA/RVA/file offset), imports/exports, per-section entropy, overlay, strings with offsets + VAs (ASCII and UTF-16LE)
- **Packer / compiler fingerprints**: UPX (`UPX!` magic, `UPX0`/`UPX1` section names, version; section names without magic flagged as "likely modified"; renamed UPX is also detected — a version string followed by renamed magic like `5.00\0HZN!` and same-prefix sections `HZN0–HZN2` is marked auto-repairable), ASPack / MPRESS / VMProtect / Themida / Enigma / PECompact section signatures; MSVC (Rich header) / GCC / MinGW / Clang / Go / Rust / .NET (CLR hint)
- **Disassembly viewer**: x86 / x86-64 common-instruction subset linear disassembly from the entry point or any address (PE also accepts an RVA); clickable addresses and branch/call targets; annotations for strings, import IAT slots and export symbols; unknown bytes shown as `db`
- **Find references**: linear scan of executable sections for a string VA or import IAT slot, listing referring instructions (click to disassemble there); capped at 200k instructions / 1.5 s with a truncation notice
- **UPX unpack**: the UPX card has a one-click button that calls the local companion (0.10.0), which runs `upx.exe -d -o upx-unpacked.bin <file>` (whitelisted `upx.unpack` action); for repairable modified UPX the button becomes "修复 UPX 头并脱壳": renamed magic / section names are first rewritten to `UPX!` / `UPX0–UPX2` (verified to be recognized as standard UPX), then `upx -d` runs. The result is loaded back into the RE tab, the original entry point (OEP) is reported, and the unpacked bytes are sent to the analyzer as well. Failures show UPX's own stderr, with a Chinese hint for `NotPackedException` / `CantUnpackException`. Without a companion, a manual command is shown
- **Unpack export (for IDA)**: the toolbar "导出当前文件" button downloads whatever bytes are loaded; after a successful unpack it becomes a highlighted "导出脱壳文件（给 IDA）" button that saves the unpacked binary (e.g. `unpacked-original.exe`; PE files without an extension get `.exe`), ready to drag into IDA / Ghidra
- **Static checker-loop solver**: recognizes byte-wise table-check loops (`input byte → ± / ^ constant or repeating XOR key → compare with static table[i]`) and inverts them into a flag candidate; the result card shows table address / loop count / transform / key, and when the loop bound checks fewer bytes than the table holds, the next table entry supplies the closing delimiter. Copy the flag or click "去求解台"
- Analyzer PE / ELF / Mach-O findings get a "逆向分析" button; boundaries: no decompiler, no ARM/ARM64 disassembly, no .NET/APK decompilation, common-instruction subset only, xref scan is linear-sweep; the checker-loop solver only covers the classic byte-table pattern

**Solver workbench** — the "求解台" tab:
- **Input**: current analysis file / pick a file (≤64 MB) / paste text; binary files are processed as raw bytes; `Ctrl+Enter` runs everything
- **One-click solve**: flag hunt (sidebar flag template + optional "any `prefix{...}`", across text / raw bytes / UTF-16LE / reversed / analyzer flags / decoded & decrypted candidates / checker-loop / run output) → auto decode → auto decrypt; found flags are collected with their sources and copy buttons
- **Auto decode**: reuses the encoding brute force (Base16/32/36/45/58/62/64/85/91/92/100, Hex, URL, HTML, Unicode, QP, UU, ROT13/47, Atbash, Morse, Bacon, A1Z26, common custom base tables + multi-layer chains), ranked by readability + flag hit; click a candidate to load it as the new input. Binary inputs are first reduced to readable strings (first 8 MB, decode text capped at 64 KB)
- **Auto decrypt**: single-byte / repeating-key XOR (text, Hex, Base64 and raw bytes are all considered), classical solvers (Caesar / affine / rail fence / Vigenère / substitution), and OpenSSL enc `Salted__` (legacy MD5/1 and modern PBKDF2-SHA256/10000 AES-256-CBC; legacy also tries AES-128-CBC; password candidates = analysis clues → custom dictionary → built-in weak list, deduped, up to 1000, stop on a flag hit)
- **Run compute**: JS snippets (offline Worker, 5 s timeout, `console.log`/`print`, `input`, `bytes`, `name`); Python snippets (`python -I -u snippet.py` with the input file in cwd and via stdin) and challenge files (`.py/.js/.sh/.bat/.cmd/.exe/.ps1` run locally) through companion 0.10.0; expression / hash calculator (BigInt `+ - * / % ** << >> & | ^ ~`, `pow/gcd/mod/abs/min/max`, `pow(a,-1,m)`, bases 10/16/2/8 + printable ASCII, MD5/SHA-1/SHA-256/SHA-512). Output is scanned for flags and can be moved into the input or re-solved
- **Boundaries**: JS snippets run in a Worker (no DOM) but are not a network sandbox; Python / file runs execute real code on your machine through the companion — only for trusted local challenge files; auto decode / decrypt are heuristic candidates; raw AES-GCM/CBC/CTR still live in the 加密 / 解密 tab

**Everything else** — font tables (sfnt), SQLite B-tree row scanning (UTF-8/UTF-16, overflow pages, `sqlite-rows.txt`), Git loose objects and packfiles (OFS_DELTA + REF_DELTA via SHA-1 index, including bases stored later), ELF/PE/Mach-O sections and overlays, Windows shortcuts (LNK), zero-width / Unicode-Tag / variation-selector steganography, recursive analysis with SHA-256 dedup, batch of 50 files, Markdown report export (full / brief / WP template).

## UI highlights

- **Live image preview** in the right column: re-renders as you edit dimensions or rewire the node graph — no download-and-redrag
- **Node editor** (Blender-style): channel / bit-plane / grayscale / invert / threshold / quantize / reorder / crop / scale / XOR / diff / FFT / palette → PNG or BMP
- **Analysis runs in a Web Worker**: a 20 MB file doesn't freeze the tab, and there's a Cancel button; if a Worker can't be created it silently falls back to the main thread
- **Version notes page** built into the app (capability matrix + per-version changes)

## Built in, not shelled out

The optional `companion.py` bridge is **not required**. What used to need external tools:

| External tool | Status |
|---|---|
| zsteg | Bit-plane / LSB exhaustive scan — built in |
| binwalk | Stream signature scan + recursive carving — built in |
| exiftool | Metadata panel, EXIF thumbnail artifacts — built in |
| zbarimg | QR decode — built in |
| xz / lzma | LZMA-alone decompression — built in |
| steghide | Still external (its algorithm can't be replaced by LSB brute force) |
| bkcrack | Still external (ZIP entry listing is built in; known-plaintext template is in the manual commands) |
| ARCHPR (dictionary / brute force / mask) | **Built in** on the "压缩包破解" tab for traditional ZipCrypto; WinZip AES / RAR / 7z still need external ARCHPR or hashcat |
| upx | **Built in** on the "逆向分析" tab: UPX detection + modified-UPX auto-repair + one-click unpack via companion 0.10.0 calling local `upx.exe -d`; manual command fallback |

## Usage notes

- **Flag format**: defaults to `flag{...}` / `ctf{...}` style (`prefix{body}`). Change the template in the sidebar for other competitions — `{}` is the body (`#{}#` for `#abc#`). Stored in localStorage. Custom formats are only trusted in contexts the tool itself decoded, to avoid noise.
- **Read-only**: input files are never modified; repairs produce a new copy.
- **No upload**: everything happens in the browser.
- **Limits**: 32 MB upload, 50 files per batch, recursion depth 3 (64 files), pixel cap 6M (configurable to 20M), 4M audio samples scanned, 100k packets / 8 MB per stream in PCAP. Every limit that truncates something says so in the findings — no silent cuts.
- **Not supported**: JPEG DCT steganography (steghide/outguess/F5), archive password cracking beyond traditional ZipCrypto (WinZip AES / RAR / 7z), WebP pixel decoding (TIFF baseline is supported), GIF frame compositing (per-frame decode is supported), skewed/perspective barcodes.
- **Archive cracker limits**: ZipCrypto only (methods 0 / 8 / 14); non-ASCII passwords are tried as UTF-8 (old local codepages such as GBK are not); ETA is based on the measured rate; local ARCHPR dictionaries are streamed line-by-line by the companion.
- **Reverse engineering limits**: static only on the RE tab (samples are never executed there); disassembly is a common x86/x86-64 instruction subset (unknown bytes become `db`); no decompiler / ARM / .NET / APK; xref search is a linear sweep and may misjudge data-in-code; UPX unpack needs companion 0.10.0 + local `upx.exe`; renamed modified UPX is auto-repaired, other modifications are reported only; the checker-loop solver only covers the classic byte-table pattern.
- **Solver limits**: auto decode / decrypt are heuristic candidates; XOR single-byte keeps candidates by printability / flag hit; repeating-key input is capped at 64 KB; OpenSSL enc covers legacy MD5/1 and PBKDF2-SHA256/10000 (AES-256-CBC; legacy also 128); raw AES-GCM/CBC/CTR still need manual parameters. JS snippets time out at 5 s and cap output at 200 KB, no DOM in the Worker; Python / file runs need companion 0.10.0 and really execute code (4 MB output cap, 60 s timeout).
- **Web scanning needs the companion and the network**: only the Web scan tab sends traffic, and only through the companion (loopback + token). Use it on targets you are authorized to test.
- **Crypto limits**: RSA does no Coppersmith/LLL, encrypted PEM, DSA/ECC; PRNG recovery (LCG/MT19937) and hash length extension are not implemented. Factoring attacks are iteration-capped (rho ≤ 200000, p−1 B = 10000, Fermat ≤ 100000) and report the failure explicitly when exceeded.

## Optional companion (steghide / bkcrack)

Requires Python 3.10+. Start with `start-companion.bat` (runs windowless, writes `companion.log`) or manually:

```bash
python companion.py                     # random token each run
python companion.py --token-file companion-token.txt
python companion.py --fake-tools        # stub tools, for UI testing
```

Security boundaries: loopback only, `X-MDZ-Token` on every request, CORS limited to `file://` and localhost pages, predefined actions only, arguments passed as lists (never through a shell), temp directory wiped afterwards.

The "压缩包破解" tab shares the same companion connection for local ARCHPR dictionaries: `/api/wordlists` lists whitelisted files under `../ARCHPR` (relative to `companion.py`, or set `MDZ_ARCHPR_DIR`), and `/api/wordlist?name=<id>&limit=<n>` streams at most `limit` non-empty lines (default 600,000, max 1,000,000). Dictionaries are read at runtime and never copied into this repository.

The "逆向分析" tab also uses the companion (0.9.0+, current 0.10.0) for UPX: the `upx` tool and `upx.unpack` action run `upx -d -o upx-unpacked.bin <file>` in a temporary directory and return the unpacked bytes. `upx.exe` is discovered via `MDZ_UPX`, PATH, the companion directory / a sibling `upx/` folder, or the local `tools/RE/upx-*/upx.exe`. For repairable renamed UPX the page rewrites the magic and section names to `UPX!` / `UPX0–UPX2` before calling the companion.

The Solver tab's "Run compute" uses two internal companion 0.10.0 actions (not listed in the external-tools panel): `run.python` (`fields.code`, uploaded data as the cwd input file, `stdin_b64` as stdin, run with `sys.executable -I -u snippet.py`) and `run.file` (runs the uploaded file itself via python / node / sh / cmd / PowerShell by extension). Outputs are capped at 4 MB stdout / 1 MB stderr; files created in the temp dir come back as artifacts. **These two actions really execute code / files on your machine** — the companion still binds loopback and checks the token; only run trusted local challenge files.

## Development

```bash
python build.py            # inline src/ into the single HTML, regenerate fixtures
python build.py --no-bg    # release build without the wallpaper image
node tests/run.js          # 787 checks
node tests/cdp-smoke.js    # Edge CDP smoke (needs Edge)
```

Source is split by load order and inlined by `build.py`:

```
src/00-util.js      hashing, magics, Finding/Artifact types
src/10-inflate.js   CRC32/Adler32, own DEFLATE with exact `consumed`
src/12-encode.js    encoding detective and decode chain
src/13-lzma.js      LZMA-alone decompressor (pure JS)
src/14-qr.js        QR decoder
src/15-bar.js       EAN-13 / EAN-8 / Code128 / Code39
src/16-rsa.js       RSA toolbox: BigInt math, attacks, PEM/DER
src/17-quadgrams.js word-boundary-aware quadgram table (generated)
src/18-classic.js   English fitness + classical solvers
src/19-xor.js       XOR auto-crack
src/20-png.js       PNG chunks / decode / dimension recovery / repair
src/30-jpeg.js      JPEG segments / EXIF / thumbnails
src/40-bmp.js       BMP header / gap / pixel decode
src/50-formats.js   GIF / ICO / SVG / ZIP / TIFF / WebP / TGA / PSD / PCX
src/52-carrier.js   font / SQLite rows / Git / Java class / ELF / PE / LNK / OLE audits
src/53-pdf.js       PDF structure audit
src/55-archives.js  TAR / RAR / 7Z / bzip2 / ISO9660 / MP4
src/56-zipcrack.js  ZipCrypto cracker: candidate spaces (dict / brute / mask), check + confirm, pseudo-encryption repair
src/57-re.js        RE core: PE / ELF / Mach-O parsing, UPX detection (incl. modified-UPX repair), x86/x64 disassembler and xref scan
src/58-solver.js    Solver core: flag hunt, auto decode / decrypt (XOR / classical / OpenSSL enc), calc / hashes, checker-loop inversion
src/60-scan.js      bit-plane / LSB scanning and scoring
src/62-audio.js     WAV / MP3 / FLAC, audio LSB, Morse, DTMF, FFT
src/64-pcap.js      pcap/pcapng, TCP reassembly, DNS/HTTP/USB/ICMP
src/70-analyze.js   recursive pipeline, reports
src/80-ui.js        UI, viewer, node editor, self-test
```

## Release history

| Version | Date | Highlights |
|---|---|---|
| 1.7.1 | 2026-12-29 | ZIP mask attack polish: `?` placeholders with per-position type selectors (including `?h` / `?H` hex, custom `?1–?4`, literal `?`) for `????`-style masks, plus an "apply to all" selector, candidate range preview, charset dedup hints and position-aware errors; faster ZipCrypto key schedule (inline CRC table + ASCII fast path) |
| **1.7.0** | 2026-12-25 | Solver workbench tab: one-click flag hunt + auto decode + auto decrypt (XOR, classical, OpenSSL enc Salted__ legacy/new); run compute (JS Worker snippets, companion 0.10.0 local Python snippets and challenge files, BigInt expression / hash calculator); static checker-loop inversion; modified-UPX (renamed magic / sections like HZN) auto-repair + unpack; unpack export for IDA (current-file download, highlighted "导出脱壳文件（给 IDA）" after unpack) |
| 1.6.0 | 2026-12-25 | Reverse-engineering tab: PE / ELF / Mach-O structure parsing (sections, entry, imports/exports, entropy, overlay, strings, packer/compiler fingerprints), x86/x64 subset disassembler with string/IAT/export annotations and xref scan, UPX detection + one-click unpack via companion 0.9.0 calling local `upx.exe` (auto re-load + OEP + analyzer hand-off) |
| 1.5.0 | 2026-12-23 | Archive cracker tab: in-browser ZipCrypto dictionary / brute-force / mask recovery (multi-worker, progress + ETA + stop, main-thread fallback); four dictionary sources incl. local ARCHPR dictionaries via companion 0.8.0; decrypt-and-extract and re-analyze; pseudo-encryption repair; "去爆破" entry in encrypted-ZIP findings |
| 1.4.0 | 2026-12-23 | Web scan tab: dirsearch-style directory scan (common / local dirsearch dict / custom wordlist, soft-404 filter) and TCP port scan (service + banner), run by the companion with progress and stop |
| 1.3.0 | 2026-12-23 | Crypto toolbox: RSA attacks + PEM + multi-row (common modulus / broadcast / shared factor), classical solvers, XOR cracking; Beaufort / Autokey / Hill 3×3 |
| 1.2.1 | 2026-11-29 | Manual bit-plane LSB combos, product branching, cipher tool (classical / XOR / AES-GCM/CBC/CTR, OpenSSL enc PBKDF2), hex viewer |
| **1.1.0** | 2026-11-19 | Codec toolbox (custom Base alphabets, brute force), PSD/SQLite/Git/FLAC/ISO9660/MP4/Java/PCX/TIFF, XZ/LZMA2 (multi-block, Delta, x86 BCJ, CRC32/64/SHA-256), Mach-O incl. fat_arch_64 |
| **1.0.0** | 2026-11-10 | First stable release. Feature freeze; wallpaper removed from the build; MIT license |
| 0.17.0 | 2026-11-10 | Analysis moved into a Web Worker (+ cancel, auto-fallback); batch respects report template |
| 0.16.0 | 2026-11-10 | Four-lens code review fixes: two infinite loops, large-file scan starvation, memory blowups, PDF ASCII85 bug; `ascii/strings` rewritten (50 MB text: 2.3 s/1.6 GB → 11 ms/0 MB) |
| 0.15.0 | 2026-11-10 | 1D barcodes, HTTP object extraction, binary payloads from the decode chain |
| 0.14.0 | 2026-11-10 | Embedded container carving, USB HID, ICMP, PDF predictors, MP3 spectrum |
| 0.13.0 | 2026-11-10 | TAR / PDF / RAR / 7Z / MP3 |
| 0.12.x | 2026-11-10 | Damaged-header repair, zero-width steganography, ZIP central directory |
| 0.11.0 | 2026-11-09 | Built-in LZMA and QR decoding, live image preview |
| 0.10.0 | 2026-11-09 | Dimension recovery and one-click repair (BMP/JPEG/GIF/PNG) |
| 0.5–0.9 | 2026-10 | WAV / MP3 / PCAP carriers, external tool bridge, node editor, encoding chain |

The in-app **版本说明 (version notes)** page carries the full per-release changelog.

## Contributors

- [Cola-Ca0](https://github.com/Cola-Ca0) — author and maintainer
- [YMs0ra](https://github.com/YMs0ra) — PR #1: ZIP mask placeholder type selectors, `?h` / `?H` hex charsets and the faster ZipCrypto key schedule (v1.7.1)

## Credits

- Bit-plane brute force inspired by [zsteg](https://github.com/zed-0xff/zsteg); this tool puts structural auditing and pixel scanning in one pipeline.
- PNG repair ideas share lineage with [PCRT](https://github.com/sherlly/PCRT); this tool adds double-zlib / `unused_data` / extra-scanline checks.
- In-browser bit-plane viewing inspired by [StegOnline](https://github.com/Ge0rg3/StegOnline); this tool is dependency-free.
- For a server-side aggregation approach, see [AperiSolve](https://www.aperisolve.com/) — this one stays local and tunable.

## License

MIT
