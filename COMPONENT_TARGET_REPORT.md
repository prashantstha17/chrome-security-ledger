# Chrome Component Target Report

Generated from the Chrome Security Ledger database (`site/data/chrome-releases.sqlite`
/ `site/data/bugs.json`). Scope: **browser findings only** (`scope = 'browser'`), which
excludes ChromeOS/third-party OS fixes and cross-reference-only CVEs.

- Data as of: **2026-12-16** (Chrome Releases feed last updated 2026-12-16)
- Horizon covered: **2008-12-01 → 2026-12-16**
- Browser findings in DB: **8,356 canonical CVEs**
- "2024+" = first listed in a Chrome release on or after **2024-01-01**
- "AI-attributed" = finder / organisation / note / raw reporter matches **Anthropic,
  OpenAI / Codex Security, "assisted by Claude", or XBOW**. Absence of attribution does
  not prove an AI never looked at a component; it only means no AI-credited report was
  printed in a Chrome release bulletin.

Two rankings are given for selection, because bounty and non-bounty views disagree:

- **Bounty-driven** — total and maximum disclosed rewards, paid-CVE count
- **Non-bounty** — raw finding volume, severity mix, share of external researchers,
  how recent/live the component is, and bug-class diversity

---

## 1. Summary tables

### 1.1 Most explored components — all time (top 15 by finding count)

| # | Component | Findings | High+Crit % | Paid CVEs | Paid USD | Max payout | External % | AI % | Google % |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | **V8** | 564 | 74% | 205 | $2,102,634 | $70,000 | 79.3% | 11.9% | 21% |
| 2 | **ANGLE** | 341 | 74% | 69 | $853,837 | $250,000 | 34.9% | 0.0% | 65% |
| 3 | **Skia** | 228 | 66% | 59 | $215,500 | $25,000 | 44.3% | 1.8% | 56% |
| 4 | **Extensions** | 205 | 27% | 57 | $183,500 | $10,000 | 41.0% | 0.0% | 59% |
| 5 | **DevTools** | 194 | 16% | 54 | $168,000 | $20,000 | 39.2% | 0.0% | 61% |
| 6 | **Media** | 184 | 53% | 29 | $243,000 | $10,000 | 44.6% | 6.0% | 55% |
| 7 | **Blink** | 178 | 52% | 124 | $528,174 | $43,000 | 89.9% | 1.7% | 10% |
| 8 | **GPU** | 153 | 65% | 14 | $125,500 | $43,000 | 21.6% | 0.7% | 78% |
| 9 | **PDFium** | 138 | 56% | 90 | $316,674 | $50,000 | 87.7% | 2.9% | 12% |
| 10 | **WebRTC** | 130 | 65% | 36 | $222,500 | $25,000 | 67.7% | 3.8% | 32% |
| 11 | **Autofill** | 115 | 30% | 31 | $101,000 | $5,000 | 50.4% | 2.6% | 50% |
| 12 | **Omnibox** | 108 | 15% | 51 | $103,500 | $5,000 | 79.6% | 0.9% | 20% |
| 13 | **Dawn** | 107 | 74% | 17 | $122,000 | $15,000 | 42.1% | 0.0% | 58% |
| 14 | **Network** | 99 | 29% | 11 | $110,000 | $43,000 | 26.3% | 3.0% | 74% |
| 15 | **Navigation** | 93 | 34% | 30 | $108,500 | $36,000 | 53.8% | 10.8% | 46% |

### 1.2 Most explored — 2024 → today (top 15 by finding count)

| # | Component | 2024+ findings | High+Crit % | Paid CVEs | Paid USD | Max payout | External % | AI % | Google % |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | **V8** | 370 | 71% | 94 | $1,432,500 | $70,000 | 68.6% | 18.1% | 31% |
| 2 | **ANGLE** | 305 | 72% | 46 | $708,500 | $250,000 | 27.2% | 0.0% | 73% |
| 3 | **Extensions** | 163 | 26% | 25 | $67,500 | $10,000 | 25.8% | 0.0% | 74% |
| 4 | **Skia** | 158 | 74% | 11 | $71,500 | $25,000 | 19.6% | 2.5% | 80% |
| 5 | **DevTools** | 151 | 15% | 19 | $63,000 | $20,000 | 21.9% | 0.0% | 78% |
| 6 | **Media** | 150 | 48% | 7 | $28,000 | $10,000 | 32.7% | 7.3% | 67% |
| 7 | **GPU** | 146 | 64% | 12 | $115,500 | $43,000 | 18.5% | 0.7% | 82% |
| 8 | **Dawn** | 106 | 74% | 16 | $115,000 | $15,000 | 41.5% | 0.0% | 58% |
| 9 | **Network** | 97 | 29% | 9 | $105,000 | $43,000 | 24.7% | 3.1% | 75% |
| 10 | **Passwords** | 86 | 35% | 5 | $45,000 | $36,000 | 15.1% | 0.0% | 85% |
| 11 | **Autofill** | 85 | 35% | 14 | $21,000 | $5,000 | 32.9% | 3.5% | 67% |
| 12 | **Chrome for iOS** | 77 | 23% | 3 | $6,000 | $3,000 | 5.2% | 0.0% | 95% |
| 13 | **Views** | 77 | 61% | 2 | $3,000 | $2,000 | 15.6% | 3.9% | 84% |
| 14 | **WebRTC** | 77 | 60% | 10 | $86,000 | $25,000 | 46.8% | 6.5% | 53% |
| 15 | **Core** | 73 | 48% | 3 | $9,000 | $5,000 | 26.0% | 5.5% | 74% |

### 1.3 Most explored by AI-credited findings (2024+)

| Component | AI findings | Of total 2024+ | AI share |
|---|---:|---:|---:|
| **V8** | 67 | 370 | 18.1% |
| **DOM** | 13 | 46 | 28.3% |
| **Media** | 11 | 150 | 7.3% |
| **CSS** | 10 | 60 | 16.7% |
| **Navigation** | 10 | 71 | 14.5% |
| **PDF** | 7 | 28 | 25.0% |
| **Input** | 6 | 48 | 12.5% |
| **Layout** | 6 | 19 | 31.6% |
| **Loader** | 6 | 29 | 20.7% |
| **Turbolev** | 6 | 11 | 54.5% |
| **WebAudio** | 6 | 32 | 18.8% |
| **Canvas** | 5 | 27 | 18.5% |
| **SVG** | 5 | 31 | 16.1% |
| **Inline** | 5 | 5 | 100% |

AI-attributed bug types for 2024+: **Use after free 206**, Type confusion 38,
Out of bounds access 20, Buffer overflow 16, Race 9, Incorrect authorization 9.
So AI reports are currently concentrated in **V8 + Blink layout/DOM/CSS/Media** and in
**UAF / type confusion** classes.

### 1.4 Most explored by external researcher count (2024+, n ≥ 10)

| Component | External (non-Google, named) | Of total | External share |
|---|---:|---:|---:|
| V8 | 254 | 370 | 69% |
| ANGLE | 83 | 305 | 27% |
| Media | 49 | 150 | 33% |
| Dawn | 44 | 106 | 42% |
| Extensions | 42 | 163 | 26% |
| WebRTC | 36 | 77 | 47% |
| DevTools | 33 | 151 | 22% |
| Skia | 31 | 158 | 20% |
| Downloads | 29 | 55 | 53% |
| Autofill | 28 | 85 | 33% |
| Navigation | 28 | 71 | 39% |
| GPU | 27 | 146 | 18% |
| DOM | 26 | 46 | 57% |
| FileSystem | 25 | 72 | 35% |
| CSS | 24 | 60 | 40% |

---

## 2. Least explored components

There are **1,158 distinct browser components** in the database. **880 have ≤3 CVEs
all-time** and **1,042 have ≤10** — the long tail is mostly new features, tightly scoped
sub-components, and disambiguated component names. The list below filters for entries
with real signal (High/Critical severity, disclosed bounty, or a recent sighting).

### 2.1 Low-volume components with bounty or High/Critical (all-time, n ≤ 6)

| Component | Findings (all-time) | Paid USD | Max | High/Crit | Bug types seen | Latest listing |
|---|---:|---:|---:|---:|---|---|
| **Memory Allocator** | 1 | $100,115 | $100,115 | 0 | Inappropriate implementation | 2024-06-11 |
| **ServiceWorker**\* | 52 | $43,000 | $43,000 | many | Use after free, Uninitialized resource, Missing authorization | 2026-12-15 |
| **Web Payments API** | 3 | $39,000 | $31,000 | 1 | UAF, Insufficient policy enforcement | 2023-03-07 |
| **AI** | 3 | $36,000 | $36,000 | 1 | UAF, Inappropriate implementation, Validation | 2026-07-29 |
| **Web Speech** | 1 | $36,000 | $36,000 | 1 | Out of bounds access | 2026-03-10 |
| **PowerVR** | 1 | $32,000 | $32,000 | 1 | Object lifecycle issue | 2026-03-03 |
| **V8 bindings** | 3 | $29,634 | $25,633 | 2 | UAF, Cross-origin bypass, Release assert | — |
| **Fenced Frames** | 4 | $28,000 | $17,000 | 1 | Inappropriate impl, Insufficient policy enforcement | 2026-06-02 |
| **Garbage Collection** | 3 | $27,500 | $10,000 | 3 | Use after free | 2023-11-14 |
| **libavif** | 3 | $21,000 | $7,000 | 3 | UAF, Out of bounds access | 2023-12-12 |
| **Reader Mode** | 4–5 | $20,000 | $20,000 | 3 | UAF, Heap buffer overflow, Insufficient data validation | 2026-06-02 |
| **WebAssembly** | 12 | $33,000 | $10,000 | several | Type confusion, Object corruption, Inappropriate impl, UAF | 2026-03-03 |

\* `ServiceWorker` as a separate component label appears once ($43,000 UAF, 2025-09-09),
but the canonical `Serviceworker`/`ServiceWorker` family has 52 CVEs — treat the family
as normal-sized, not tiny.

### 2.2 Tiny components with only Critical/High findings (all-time, n ≤ 3)

| Component | n | Max severity | Bug type(s) | Paid USD |
|---|---:|---|---|---:|
| Serviceworker (exact label) | 1 | Critical | Use after free | $43,000 |
| PowerVR | 1 | Critical | Object lifecycle issue | $32,000 |
| Cryptohome | 1 | Critical | Insufficient policy enforcement | $30,000 |
| Media Cache | 1 | Critical | Use after free | $10,500 |
| WebP | 1 | Critical | Heap buffer overflow | $10,000 |
| Writing Assistance | 1 | Critical | Use after free | $10,000 |
| QUIC Networking | 1 | Critical | Inappropriate implementation | $7,500 |
| Blink Layout | 2 | Critical | Type confusion, Use after free | $5,000 |
| Safe Browsing navigation | 1 | Critical | Use after free | $3,134 |
| audio device handling | 1 | Critical | Race condition | $3,134 |
| background fetch | 2 | Critical | Heap buffer overflow, Policy enforcement | $3,000 |
| Network Service | 2 | Critical | Use after free, Heap buffer overflow | $2,000 |
| ShapeDetection | 3 | Critical | UAF, Buffer overflow, Memory corruption | $0 |
| GPU command buffer | 2 | Critical | Memory corruption | $0 |
| Indexed DB | 2 | Critical | Memory corruption, Use after free | $0 |
| Gamepad | 2 | Critical | Use after free, Uninitialized use | $0 |
| Shared Tab Groups | 1 | Critical | Use after free | $0 |
| Disk Cache | 2 | Critical | Use after free | $0 |
| SSL socket handling | 1 | Critical | Memory corruption | $0 |

### 2.3 Low-volume 2024+ components with High/Critical or paid findings (n ≤ 6)

| Component | 2024+ n | Paid USD | High/Crit | Bug types |
|---|---:|---:|---:|---|
| Memory Allocator | 1 | $100,115 | 0 | Inappropriate implementation |
| Serviceworker (exact) | 1 | $43,000 | 1 | Use after free |
| AI | 3 | $36,000 | 1 | UAF, Inappropriate impl, Input validation |
| Web Speech | 1 | $36,000 | 1 | Out of bounds access |
| PowerVR | 1 | $32,000 | 1 | Object lifecycle issue |
| WebAssembly | 4 | $17,000 | 4 | Type confusion, Object corruption |
| Media Stream | 4 | $17,000 | 2 | Use after free, Inappropriate impl |
| Site Isolation | 6 | $15,000 | 2 | Inappropriate impl, Policy enforcement |
| Swiftshader | 2 | $14,000 | 1 | Out of bounds access, Use after free |
| Custom Tabs | 4 | $11,500 | 0 | Inappropriate impl, Input validation |
| Agents | 1 | $11,000 | 1 | Use after free |
| Media Router | 2 | $11,000 | 1 | UAF, Inappropriate implementation |
| Scheduling | 6 | $11,000 | 1 | UAF, Incorrect/Missing authorization |
| Sharing | 5 | $11,000 | 1 | UAF, Inappropriate impl, Information leak |
| PrivateAI | 1 | $11,000 | 0 | Use after free |
| WebMCP | 5 | $10,000 | 3 | UAF, Insufficient policy enforcement, Info leak |
| Scroll | 6 | $10,000 | 2 | Observable discrepancy, UAF, Side-channel |
| Writing Assistance | 1 | $10,000 | 1 | Use after free |
| libaom | 1 | $7,000 | 1 | Heap buffer overflow |
| Screen Capture | 1 | $6,000 | 1 | Use after free |
| Selection | 5 | $5,000 | 3 | Inappropriate impl, Incorrect auth, UAF |
| Turbofan | 2 | $10,000 | 2 | Type confusion |

**Caution on "least explored":** the component label is the free-text value printed after
`in` in the bulletin. A low count often means the same code was filed under a broader
name (e.g. `ServiceWorker` vs `Serviceworker`, `V8` vs `Turbofan`/`Turbolev`) or that
Google handled it internally without a bulletin-level component label. Use the low-volume
list as *hunting leads*, not as proof that nobody has ever audited the code.

---

## 3. Five targets — non-bounty view (code surface, diversity, AI gap)

These are chosen for **component variety and bug-class coverage**, not for the biggest
cheque. All five are actively receiving fixes in the current 6-month window and have
zero or near-zero AI-attributed findings.

### Target 1 — ANGLE
- **Why (non-bounty):** largest non-V8 attack surface in the dataset (341 all-time, 305
  since 2024), 72–74% High/Critical, still active at the latest release. Zero AI-credited
  findings. It sits at the untrusted-web-content → GPU boundary, which makes it a pure
  memory-safety target where reasoning about validation is directly useful.
- **Bug classes in the data (2024+):** Out of bounds access 84 · Use after free 48 ·
  Uninitialized resource 41 · Uninitialized use 26 · Integer overflow 20 · Buffer/heap
  overflow 35 · Insufficient validation of untrusted input 18.
- **What to look for:** GLES/EGL entry-point validation, shader translator and AST
  validators, state tracking for textures/renderbuffers/samplers, size/offset arithmetic
  (integer overflow → wrong allocation → OOB), object lifetime and cache invalidation
  (program/pipeline/resource caches), cross-context sharing.

### Target 2 — Dawn (WebGPU)
- **Why (non-bounty):** 107 all-time / 106 since 2024, 74% High/Critical, 42% external —
  one of the few GPU-stack components where outside researchers already get traction.
  Zero AI-attributed findings. Small enough to audit deeply.
- **Bug classes:** **Use after free 34** (dominant), Out of bounds access 18,
  Uninitialized use 12 + Uninitialized resource 11, Insufficient validation 9,
  Buffer overflow 5, Integer overflow 3.
- **What to look for:** WebGPU wire-client deserialization and validation, `ObjectBase`
  ref-counting/lifetime, device-lost and error-path cleanup, async work
  (`mapAsync`, queue submit, pipeline compilation) leaving dangling objects, command
  encoder / render pass / bind group state validation, WGSL/SPIR-V → backend translation.

### Target 3 — Skia
- **Why (non-bounty):** 228 all-time, 158 since 2024, 74% High/Critical, 44% external,
  very broad bug-class mix (parser, codec, arithmetic, lifetime, GPU backend). Only 4 AI
  findings. Great for a decoder/geometry audit that does not need a GPU.
- **Bug classes:** Out of bounds access 30 · Uninitialized resource 25 · Use after free 22
  · Integer overflow 17 · Uninitialized use 12 · Heap buffer overflow 10 · Buffer overflow
  8 · Insufficient validation 7.
- **What to look for:** image codecs (PNG/JPEG/WebP/AVIF) and incremental `SkCodec` decode
  paths, path/gradient/geometry arithmetic (width × height × bpp overflow before bounds
  check), SkSL/RuntimeEffect validation, uninitialized pixel buffers on truncated or
  odd-dimension inputs, Ganesh/Graphite resource lifetime.

### Target 4 — Extensions (logic/permission surface)
- **Why (non-bounty):** 205 all-time / 163 since 2024 — a large component where the bug
  mix is **not** just memory corruption. Zero AI findings. Completely different code
  surface from the GPU stack: permission checks, IPC, extension APIs, content-script
  isolation — the best place for an LLM-assisted audit of authorization logic.
- **Bug classes:** Use after free 27 · Incorrect authorization 27 · Inappropriate
  implementation 19 · Insufficient policy enforcement 17 · Insufficient validation 16 ·
  Missing authorization 13 · Race condition 10 · UI misrepresentation 4.
- **What to look for:** `chrome.*` API permission checks and host-permission enforcement,
  extension↔browser IPC validation, content-script / isolated-world boundaries,
  declarativeNetRequest rule matching, externally connectable / web-accessible resources,
  install/update and native-messaging trust boundaries.

### Target 5 — DevTools (protocol / front-end trust boundary)
- **Why (non-bounty):** 194 all-time / 151 since 2024, zero AI findings, and the lowest
  high-severity rate among the top 5 (15–16%) — meaning it rewards careful logic review
  rather than memory fuzzing. Independent codebase from the rendering/GPU stack.
- **Bug classes:** Insufficient validation of untrusted input 21 · Incorrect authorization
  21 · Inappropriate implementation 17 · Use after free 16 · Insufficient policy
  enforcement 16 · Missing authorization 14 · Race 7 · Insufficient data validation 6.
- **What to look for:** Chrome DevTools Protocol (CDP) domain/handler authorization
  (renderer→browser, target/session isolation), command-line API and `devtools://` front-end
  message validation, remote debugging and target-discovery exposure, file-system/
  workspace bindings, extension↔DevTools APIs.

### Alternatives from the tail (pick one if you want a smaller, less crowded surface)
- **Passwords** (91 all-time, 86 since 2024, 35% High/Crit, 0 AI): UAF 14, Inappropriate
  implementation 19, Policy 10, UI misrepresentation 9, Missing authorization 8,
  Information leak 6. Good for credential-UI / autofill-trust bugs.
- **WebGL** (80 all-time, 59 since 2024, **86% High/Critical**, only 2 AI): UAF 18,
  OOB 16, Buffer overflow 7 — concentrated memory-safety work.
- **WebAssembly** (12 all-time, 4 since 2024, all High): Type confusion, Object corruption
  — small but high-signal, and outside the V8 core that AI already covers.
- **Fenced Frames / Web Payments API / Web Speech / Reader Mode / Tint**: single-digit
  finding counts with High/Critical payouts — very small surfaces, good for a focused
  one-to-two-week audit, but higher variance.

---

## 4. Five targets — bounty view (payout-weighted)

Same data, ranked by disclosed money and maximum single payout rather than surface size.

| Rank | Component | Paid USD (all-time) | Paid USD (2024+) | Max payout | Why it ranks here |
|---:|---|---:|---:|---:|---|
| 1 | **V8** | $2,102,634 | $1,432,500 | $70,000 | Highest total and consistent $55k–$70k payouts; but **AI-dense (18% of 2024+ findings, 67 AI reports)** — most contested |
| 2 | **ANGLE** | $853,837 | $708,500 | **$250,000** | Highest single payouts: $250k validation, $97k OOB, $90k heap overflow; 0 AI |
| 3 | **Blink** | $528,174 | $56,000 | $43,000 | High external share (90%), 124 paid CVEs |
| 4 | **PDFium** | $316,674 | $72,500 | $50,000 | 90 paid CVEs, 88% external |
| 5 | **Media** | $243,000 | $28,000 | $10,000 | Broad, lots of paid CVEs; AI already present (7%) |
| 6 | **WebRTC** | $222,500 | $86,000 | $25,000 | 65% High/Crit, 68% external |
| 7 | **Skia** | $215,500 | $71,500 | $25,000 | $25k integer-overflow payout, 74% High/Crit |
| 8 | **Extensions** | $183,500 | $67,500 | $10,000 | Many small/medium payouts, logic bugs |
| 9 | **DevTools** | $168,000 | $63,000 | $20,000 | Steady mid-size payouts |
| 10 | **GPU** | $125,500 | $115,500 | $43,000 | High payout density per finding |
| 11 | **Dawn** | $122,000 | $115,000 | $15,000 | UAF payouts, 74% High/Crit |
| 12 | **Network** | $110,000 | $105,000 | $43,000 | — |
| 13 | **Navigation** | $108,500 | $62,500 | $36,000 | AI present (11%) |
| 14 | **Autofill** | $101,000 | $21,000 | $5,000 (all-time max $20k) | Many small payouts |
| 15 | **Omnibox** | $103,500 | $13,000 | $5,000 | 80% external |

**Bounty-view top five by payout potential and AI gap:**
1. **ANGLE** — highest ceiling ($250k), 0 AI, 72% High/Crit.
2. **Dawn** — UAF-heavy, $115k paid since 2024, 0 AI, 42% external success.
3. **Skia** — $25k max, 74% High/Crit, broad bug mix, only 4 AI.
4. **GPU** — $43k max, $115.5k paid since 2024, ~0 AI.
5. **Extensions** — smaller cheques ($10k max) but many paid CVEs and zero AI;
   better expected value for logic bugs than chasing V8.

**Deliberately not in the bounty top five:** **V8** — it is the biggest pool
($2.1M all-time, $1.43M since 2024) but 69% of its 2024+ findings are external and
18% are AI-credited; it is the most crowded target in the dataset.

---

## 5. The single combined top five (non-bounty diversity + bounty ceiling)

| Rank | Component | Non-bounty reason | Bounty reason | Primary bug classes to hunt |
|---:|---|---|---|---|
| 1 | **ANGLE** | 305 findings since 2024, 72% High/Crit, active at latest release, 0 AI | $708,500 since 2024, $250k max | OOB (84), UAF (48), Uninitialized (67), Integer overflow (20), Buffer overflow (35) |
| 2 | **Dawn** | 106 since 2024, 74% High/Crit, 42% external traction, 0 AI | $115k since 2024, $15k max | UAF (34), OOB (18), Uninitialized (23), Validation (9) |
| 3 | **Skia** | 158 since 2024, 74% High/Crit, broadest bug mix, only 4 AI | $71,500 since 2024, $25k max | OOB (30), Uninitialized (37), UAF (22), Integer overflow (17), Heap overflow (10) |
| 4 | **Extensions** | 163 since 2024, logic/permission surface, 0 AI | $67,500 since 2024, $10k max | Incorrect auth (27), UAF (27), Inappropriate impl (19), Policy (17), Validation (16), Missing auth (13) |
| 5 | **DevTools** | 151 since 2024, protocol/trust boundary, 0 AI | $63,000 since 2024, $20k max | Validation (21), Incorrect auth (21), Inappropriate impl (17), UAF (16), Policy (16), Missing auth (14) |

If you want a sixth pure-GPU slot instead of two logic surfaces, swap DevTools for
**GPU** (146 since 2024, $115.5k paid, $43k max, 1 AI, top classes Uninitialized
resource 41 / OOB 26 / UAF 22).

---

## 6. How to reproduce these numbers

```sql
-- Most explored (2024+): volume, severity, bounty, external and AI share
SELECT component,
       COUNT(*) AS n,
       SUM(severity IN ('Critical','High')) AS high_crit,
       SUM(reward_state = 'paid') AS paid,
       SUM(COALESCE(reward_usd,0)) AS usd,
       MAX(reward_usd) AS max_payout,
       SUM(finder IS NOT NULL AND finder != 'Google') AS external_named,
       SUM(lower(COALESCE(finder,'')||' '||COALESCE(finder_org,'')||' '||
           COALESCE(finder_note,'')||' '||COALESCE(reporter_raw,'')) LIKE '%anthropic%'
        OR lower(COALESCE(finder,'')||' '||COALESCE(finder_org,'')||' '||
           COALESCE(finder_note,'')||' '||COALESCE(reporter_raw,'')) LIKE '%openai%'
        OR lower(COALESCE(reporter_raw,'')) LIKE '%claude%'
        OR lower(COALESCE(reporter_raw,'')) LIKE '%xbow%') AS ai_n
FROM bugs
WHERE scope = 'browser' AND first_release_date >= '2024-01-01'
  AND component IS NOT NULL
GROUP BY component
ORDER BY n DESC;

-- Least explored with signal
SELECT component, COUNT(*) AS n, SUM(COALESCE(reward_usd,0)) AS usd,
       MAX(CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3
                         WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END) AS sev,
       GROUP_CONCAT(DISTINCT bug_type) AS types
FROM bugs
WHERE scope = 'browser' AND component IS NOT NULL
GROUP BY component
HAVING n <= 4 AND (usd > 0 OR sev >= 3)
ORDER BY usd DESC;

-- Bug-type mix for one component (e.g. ANGLE)
SELECT bug_type, COUNT(*) AS n, SUM(COALESCE(reward_usd,0)) AS usd
FROM bugs
WHERE scope = 'browser' AND component = 'ANGLE'
  AND first_release_date >= '2024-01-01'
GROUP BY bug_type
ORDER BY n DESC;
```

Raw data is in `site/data/chrome-releases.sqlite` (tables `bugs`, `appearances`,
`releases`) and `site/data/bugs.json`. Field definitions: `site/data/schema.json`.

---

## 7. Caveats

- **Component labels are free text** from the bulletin. Some names are inconsistent
  (`ServiceWorker` vs `Serviceworker`, `V8` vs `Turbofan`/`Turbolev`, `Blink` vs
  `Blink Layout`), so counts for a “component” depend on spelling. Low counts can mean
  “filed under a parent name”, not “never looked at”.
- **AI attribution is incomplete by nature.** Researchers often do not disclose tooling,
  and Chrome bulletins only print the reporter string. “0 AI” is a signal of where
  AI-credited reports are landing, not a guarantee the code was never analysed.
- **Bounty totals are disclosed amounts only.** `TBD` / `N/A` rewards are common, and
  internal finds carry no payout. Totals understate real research investment.
- **All-time vs 2024+:** old CVEs include many 2011–2016 components that no longer exist
  under those names; the 2024+ tables are the better guide for current code.
- **Finding count ≠ difficulty.** A small component with a $43k UAF is a real lead, but
  could also be a single lucky bug in code that is otherwise boring.
