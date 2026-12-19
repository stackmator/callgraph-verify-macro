# callgraph-verify-macro

[![crates.io](https://img.shields.io/crates/v/callgraph-verify-macro.svg)](https://crates.io/crates/callgraph-verify-macro)

⚠️ **Alpha** — 32-bit x86 PE and DOS4GW linear-executable (LE) targets, plus flat single-CS 16-bit DOS MZ modules up to 64 KiB, are supported. General segmented MZ, x86_64, ARM, and ARM64 are not handled.

Compile-time anti-hallucination call-graph verification for binary reverse-engineering rebuilds. The macro disassembles the target binary at build time and compares its call graph against your Rust function body — any invented call is a hard `compile_error!`.

## Crates

| Crate | Purpose |
|-------|---------|
| `callgraph-verify` | Core library + CLI: PE parsing, iced-x86 disassembly, call-graph analysis, skeleton emitter |
| `callgraph-verify-macro` | Proc-macro `#[origin(0xADDR)]` that runs the verifier at compile time |

## Architecture

- **Target binary**: 32-bit x86 PE or DOS4GW LE, or a flat single-CS 16-bit MZ module (max 64 KiB)
- **Host**: x86_64 (proc-macros always build for host; iced-x86 never enters the i686 target build)
- **Dependencies**: Pure Rust — `iced-x86` for decoding, a hand-rolled PE32/LE/MZ parser (no `goblin`), `syn`/`quote` for macro expansion

For supported MZ files, `#[origin(0xADDR)]` uses the DOS module-relative
offset (the 16-bit IP when entry `CS` is zero), not the raw file offset. The
parser subtracts the MZ header from file positions and decodes with 16-bit
operand/address defaults. It currently rejects nonzero entry `CS` and modules
larger than 64 KiB; it does not apply MZ segment relocations or model far
control transfers. Use it for single-CS near-code analysis, not as a general
segmented DOS loader.

## Quick Start

### 1. Environment setup

Create `.cargo/config.toml` in your rebuild workspace root:

```toml
[env]
TARGET_EXE = "C:/path/to/target.exe"
REBUILD_ROOT = "C:/path/to/rebuild/source"
```

Required environment (set in `.cargo/config.toml` `[env]`):

```toml
[env]
TARGET_EXE = "C:/path/to/target.exe"   # the binary to verify against
REBUILD_ROOT = "C:/path/to/rebuild"     # rebuild source root for the corpus scan
```

For a workspace with more than one binary and origin corpus, use a scoped
pair for each Cargo package. The package name is uppercased and hyphens become
underscores; when either scoped variable is present, the macro requires both
scoped values and will not mix them with the workspace defaults:

```toml
[env]
TARGET_EXE = "C:/path/to/FALL.EXE"
REBUILD_ROOT = "C:/path/to/fall_exe/src"
TARGET_EXE_DAGGER_EXE = "C:/path/to/DAGGER.EXE"
REBUILD_ROOT_DAGGER_EXE = "C:/path/to/dagger_exe/src"
```

The macro selects the scoped pair from Cargo's `CARGO_PKG_NAME` for the crate
currently being compiled. This prevents one crate's binary from being checked
against another crate's origin map.

For CI jobs that must reject an unconfigured gate, also set
`CALLGRAPH_VERIFY_REQUIRED=1`. With that setting, any `#[origin]` expansion
fails with E023 if either `TARGET_EXE` or `REBUILD_ROOT` is missing. Without
it, the attribute retains its passthrough behavior when `TARGET_EXE` is absent,
which is useful for downstream builds that intentionally do not run the gate.

For multi-binary workspaces that must never verify against another package's
image, also set `CALLGRAPH_VERIFY_SCOPED_REQUIRED=1`. In required mode this
disables workspace-default fallback: every package containing `#[origin]`
must provide its own complete scoped pair, or expansion fails with E023.

Strict checks (`DUP-ADDR`, `MISSING`, `ARG-SHAPE`, `HALLUCINATED-ADDR`, `CFG`)
are always on. Earlier versions had `STRICT_*=0` / `DUP_STRICT=0` escape
hatches — those are removed. AI agents were flipping them off to silence
build failures; the macro is a strict gate, not a configurable knob. If a
check is wrong, fix the check.

### Single-function discipline (CFG check)

The macro's CFG-fingerprint diff compares the binary's CFG *at the attributed
entry* against the *literal body* you wrote. It does NOT walk into callee
declarations — by design. Concretely:

- If the binary function at `0xA` has 4 back-edges (loop heads) and your Rust
  body has zero `while` / `loop` / `for`, the build fails:
  `CFG: binary has 4 loop back-edge(s) but the body has no loop — missing iteration?`
- This fires whether the loops were extracted into helper functions, inlined
  away, or simply forgotten.

**Rule: the binary function is one Rust function.** When the engine inlines
iteration logic into a single contiguous range (e.g. a 200-byte block with
nested loops and no `CALL` between them), the faithful Rust port is one
function with matching nested loops — even if it is 200+ lines. Extracting the
loops into separate helper functions is a *structural*
divergence from the binary: the binary never calls them, and the verifier
correctly refuses to accept the split.

If you genuinely must extract (e.g. for readability across multiple rebuild
functions sharing the helper), each extracted helper is itself a separate
port: tag it with its own `#[origin(<callee_addr>)]` and reproduce the
binary's loop structure inside it. The macro will then verify each piece
against its own byte range — the entry against the entry's loops, the helper
against the helper's loops. Neither side gets a free pass.

### 2. Annotate a rebuild function

```rust
use callgraph_verify_macro::origin;

#[origin(0x004028d0)]
pub unsafe fn SomeFunction(this: *mut Context, x: i32, y: i32) -> *mut Result {
    // body must only call what the binary at 0x004028d0 calls
    // any invented call → compile_error!
    ...
}
```

### 3. Explicit facts (optional)

 Pin field offsets, stack-frame offsets, globals, vtables, vcall slots, IAT slots:

```rust
#[origin(
    0x0070b780,
    fields = [0x4, 0x6, 0xbc],               // field offsets the binary reads/writes
    stack_offsets = [0x22, 0x11e],           // absolute BP/SP-relative displacement magnitudes
    globals = [0x00b12340, 0x00b12350],      // global addresses
    vtables = [0x00a7e38c],                  // vtable VAs
    vcall_slots = [0x14],                    // virtual call slot indices (byte offset = slot*4)
    ret_targets = [0x0070b900],              // target selected by PUSH [table+index]; RET
    iat = [0x00c00000],                      // IAT slot addresses
    arg_registers = ["eax", "edx"],          // custom register inputs in callee parameter order
    span = [0x22],                           // explicit code byte span from this VA
    unreferenced                            // waive ORIGIN-UNREFERENCED for boot anchors / gaps
)]
pub unsafe fn SomeFn(...) { ... }
```

`ret_targets` is for Watcom LE table dispatch lowered as `PUSH r/m`, register
MOV transfers, then `RET`. The disassembler requires that instruction shape,
and each declared target must
be executable. As with `indirect_targets`, values only widen HALLUCINATED
acceptance; they never become MISSING-call requirements.

Use `span = [N]` only when disassembly establishes that a function ends before
adjacent data or another routine. It bounds call, operand, argument-shape, CFG,
and polarity analysis to `[origin, origin + N)`; an instruction crossing the
declared end is rejected. The span is part of the origin evidence, not a way to
hide diagnostics.

For a separated, reachable interior block, declare its entry and exact byte
length together:

```rust
#[origin(0x00a77eb, span = [0x28d], blocks = [0x00a7fe6], block_spans = [0x5d])]
```

`blocks` and `block_spans` must have the same number of entries. Each block
must decode at its declared address and be reachable from the origin's
unbounded control-flow walk. The verifier analyzes each bounded block
independently and merges its calls, operands, and CFG facts without including
the bytes between the primary span and the block. Overlapping instructions are
rejected. Use this only when disassembly proves the block belongs to the same
function; it does not waive call or operand checks.

To keep a large block body in a separate Rust function, annotate that function
with `origin_block` and repeat its exact owner, address, and byte span:

```rust
use callgraph_verify_macro::origin_block;

#[origin_block(owner = 0x00a77eb, addr = 0x00a7fe6, span = 0x5d,
               stack_offsets = [0x22], globals = [0x00b12340])]
fn scene_graph_block(...) { ... }
```

The owner must be a real `#[origin]` in `REBUILD_ROOT`, and the `(addr, span)`
pair must match one of its `blocks` / `block_spans` declarations. The block is
not added to the unique-origin corpus. The owner analysis proves that the
declared block is reachable; the block attribute independently runs the usual
origin checks on its bounded body. The exclusive span end is an explicit
continuation handoff, and is accepted only within this separately checked
owner/block model. An undeclared, unreachable, or mismatched block fails with
E024.

`origin_block` accepts `fields`, `stack_offsets`, and `globals` to pin facts
used in that bounded block. `stack_offsets` are the absolute magnitudes of
signed BP/SP-relative displacements, kept separate from non-stack structure
field offsets.

Two real entry addresses that begin the same instruction body can share one
authored Rust implementation. Put `body_from = [0xFIRST]` on the second free
function's origin. The macro copies the first body's source at expansion time
and independently runs the normal checks against the second address.
`body_from` requires `REBUILD_ROOT`, must name a concrete originated free
function, and cannot chain through another `body_from` alias.

### 4. VTable declarations with compile-time slot verification

```rust
use callgraph_verify_macro::vtable_table;

vtable_table! {
    name = renderer_vt,
    va = 0x00A88EA4,
    slots = 98,
    default = crate::vtable::vtable_unimplemented;
    1  = renderer_get_rtti;
    21 = renderer_caps_flags;
    // ... each slot verified against engine vtable at 0x00A88EA4
}
```

Slot indices are decimal, `va` accepts hex. The macro generates
`pub fn name() -> *const [usize; N]` (fat pointer — keeps the slot
count) and checks every wired slot against the binary's vtable bytes
at build time. There is no `vcall_*` call helper in the crates: the
faithful call form is an indirect call through the declared table
(register dispatch, e.g. `CALL [reg+slot]`); pin the byte offset with
`vcall_slots = [...]` on the caller and never call a declared vtable
method directly (that is `VTABLE-DISPATCH`, fatal).

---

## CLI: `callgraph-verify` binary

The workspace includes a standalone binary for exploration and skeleton generation.

### View call graph (text)

```bash
cargo run --bin callgraph_verify -- C:/path/to/target.exe 0x0076a420
```

Output includes:
- Direct calls (with displacement and target VA)
- Tail calls / jumps
- Global address references
- Immediate address literals
- IAT calls

### Ground-truth disassembly (port from this)

```bash
cargo run --bin callgraph_verify -- C:/path/to/target.exe 0x0076a420 --asm
```

Raw iced-x86 dump of the verified bytes at the address. A raw zero-displacement
`CALL rel32` stays visible as `call $+5`; if an LE-08 fixup supplies its runtime
target, the instruction line appends that target. Use both the raw opcode and
annotation when porting; `--skeleton` below is a coarse structural hint only.

### Generate reference skeleton (NASM-flavored)

```bash
cargo run --bin callgraph_verify -- C:/path/to/target.exe 0x0076a420 --skeleton
```

Emits a `.asm`-style skeleton showing every instruction with offsets — useful for manual matching or feeding to a decompiler diff.

### Enumerate / measure the binary

```bash
cargo run --bin callgraph_verify -- C:/path/to/target.exe --list [--max N]
cargo run --bin callgraph_verify -- C:/path/to/target.exe --count
cargo run --bin callgraph_verify -- C:/path/to/target.exe --summary
```

`--list` prints one line per function (`extent/calls/tails/indir_calls/
indir_jumps`); `--count` prints the function total; `--summary` prints
totals (functions, code bytes, direct calls).

### Other flags

| Flag | Purpose |
|------|---------|
| `--skeleton` | Emit NASM-style reference skeleton |
| `--asm` | Raw-byte disassembly; annotates LE-08 runtime call targets |
| `--list [--max N]` | Enumerate functions with extent/call counts |
| `--count` | Print the function total |
| `--summary` | Print binary totals (functions, code bytes, calls) |
| `--declared 0xA,0xB --exact` | Verify an explicit call set for the address |

---

## How it works (macro)

On every `cargo check`/`cargo build`:

1. **Loads** `TARGET_EXE` and disassembles the function at the attributed address
2. **Scans** the rebuild source tree (`REBUILD_ROOT`) for `#[origin]` tags to build a `name → address` corpus (free fns, methods, declared vtables)
3. **Parses** the attributed function's body for:
   - Direct calls (`foo()`)
   - Method calls (`obj.bar()`)
   - Field accesses (`ptr.field`)
   - Hex literals (globals, vtables, RTTI, fn pointers)
4. **Diffs** body calls against binary calls (all checks always on —
   the old `STRICT_*=0` / `DUP_STRICT=0` escape hatches were removed):
    - `HALLUCINATED` — body calls something binary never does → **fatal**
    - `MISSING` — binary calls a corpus-known fn the body doesn't spell → **fatal**
      (calls to addresses with no `#[origin]` may be omitted with a `TODO`)
    - `VTABLE-DISPATCH` — direct call to a known vtable method → **fatal**
      (call indirectly through the declared table)
    - `ARG-SHAPE` — concrete arg-kind mismatch at a call site
    - `HALLUCINATED-ADDR` — body bakes an in-image address the binary never references
    - `CFG` — structural CFG divergence (coarse/tolerant)
    - `CALL-ORDER` — advisory when a branch-free binary body and branch-free Rust body call known origins in different execution order
    - `E021 POLARITY-NOTE` — includes a signedness warning when typed Rust integer parameters clearly disagree with the binary's signed/unsigned JCC class
    - `E023 VERIFICATION-REQUIRED` — strict-mode failure if a verification input is missing
    - `DUP-ADDR` — multiple Rust fns claim same binary address → **fatal**
    - `ORIGIN-UNREFERENCED` — advisory when no static reference is detected.
      Runtime-computed targets and external hooks may still reach the origin.
      Verify their producers independently. The legacy `unreferenced` flag
      suppresses this note; origins outside the image still fail.
    - `span = [N]` — bound the analyzed code to an evidence-backed exclusive
      byte end when data or a separate routine follows immediately

For real entry addresses that begin the same instruction body, the second
free-function origin may use `body_from = [0xSOURCE]`. The macro copies the
concrete source body's AST and runs all checks independently at the second
address. This does not waive call, CFG, operand, or reference checks.

---

## Requirements

- Rust 1.70+ (edition 2021)
- `TARGET_EXE` pointing to a valid 32-bit PE, DOS4GW LE, or supported flat MZ16 binary
- Rebuild source tree with `#[origin]` tags for corpus resolution

---

## License

MIT — see [LICENSE](./LICENSE). Alpha (`0.x`): 32-bit x86 PE and DOS4GW LE targets plus flat single-CS 16-bit MZ modules up to 64 KiB are supported; general segmented MZ, x86_64, ARM, and ARM64 are not handled.
