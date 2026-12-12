//! Recursive-descent function disassembly over real PE bytes (iced-x86).
//!
//! Given a function entry VA, we decode instructions and follow the function's
//! *intra-function* control flow (conditional branches + their fallthrough,
//! unconditional `JMP rel`) until every reachable path terminates at a `RET` /
//! interrupt / undecodable byte. Along the way we harvest, purely from the
//! decoded operands, every fact that lets us catch a rebuild hallucination:
//!
//!   * `direct_calls`  — targets of `CALL rel16/rel32` (the call graph proper)
//!   * `tail_calls`    — direct branch targets leaving the walked body
//!     (unconditional tail JMPs and out-of-span conditional branches)
//!   * `indirect_calls`/`indirect_jumps` — counts of register/memory dispatch
//!   * `vcall_slots`   — displacements of `CALL/JMP [reg+0xNN]` (vtable slots)
//!   * `iat_calls`     — absolute targets of `CALL [0x00a28xxx]` (IAT imports)
//!   * `field_offsets` — displacements of `[reg+0xNN]` accesses (struct fields),
//!     excluding ESP/EBP (those are stack locals/args)
//!   * `globals`       — absolute data addresses referenced as `[0x00bXXXXX]`
//!   * `imm_addrs`     — in-image immediates (`MOV [esi],0x00a7e38c` vtable VAs,
//!     function pointers, string-literal addresses)
//!
//! This is *structural* ground truth: no decompiler in the loop.

use crate::pe::Pe;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

type AnalyzeCacheKey = (u64, u64, bool, Vec<u64>, Option<u64>, Vec<u64>);
type AnalyzeCache = Mutex<HashMap<AnalyzeCacheKey, Arc<Result<CallGraph, String>>>>;

/// Upper bound on how far past the entry we follow control flow. Real-world
/// largest functions are a few KB; 64 KB stops a mis-decoded `JMP` from walking
/// the whole section.
pub(crate) const MAX_FN_SPAN: u64 = 0x10000;
/// `[reg+disp]` with disp below this is treated as a struct-field access; larger
/// displacements are almost certainly absolute addresses or noise.
const MAX_FIELD_OFFSET: u64 = 0x8000;

fn stack_reg(pe: &Pe) -> Register {
    if pe.bitness() == 16 {
        Register::SP
    } else {
        Register::ESP
    }
}
fn frame_reg(pe: &Pe) -> Register {
    if pe.bitness() == 16 {
        Register::BP
    } else {
        Register::EBP
    }
}
fn arg_reg(pe: &Pe, n: u8) -> Register {
    match (pe.bitness(), n) {
        (16, 0) => Register::CX,
        (16, _) => Register::DX,
        (_, 0) => Register::ECX,
        (_, _) => Register::EDX,
    }
}

fn has_memory_push_ret_dispatch(block: &[Instruction]) -> bool {
    if !block
        .last()
        .is_some_and(|last| last.flow_control() == FlowControl::Return)
    {
        return false;
    }
    for prior in block.iter().rev().skip(1) {
        if prior.mnemonic() == Mnemonic::Mov
            && prior.op0_kind() == OpKind::Register
            && prior.op1_kind() == OpKind::Register
            && prior.op0_register() != Register::ESP
        {
            continue;
        }
        return prior.mnemonic() == Mnemonic::Push && prior.op0_kind() == OpKind::Memory;
    }
    false
}

/// The recovered "kind" of a single call argument, harvested from the instruction that set it
/// up (a register load or a `PUSH`). Coarse on purpose — only the distinctions a faithful port
/// must preserve, and only those a short local scan can recover without false positives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgKind {
    /// An immediate constant (`PUSH 0x10`, `MOV ECX,0`, `XOR ECX,ECX`).
    Imm(u64),
    /// A struct-field load `[reg+disp]` off a non-stack base (`PUSH [ESI+0xc]`).
    Field(u64),
    /// An absolute in-image data reference `[0x00bXXXXX]` (a global).
    Global(u64),
    /// Address of a stack local (`LEA ECX,[EBP-8]` / `LEA EAX,[ESP+4]`) — an out-param / temp.
    LocalAddr,
    /// Anything not confidently classified (a register value, computed expression, prior result).
    Other,
}

/// One direct call site with the argument set-up recovered by a short backward scan of its basic
/// block. `ecx`/`edx` are the fastcall/thiscall register args (the receiver lands in `ecx`); `stack`
/// is the pushed args in source (left-to-right) order. `None`/empty means "not recovered in-block".
#[derive(Debug, Clone, Default)]
pub struct CallSite {
    /// Address of the decoded CALL instruction, used for deterministic
    /// straight-line call-order verification.
    pub ip: u64,
    pub target: u64,
    pub eax: Option<ArgKind>,
    pub ebx: Option<ArgKind>,
    pub ecx: Option<ArgKind>,
    pub edx: Option<ArgKind>,
    pub esi: Option<ArgKind>,
    pub edi: Option<ArgKind>,
    pub stack: Vec<ArgKind>,
}

#[derive(Debug, Default, Clone)]
pub struct CallGraph {
    pub entry: u64,
    /// Instruction addresses reached by this walk. Used to distinguish a
    /// tail edge into another known origin's body from a call to a missing
    /// function; `max_end` alone is too coarse around embedded data.
    pub instruction_ips: BTreeSet<u64>,
    /// Direct `CALL` targets → number of call sites hitting that target.
    pub direct_calls: BTreeMap<u64, u32>,
    /// Fall-through addresses of decoded direct CALL instructions. These are
    /// guest return addresses pushed by the instruction, not arbitrary body
    /// immediates; operand validation may accept them when a port models the
    /// architectural return address explicitly.
    pub call_continuations: BTreeSet<u64>,
    /// Fall-through addresses of decoded indirect CALL instructions. Like
    /// direct CALLs, these are architectural return addresses pushed by the
    /// instruction and may be spelled by a faithful indirect-call boundary.
    pub indirect_call_continuations: BTreeSet<u64>,
    /// Per-call-site recovered argument shapes (one entry per direct `CALL` instruction).
    pub call_sites: Vec<CallSite>,
    /// Direct `JMP`/`Jcc` targets that leave the walked body. Unconditional
    /// `JMP`s are tail calls; out-of-span conditional targets are external edges.
    pub tail_calls: BTreeSet<u64>,
    /// Destinations of decoded direct conditional/unconditional branches,
    /// including intra-function labels. Operand validation can accept these
    /// addresses when a port explicitly represents a guest control-flow PC.
    pub direct_branch_targets: BTreeSet<u64>,
    /// Destinations of decoded direct unconditional JMP instructions,
    /// regardless of whether the recursive walk treats them as local blocks.
    /// A known origin may be a shared entry inside a PE32 walk's broad span;
    /// this preserves that genuine control-transfer edge for call acceptance.
    pub unconditional_branch_targets: BTreeSet<u64>,
    pub indirect_calls: u32,
    pub indirect_jumps: u32,
    /// Count of a memory `PUSH`, register-to-register MOV transfers, then
    /// `RET`, the Watcom LE return-dispatch form used for table entries.
    pub ret_dispatches: u32,
    /// vtable slot displacements seen in `CALL/JMP [reg+0xNN]`.
    pub vcall_slots: BTreeSet<u64>,
    /// IAT import slot addresses seen in `CALL [0x00a28xxx]`.
    pub iat_calls: BTreeSet<u64>,
    /// Struct-field displacements off a non-stack base register.
    pub field_offsets: BTreeSet<u64>,
    /// Absolute magnitudes of BP/SP-relative displacements, including local
    /// stack slots addressed through LEA. This is separate from struct fields.
    pub stack_offsets: BTreeSet<u64>,
    /// Absolute data addresses referenced as memory operands (globals).
    pub globals: BTreeSet<u64>,
    /// In-image immediate values (vtable VAs, fn pointers, string addresses).
    pub imm_addrs: BTreeSet<u64>,
    /// Conditional-branch polarity (by condition class): signed (`JL/JLE/JG/JGE`),
    /// unsigned (`JB/JBE/JA/JAE`), equality (`JE/JNE`). Other conditions
    /// (`JP/JS/JO/...`) are not counted. Ground truth for the polarity gap:
    /// the gate checks CFG *structure* but never `==` vs `!=` or signed vs
    /// unsigned, so an inverted mirror passes. These counts let ports and
    /// tests pin which class the binary actually uses.
    pub signed_branches: u32,
    pub unsigned_branches: u32,
    pub equality_branches: u32,
    /// Highest instruction-end VA reached — the function's apparent extent.
    pub max_end: u64,
    pub decode_errors: u32,
    /// First few decode failures as `(ip, raw_bytes)`. Decoders hitting
    /// invalid opcodes is normal at padding/alignment/data boundaries, but a
    /// long run inside what is supposed to be a function usually means the
    /// entry VA is wrong, or the function crosses into embedded data. The
    /// hex bytes here are enough to tell which.
    pub decode_error_samples: Vec<(u64, Vec<u8>)>,
}

impl CallGraph {
    /// Merge a separately decoded, verifier-declared interior block into this
    /// function's evidence. The entry address remains the primary origin.
    pub(crate) fn merge_block(&mut self, other: CallGraph) {
        let mut seen_call_ips: BTreeSet<u64> = self.call_sites.iter().map(|site| site.ip).collect();
        let mut merged_sites = Vec::new();
        let mut merged_counts = BTreeMap::new();
        for site in &other.call_sites {
            if seen_call_ips.insert(site.ip) {
                *merged_counts.entry(site.target).or_insert(0u32) += 1;
                merged_sites.push(site.clone());
            }
        }
        for (target, count) in other.direct_calls {
            let recorded = other
                .call_sites
                .iter()
                .filter(|site| site.target == target)
                .count() as u32;
            let unrecorded = count.saturating_sub(recorded);
            *merged_counts.entry(target).or_insert(0) += unrecorded;
        }
        for (target, count) in merged_counts {
            *self.direct_calls.entry(target).or_insert(0) += count;
        }
        self.instruction_ips.extend(other.instruction_ips);
        self.call_continuations.extend(other.call_continuations);
        self.indirect_call_continuations
            .extend(other.indirect_call_continuations);
        self.call_sites.extend(merged_sites);
        self.tail_calls.extend(other.tail_calls);
        self.direct_branch_targets
            .extend(other.direct_branch_targets);
        self.unconditional_branch_targets
            .extend(other.unconditional_branch_targets);
        self.indirect_calls += other.indirect_calls;
        self.indirect_jumps += other.indirect_jumps;
        self.ret_dispatches += other.ret_dispatches;
        self.vcall_slots.extend(other.vcall_slots);
        self.iat_calls.extend(other.iat_calls);
        self.field_offsets.extend(other.field_offsets);
        self.stack_offsets.extend(other.stack_offsets);
        self.globals.extend(other.globals);
        self.imm_addrs.extend(other.imm_addrs);
        self.signed_branches += other.signed_branches;
        self.unsigned_branches += other.unsigned_branches;
        self.equality_branches += other.equality_branches;
        self.max_end = self.max_end.max(other.max_end);
        self.decode_errors += other.decode_errors;
        self.decode_error_samples.extend(other.decode_error_samples);
        self.decode_error_samples.truncate(8);
    }

    pub fn call_targets(&self) -> BTreeSet<u64> {
        self.direct_calls.keys().copied().collect()
    }

    /// Every in-image address this function references — call targets, tail-call
    /// JMPs, IAT slots, global data refs and baked immediates (vtable VAs / fn
    /// pointers / string addresses). Used to detect inlining: if callee C's whole
    /// footprint also appears in caller F's footprint, the binary pasted C's body
    /// into F, so a Rust call F→C is faithful (un-inlined), not hallucinated.
    pub fn footprint(&self) -> BTreeSet<u64> {
        let mut s: BTreeSet<u64> = self.direct_calls.keys().copied().collect();
        s.extend(&self.tail_calls);
        s.extend(&self.iat_calls);
        s.extend(&self.globals);
        s.extend(&self.imm_addrs);
        s
    }

    /// Addresses the operand gate may accept when a port spells grounded code
    /// or data facts, including reachable instruction PCs and call return PCs.
    pub fn operand_references(&self) -> BTreeSet<u64> {
        let mut s: BTreeSet<u64> = self.direct_calls.keys().copied().collect();
        s.extend(&self.direct_branch_targets);
        // A port may expose a current guest IP at an instruction boundary
        // reached by straight-line fallthrough (not only a branch or CALL
        // continuation). These are decoded code addresses in this function,
        // so accepting them is still grounded in the image.
        s.extend(&self.instruction_ips);
        s.extend(&self.call_continuations);
        s.extend(&self.indirect_call_continuations);
        s.extend(&self.tail_calls);
        s.extend(&self.iat_calls);
        s.extend(&self.globals);
        s.extend(&self.imm_addrs);
        s
    }
}

/// Harvest every memory/immediate operand fact from one decoded instruction.
fn scan_operands(pe: &Pe, instr: &Instruction, cg: &mut CallGraph) {
    for i in 0..instr.op_count() {
        match instr.op_kind(i) {
            OpKind::Memory => {
                let base = instr.memory_base();
                let index = instr.memory_index();
                let disp = instr.memory_displacement64();
                if base
                    == if pe.bitness() == 16 {
                        Register::BP
                    } else {
                        Register::EBP
                    }
                    || base
                        == if pe.bitness() == 16 {
                            Register::SP
                        } else {
                            Register::ESP
                        }
                {
                    let signed = if pe.bitness() == 16 {
                        (disp as u16 as i16) as i64
                    } else {
                        (disp as u32 as i32) as i64
                    };
                    cg.stack_offsets.insert(signed.unsigned_abs());
                }
                if base == Register::None && index == Register::None {
                    // absolute `[0x...]` — a global/static data reference,
                    // except LEA, which materializes the in-image address
                    // without dereferencing it. Keep that address in the
                    // immediate-address inventory so faithful LEA ports can
                    // spell it without misclassifying it as a global load.
                    if pe.section_of(disp).is_some() {
                        if instr.mnemonic() == Mnemonic::Lea {
                            cg.imm_addrs.insert(disp);
                        } else {
                            cg.globals.insert(disp);
                        }
                    }
                } else if pe.section_of(disp).is_some() {
                    // Indexed `[base + index*scale + disp]` (or `[reg+disp]`)
                    // off a large in-image displacement — a table base, not a
                    // struct field (e.g. `[eax*4+0x18F01]` in a real LE binary). Record it
                    // as a global so bodies may bake the true address without
                    // tripping HALLUCINATED-ADDR. Small offsets miss
                    // `section_of` and fall through to the field branch below.
                    // LEA address materialization belongs here because its
                    // result may be dereferenced by a later instruction.
                    cg.globals.insert(disp);
                } else if base != Register::None
                    && base != if pe.bitness() == 16 { Register::SP } else { Register::ESP }
                    && base != if pe.bitness() == 16 { Register::BP } else { Register::EBP }
                    && index == Register::None
                    && disp > 0
                    && disp < MAX_FIELD_OFFSET
                    // LEA computes an address (pointer math / &field), it doesn't
                    // dereference a struct field — skip it to avoid e.g. the
                    // `LEA EDX,[EAX+1]` of a strlen loop looking like field 0x1.
                    && instr.mnemonic() != Mnemonic::Lea
                {
                    // `[reg+0xNN]` off a non-stack base — a struct field access.
                    cg.field_offsets.insert(disp);
                }
            }
            OpKind::Immediate8
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate16
            | OpKind::Immediate32 => {
                let v = instr.immediate(i);
                // In-image immediate = a baked address (vtable VA, fn ptr, string).
                if pe.section_of(v).is_some() {
                    cg.imm_addrs.insert(v);
                }
            }
            _ => {}
        }
    }
}

/// Classify operand `i` of `instr` as an argument kind (immediate / field / global / other).
fn classify_operand(pe: &Pe, instr: &Instruction, i: u32) -> ArgKind {
    match instr.op_kind(i) {
        OpKind::Immediate8
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate16
        | OpKind::Immediate32 => ArgKind::Imm(instr.immediate(i)),
        OpKind::Memory => {
            let base = instr.memory_base();
            let index = instr.memory_index();
            let disp = instr.memory_displacement64();
            if base == Register::None && index == Register::None {
                if pe.section_of(disp).is_some() {
                    ArgKind::Global(disp)
                } else {
                    ArgKind::Other
                }
            } else if base
                != if pe.bitness() == 16 {
                    Register::SP
                } else {
                    Register::ESP
                }
                && base
                    != if pe.bitness() == 16 {
                        Register::BP
                    } else {
                        Register::EBP
                    }
                && base != Register::None
                && index == Register::None
                && disp > 0
                && disp < MAX_FIELD_OFFSET
            {
                ArgKind::Field(disp)
            } else {
                ArgKind::Other
            }
        }
        _ => ArgKind::Other,
    }
}

/// Classify the *source* of a register-setup instruction (`MOV reg,src` / `LEA reg,src` /
/// `XOR reg,reg`). Returns the arg kind the register holds going into the following `CALL`.
fn classify_reg_src(pe: &Pe, instr: &Instruction) -> ArgKind {
    match instr.mnemonic() {
        Mnemonic::Lea => {
            let base = instr.memory_base();
            if base == frame_reg(pe) || base == stack_reg(pe) {
                ArgKind::LocalAddr
            } else {
                ArgKind::Other // lea of a field address — not distinguished in v1
            }
        }
        Mnemonic::Xor => ArgKind::Imm(0), // only called when op0==op1 (zero idiom)
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx => classify_operand(pe, instr, 1),
        _ => ArgKind::Other,
    }
}

/// True if `instr` writes register `reg` as its destination (op0) via a recognized setup form.
fn writes_reg(instr: &Instruction, reg: Register) -> bool {
    if instr.op0_kind() != OpKind::Register || instr.op0_register() != reg {
        return false;
    }
    match instr.mnemonic() {
        Mnemonic::Mov | Mnemonic::Lea | Mnemonic::Movzx | Mnemonic::Movsx => true,
        // XOR reg,reg is the zero idiom only when both operands are the same register.
        Mnemonic::Xor => instr.op1_kind() == OpKind::Register && instr.op1_register() == reg,
        _ => false,
    }
}

/// Recover the argument shape of a `CALL` from the instructions preceding it in its basic block
/// (`buf` excludes the CALL itself). Scans backward: the first `PUSH`es encountered are the
/// left-to-right stack args (cdecl/stdcall push right-to-left, so backward order = source order),
/// and the first writes to each general-purpose register are retained for explicit custom ABI
/// metadata as well as the standard ECX/EDX heuristic.
pub(crate) fn recover_call_site(pe: &Pe, buf: &[Instruction], target: u64) -> CallSite {
    let mut cs = CallSite {
        target,
        ..Default::default()
    };
    for instr in buf.iter().rev().take(64) {
        // Stop at a prologue / frame boundary: an explicit ESP adjust (`sub esp,N`) or any
        // FS-relative access (SEH frame set-up). Argument pushes never precede these, so this
        // keeps callee-saved / SEH-cookie pushes out of the recovered argument list.
        if is_frame_boundary(pe, instr) {
            break;
        }
        if instr.mnemonic() == Mnemonic::Push {
            cs.stack.push(classify_operand(pe, instr, 0));
        } else if cs.eax.is_none() && writes_reg(instr, Register::EAX) {
            cs.eax = Some(classify_reg_src(pe, instr));
        } else if cs.ebx.is_none() && writes_reg(instr, Register::EBX) {
            cs.ebx = Some(classify_reg_src(pe, instr));
        } else if cs.ecx.is_none() && writes_reg(instr, arg_reg(pe, 0)) {
            cs.ecx = Some(classify_reg_src(pe, instr));
        } else if cs.edx.is_none() && writes_reg(instr, arg_reg(pe, 1)) {
            cs.edx = Some(classify_reg_src(pe, instr));
        } else if cs.esi.is_none() && writes_reg(instr, Register::ESI) {
            cs.esi = Some(classify_reg_src(pe, instr));
        } else if cs.edi.is_none() && writes_reg(instr, Register::EDI) {
            cs.edi = Some(classify_reg_src(pe, instr));
        }
    }
    cs
}

/// A prologue / stack-frame boundary that argument set-up never precedes: an `ADD/SUB ESP,imm`
/// or any instruction touching FS-relative memory (the SEH frame).
fn is_frame_boundary(pe: &Pe, instr: &Instruction) -> bool {
    if matches!(instr.mnemonic(), Mnemonic::Add | Mnemonic::Sub)
        && instr.op0_kind() == OpKind::Register
        && instr.op0_register() == stack_reg(pe)
    {
        return true;
    }
    (0..instr.op_count())
        .any(|i| instr.op_kind(i) == OpKind::Memory && instr.memory_segment() == Register::FS)
}

/// If `addr` is a one-instruction thunk (`JMP target`), return `target`. Callers often invoke a
/// function through such a thunk (a tail-jump stub, or `/OPT:ICF`-folded forwarder), so the byte
/// call edge points at the thunk, not the real callee — following it one level lets the call-graph
/// check see the true target.
pub fn resolve_thunk(pe: &Pe, addr: u64) -> Option<u64> {
    let bytes = pe.read(addr, 16)?;
    let mut dec = Decoder::with_ip(pe.bitness(), bytes, addr, DecoderOptions::NONE);
    if !dec.can_decode() {
        return None;
    }
    let instr = dec.decode();
    if instr.flow_control() == FlowControl::UnconditionalBranch {
        return direct_branch_target(pe, &instr);
    }
    None
}

/// Does `instr` *read* `reg` (as a source register or a memory base/index)? Excludes the
/// destination register operand (op0) so a pure write like `MOV ECX,EAX` doesn't count as a read.
fn reads_reg(instr: &Instruction, reg: Register) -> bool {
    for i in 0..instr.op_count() {
        match instr.op_kind(i) {
            OpKind::Memory => {
                if instr.memory_base() == reg || instr.memory_index() == reg {
                    return true;
                }
            }
            OpKind::Register if i > 0 && instr.op_register(i) == reg => {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Heuristically determine whether the function at `addr` takes register parameters in ECX / EDX
/// (i.e. is thiscall/fastcall). Scans the entry block for a READ of the register before any write:
/// thiscall reads ECX (the `this`), fastcall also reads EDX, cdecl/stdcall read neither. Used to
/// align a caller's recovered register args to the callee's actual parameters (so a stray EDX in a
/// caller is not mistaken for an argument to a thiscall callee). Conservative: under-detection just
/// means a position is skipped, never a false mismatch.
pub fn reg_params(pe: &Pe, addr: u64) -> (bool, bool) {
    let Some(bytes) = pe.read(addr, 32 * 32) else {
        return (false, false);
    };
    let mut dec = Decoder::with_ip(pe.bitness(), bytes, addr, DecoderOptions::NONE);
    let mut instr = Instruction::default();
    let (r0, r1) = (arg_reg(pe, 0), arg_reg(pe, 1));
    let (mut ecx_written, mut edx_written) = (false, false);
    let (mut ecx_param, mut edx_param) = (false, false);
    let mut n = 0;
    while dec.can_decode() && n < 24 {
        dec.decode_out(&mut instr);
        if instr.is_invalid() {
            break;
        }
        if !ecx_written && reads_reg(&instr, r0) {
            ecx_param = true;
        }
        if !edx_written && reads_reg(&instr, r1) {
            edx_param = true;
        }
        if instr.op0_kind() == OpKind::Register {
            match instr.op0_register() {
                r if r == r0 => ecx_written = true,
                r if r == r1 => edx_written = true,
                _ => {}
            }
        }
        // A leaf that immediately forwards its incoming registers to another call is still
        // thiscall/fastcall even though iced-x86 cannot represent the implicit register use on
        // the CALL itself. Preserve untouched ECX/EDX on the first instruction so constructors
        // such as BSScissorTriShape (which forwards both registers to its base ctor) align stack
        // arguments correctly. Later calls retain the caller-saved rule below.
        if n == 0
            && matches!(instr.flow_control(), FlowControl::Call)
            && direct_call_target(pe, &instr).is_some_and(|target| target != instr.next_ip())
        {
            if !ecx_written {
                ecx_param = true;
            }
            if !edx_written {
                edx_param = true;
            }
        }
        // Per the x86 cdecl/fastcall/thiscall conventions, ECX and EDX are caller-saved:
        // any CALL in the entry block clobbers them, so a later READ of ECX/EDX is not
        // evidence that the callee takes that register as a parameter. Mark them written
        // across the CALL — without this, a stray `MOV EAX, [ECX]` after a prior CALL
        // would falsely set `ecx_param = true` and pollute ARG-SHAPE diffs.
        if matches!(instr.flow_control(), FlowControl::Call) {
            ecx_written = true;
            edx_written = true;
        }
        if !matches!(instr.flow_control(), FlowControl::Next | FlowControl::Call) {
            break;
        }
        n += 1;
    }
    (ecx_param, edx_param)
}

/// Walk the function at `entry` and return its facts, sourced purely from bytes.
pub fn analyze(pe: &Pe, entry: u64) -> Result<CallGraph, String> {
    analyze_opt(pe, entry, true)
}

/// [`analyze`] with explicit known-origin boundaries.
pub fn analyze_with_origins(
    pe: &Pe,
    entry: u64,
    known_origins: &BTreeSet<u64>,
) -> Result<CallGraph, String> {
    analyze_opt_with_origins(pe, entry, true, known_origins)
}

/// [`analyze_with_origins`] constrained to an evidence-backed byte span from
/// the entry. The span excludes adjacent data or other routines from the CFG.
pub fn analyze_with_origins_and_span(
    pe: &Pe,
    entry: u64,
    known_origins: &BTreeSet<u64>,
    span: u64,
) -> Result<CallGraph, String> {
    analyze_opt_with_origins_and_span(pe, entry, true, known_origins, Some(span))
}

/// Resolve one direct CALL's loaded target, including LE08 self-relative
/// fixups that are zero placeholders in the on-disk instruction bytes.
pub fn direct_call_target(pe: &Pe, instr: &Instruction) -> Option<u64> {
    if instr.flow_control() != FlowControl::Call {
        return None;
    }
    if matches!(instr.op0_kind(), OpKind::FarBranch16 | OpKind::FarBranch32) {
        return mz_far_branch_target(pe, instr);
    }
    let target = instr.near_branch_target();
    if target == instr.next_ip() {
        pe.fixup_rel32_target(instr.ip() + 1)
    } else if target != 0 {
        Some(target)
    } else {
        None
    }
}

/// Return the module-relative destination of a direct branch that can be
/// represented in this flat image model. MZ16 far transfers to selector zero
/// are link-time same-CS targets; other selectors are external segmented
/// transfers and must not collapse to the zero returned by `near_branch_target`.
pub fn direct_branch_target(pe: &Pe, instr: &Instruction) -> Option<u64> {
    if matches!(instr.op0_kind(), OpKind::FarBranch16 | OpKind::FarBranch32) {
        return mz_far_branch_target(pe, instr);
    }
    Some(instr.near_branch_target())
}

fn mz_far_branch_target(pe: &Pe, instr: &Instruction) -> Option<u64> {
    if !pe.is_mz() || instr.op0_kind() != OpKind::FarBranch16 {
        return None;
    }
    (instr.far_branch_selector() == 0).then_some(instr.far_branch16() as u64)
}

/// A call to a `POP reg; RET` thunk consumes its own CALL continuation as
/// data, then returns to the caller of that CALL. Bytes at the continuation
/// are inline payload, not reachable fall-through instructions.
pub fn is_call_pop_return_thunk(pe: &Pe, target: u64) -> bool {
    if !pe.is_executable_va(target) {
        return false;
    }
    let Some(bytes) = pe.read(target, 16) else {
        return false;
    };
    let mut decoder = Decoder::with_ip(pe.bitness(), bytes, target, DecoderOptions::NONE);
    let mut pop = Instruction::default();
    decoder.decode_out(&mut pop);
    if pop.is_invalid()
        || pop.mnemonic() != Mnemonic::Pop
        || pop.op_count() != 1
        || pop.op0_kind() != OpKind::Register
        || pop.op0_register() == stack_reg(pe)
    {
        return false;
    }
    let mut ret = Instruction::default();
    decoder.decode_out(&mut ret);
    !ret.is_invalid()
        && ret.mnemonic() == Mnemonic::Ret
        && ret.flow_control() == FlowControl::Return
}

/// [`analyze`] with control over LE jump-table translation. With
/// `translate_le = false` a table's pre-fixup base/entries are read raw
/// (the pre-0.1.8 behaviour: LE arms are invisible). The gate uses both:
/// the `false` set drives `MISSING` (no new demands), the `true` set drives
/// acceptance (spelling an arm is faithful).
pub fn analyze_opt(pe: &Pe, entry: u64, translate_le: bool) -> Result<CallGraph, String> {
    analyze_opt_with_origins(pe, entry, translate_le, &BTreeSet::new())
}

/// [`analyze_opt`] while treating known origin entries reached by direct
/// branches as function boundaries. This keeps a tail jump to a nearby
/// translated function from merging that function's body into its caller.
pub fn analyze_opt_with_origins(
    pe: &Pe,
    entry: u64,
    translate_le: bool,
    known_origins: &BTreeSet<u64>,
) -> Result<CallGraph, String> {
    analyze_opt_with_origins_and_span(pe, entry, translate_le, known_origins, None)
}

/// [`analyze_opt_with_origins`] with an optional maximum byte span grounded
/// in an explicit code/data boundary. `Some(0)` and spans larger than the
/// normal analysis limit are rejected instead of silently changing the walk.
pub fn analyze_opt_with_origins_and_span(
    pe: &Pe,
    entry: u64,
    translate_le: bool,
    known_origins: &BTreeSet<u64>,
    span: Option<u64>,
) -> Result<CallGraph, String> {
    analyze_opt_with_origins_and_span_handoffs(
        pe,
        entry,
        translate_le,
        known_origins,
        span,
        &BTreeSet::new(),
    )
}

fn analyze_opt_with_origins_and_span_handoffs(
    pe: &Pe,
    entry: u64,
    translate_le: bool,
    known_origins: &BTreeSet<u64>,
    span: Option<u64>,
    allowed_span_handoffs: &BTreeSet<u64>,
) -> Result<CallGraph, String> {
    if span.is_some_and(|n| n == 0 || n > MAX_FN_SPAN) {
        return Err(format!(
            "invalid explicit function span {span:?}; expected 1..={MAX_FN_SPAN:#x} bytes"
        ));
    }
    // The macro asks for the same entry through several checks (call diff,
    // operand facts, tail-call expansion, and inlining detection). Keep the
    // decoded result per loaded image and mode so those consumers share the
    // expensive recursive-descent walk. Pe IDs are assigned at parse time,
    // so same-layout binaries with different bytes cannot alias.
    static CACHE: OnceLock<AnalyzeCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let origins_key: Vec<u64> = known_origins.iter().copied().collect();
    let handoffs_key: Vec<u64> = allowed_span_handoffs.iter().copied().collect();
    let key = (
        pe.id(),
        entry,
        translate_le,
        origins_key,
        span,
        handoffs_key,
    );
    if let Some(cached) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .cloned()
    {
        return (*cached).clone();
    }

    let result = analyze_uncached(
        pe,
        entry,
        translate_le,
        known_origins,
        span,
        allowed_span_handoffs,
    );
    let mut entries = cache.lock().unwrap_or_else(|e| e.into_inner());
    // This is a process-local build cache, not a general purpose disassembly
    // database. Bound it for long-lived library users that analyze many
    // unrelated images/functions.
    if entries.len() >= 8192 {
        entries.clear();
    }
    entries.insert(key, Arc::new(result.clone()));
    result
}

/// Analyze an origin's declared contiguous span together with explicitly
/// reachable interior block entries with exact byte spans. Each block is
/// decoded independently and merged into the origin's call/operand evidence
/// without widening the primary span across unrelated instructions.
pub fn analyze_opt_with_origins_and_blocks(
    pe: &Pe,
    entry: u64,
    translate_le: bool,
    known_origins: &BTreeSet<u64>,
    span: Option<u64>,
    blocks: &[(u64, u64)],
) -> Result<CallGraph, String> {
    let declared_block_starts: BTreeSet<u64> = blocks.iter().map(|(addr, _)| *addr).collect();
    let mut block_handoffs = declared_block_starts.clone();
    block_handoffs.insert(entry);
    for &(block, block_span) in blocks {
        let Some(end) = block.checked_add(block_span) else {
            return Err(format!(
                "interior block range overflows at {block:#010x} span {block_span:#x}"
            ));
        };
        block_handoffs.insert(end);
    }
    let mut combined = analyze_opt_with_origins_and_span_handoffs(
        pe,
        entry,
        translate_le,
        known_origins,
        span,
        &declared_block_starts,
    )?;
    if blocks.is_empty() {
        return Ok(combined);
    }

    let reachable =
        analyze_opt_with_origins_and_span(pe, entry, translate_le, known_origins, None)?;
    let mut seen = BTreeSet::new();
    for &(block, block_span) in blocks {
        if block_span == 0 || block_span > MAX_FN_SPAN {
            return Err(format!(
                "invalid interior block span {block_span:#x} at {block:#010x}"
            ));
        }
        if !seen.insert(block) {
            return Err(format!("duplicate declared interior block {block:#010x}"));
        }
        if !reachable.instruction_ips.contains(&block)
            && !reachable.direct_branch_targets.contains(&block)
        {
            return Err(format!(
                "declared interior block {block:#010x} is not reachable from origin {entry:#010x}"
            ));
        }
        if combined.instruction_ips.contains(&block) {
            return Err(format!(
                "declared interior block {block:#010x} is already covered by origin {entry:#010x}'s primary span"
            ));
        }
        let block_graph = analyze_opt_with_origins_and_span_handoffs(
            pe,
            block,
            translate_le,
            known_origins,
            Some(block_span),
            &block_handoffs,
        )?;
        if !block_graph.instruction_ips.contains(&block) {
            return Err(format!(
                "declared interior block {block:#010x} does not decode as an instruction"
            ));
        }
        if block_graph
            .instruction_ips
            .iter()
            .any(|ip| combined.instruction_ips.contains(ip))
        {
            return Err(format!(
                "declared interior block {block:#010x} overlaps instructions already covered by origin {entry:#010x}"
            ));
        }
        combined.merge_block(block_graph);
    }
    Ok(combined)
}

fn analyze_uncached(
    pe: &Pe,
    entry: u64,
    translate_le: bool,
    known_origins: &BTreeSet<u64>,
    span: Option<u64>,
    allowed_span_handoffs: &BTreeSet<u64>,
) -> Result<CallGraph, String> {
    if !pe.is_executable_va(entry) {
        return Err(format!(
            "{entry:#010x} is not inside any mapped image section\n{}",
            pe.describe_sections(entry)
        ));
    }
    let mut cg = CallGraph {
        entry,
        ..Default::default()
    };
    let lo = entry;
    let hi = entry.saturating_add(span.unwrap_or(MAX_FN_SPAN));

    let mut work = vec![entry];
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    // Per-branch-target seed: when we encounter `Jcc target` / `JMP target` /
    // indirect-jump case, the args set up before the branch (PUSHes, MOV-to-ECX,
    // etc.) also apply to the target block's first CALL — the predecessor and
    // target share the same register/stack state at the branch instruction. The
    // outer loop resets `block_buf` when it pops a new `start`, so without this
    // seed map the target's calls would be processed with an empty `block_buf`
    // and `recover_call_site` would undercount arguments. (BUG #8 fix.)
    //
    // Multiple predecessors may push the same target — `entry().or_insert_with`
    // keeps the FIRST push, since the args are equivalent along either path up
    // to the branch instruction itself (the differing branches only affect the
    // value of flags, which `recover_call_site` doesn't read).
    let mut branch_seed: std::collections::HashMap<u64, Vec<Instruction>> =
        std::collections::HashMap::new();

    while let Some(start) = work.pop() {
        if start < lo || start >= hi {
            continue;
        }
        if !seen.insert(start) {
            continue;
        }
        let Some(bytes) = pe.read(start, 32 * 64) else {
            continue;
        };
        let mut dec = Decoder::with_ip(pe.bitness(), bytes, start, DecoderOptions::NONE);
        let mut instr = Instruction::default();
        // Straight-line instruction buffer for the current block, used to recover the argument
        // set-up preceding each CALL. Reset at block boundaries (branches) and after each call.
        // For non-entry `start`s, seed from the predecessor branch (see `branch_seed`).
        let mut block_buf: Vec<Instruction> = branch_seed.remove(&start).unwrap_or_default();

        loop {
            if !dec.can_decode() {
                break;
            }
            let ip = dec.ip();
            if ip >= hi {
                // An explicit span is a caller-supplied function boundary,
                // not permission to silently truncate a reachable
                // fallthrough path. A valid terminal instruction (RET,
                // INT 21h/AH=4Ch, or an out-of-span branch) exits the block
                // before this point. Reaching `hi` by sequential decode
                // means the evidence-backed span clipped live code.
                // A span may end exactly at another corpus-known origin.
                // In that case the boundary is an intentional handoff to a
                // separately modeled entry/continuation, not evidence that
                // this origin's reachable body was clipped. The caller's
                // call/branch checks still validate the transfer itself.
                if span.is_some()
                    && ip == hi
                    && !known_origins.contains(&hi)
                    && !allowed_span_handoffs.contains(&hi)
                {
                    return Err(format!(
                        "reachable fallthrough at {ip:#010x} reaches explicit function-span end"
                    ));
                }
                break;
            }
            if ip != start && seen.contains(&ip) {
                break; // block already covered by another path
            }
            if ip > start {
                seen.insert(ip);
            }
            dec.decode_out(&mut instr);
            if instr.is_invalid() {
                cg.decode_errors += 1;
                // Keep up to 5 samples so the user can tell at a glance
                // whether the failures are padding (single 0x00/0xCC/0x90),
                // an aligned jump table (4 distinct bytes), or something
                // structural (random bytes that decode to nothing — entry
                // VA is probably wrong).
                if cg.decode_error_samples.len() < 5 {
                    let bytes = pe.read(ip, 8).unwrap_or(&[]).to_vec();
                    cg.decode_error_samples.push((ip, bytes));
                }
                break;
            }
            if instr.next_ip() > hi {
                return Err(format!(
                    "instruction at {ip:#010x} crosses explicit function-span end {hi:#010x}"
                ));
            }
            cg.instruction_ips.insert(ip);
            cg.max_end = cg.max_end.max(instr.next_ip());
            scan_operands(pe, &instr, &mut cg);
            block_buf.push(instr);

            match instr.flow_control() {
                FlowControl::Call => {
                    // Every decoded near CALL pushes next_ip, even when a
                    // call-next/get-PC pattern has no recoverable callee.
                    cg.call_continuations.insert(instr.next_ip());
                    // `call $+5` (rel32 == 0, target == next_ip) is either a
                    // genuine get-PC/fall-through or a load-time relocation
                    // site (LE 08 self-relative fixup) whose on-disk field is
                    // a zero placeholder. Prefer the fixup's runtime target
                    // (operand sits at ip+1 for `E8 rel32`).
                    let dest = direct_call_target(pe, &instr);
                    if let Some(target) = dest {
                        *cg.direct_calls.entry(target).or_insert(0) += 1;
                        let prior = &block_buf[..block_buf.len() - 1]; // exclude the CALL itself
                        let mut cs = recover_call_site(pe, prior, target);
                        cs.ip = ip;
                        cg.call_sites.push(cs);
                    }
                    block_buf.clear(); // args after a call start fresh
                    if dest.is_some_and(|target| is_call_pop_return_thunk(pe, target)) {
                        // The callee POP consumes this CALL's return address,
                        // then RET returns to this function's caller. The
                        // apparent fall-through is inline payload, not code.
                        break;
                    }
                }
                FlowControl::IndirectCall => {
                    cg.indirect_calls += 1;
                    cg.indirect_call_continuations.insert(instr.next_ip());
                    record_indirect_target(&instr, pe, &mut cg);
                    block_buf.clear(); // an indirect call's args must not leak into the next call
                }
                FlowControl::ConditionalBranch => {
                    // Polarity ground truth (one count per branch instruction;
                    // each ip is visited once via `seen`, so no double-count).
                    match instr.mnemonic() {
                        Mnemonic::Jl | Mnemonic::Jle | Mnemonic::Jg | Mnemonic::Jge => {
                            cg.signed_branches += 1;
                        }
                        Mnemonic::Jb | Mnemonic::Jbe | Mnemonic::Ja | Mnemonic::Jae => {
                            cg.unsigned_branches += 1;
                        }
                        Mnemonic::Je | Mnemonic::Jne => {
                            cg.equality_branches += 1;
                        }
                        _ => {}
                    }
                    let Some(t) = direct_branch_target(pe, &instr) else {
                        break;
                    };
                    cg.direct_branch_targets.insert(t);
                    if (lo..hi).contains(&t) {
                        branch_seed.entry(t).or_insert_with(|| block_buf.clone());
                        work.push(t);
                    } else if let Some(internal) = internal_jump_trampoline(pe, t, lo, hi) {
                        // Some functions place a shared cleanup label just
                        // before their apparent entry, then branch back to
                        // it from the body (e.g. a null-input early return).
                        // If that label is only a JMP into this function's
                        // own span, follow the destination as intra-function
                        // control flow instead of reporting a missing callee.
                        branch_seed
                            .entry(internal)
                            .or_insert_with(|| block_buf.clone());
                        work.push(internal);
                    } else {
                        cg.tail_calls.insert(t);
                    }
                    // Don't clear `block_buf` here: the args set up before the
                    // conditional apply to BOTH the taken and the fallthrough
                    // paths (they share register/stack state at the branch).
                    // Clearing would make the fallthrough's first CALL recover
                    // an empty argument set. The buffer is reset by the next
                    // CALL we encounter (Call/IndirectCall arms above clear
                    // post-call) or by an explicit boundary.
                }
                FlowControl::UnconditionalBranch => {
                    let Some(t) = direct_branch_target(pe, &instr) else {
                        break;
                    };
                    cg.direct_branch_targets.insert(t);
                    cg.unconditional_branch_targets.insert(t);
                    if t != entry && !seen.contains(&t) && known_origins.contains(&t) {
                        cg.tail_calls.insert(t);
                    } else if (lo..hi).contains(&t) {
                        // Single-JMP entry stub: a function whose entire
                        // entry block is one unconditional JMP (sibling-call
                        // `JMP tail_target`, ICF forwarder, `jmp` over no
                        // bytes) transfers control elsewhere instead of
                        // containing its own body. Following it would merge
                        // the callee's body (and globals) into the caller,
                        // hiding the tail edge the gate checks. Scoped to
                        // exactly one instruction so a `JMP` that skips an
                        // inline jump table after a prologue (multi-instr
                        // entry block) keeps the follow behavior below.
                        if ip == lo && block_buf.len() == 1 {
                            cg.tail_calls.insert(t);
                        } else {
                            branch_seed.entry(t).or_insert_with(|| block_buf.clone());
                            work.push(t);
                        }
                    } else {
                        cg.tail_calls.insert(t);
                    }
                    break;
                }
                FlowControl::IndirectBranch => {
                    cg.indirect_jumps += 1;
                    record_indirect_target(&instr, pe, &mut cg);
                    let mut cases: Vec<u64> = Vec::new();
                    // Indirect-jump target recovery, by operand shape:
                    // * SIB-indexed `[base+idx*s+TABLE]` (MSVC-style): the
                    //   existing follow_jump_table read below. Unchanged.
                    // * Unindexed `[reg+TABLE]` with NO base register, i.e.
                    //   an absolute `[disp]` (IAT thunks, import jumps):
                    //   NEVER followed. The disp names data, not code, and
                    //   the fallthrough past a non-returning jump is dead
                    //   code -- decoding it attributes neighboring
                    //   functions' calls here (verified: 9KB/20-call blowup
                    //   on a real PE at 0x006ff480, whose IAT tail-jmps sit
                    //   after cmp/jcc).
                    // * Unindexed `[reg+TABLE]` WITH a base register: Watcom
                    //   switch lowering (`shl reg,2` then `jmp [reg+TABLE]`,
                    //   e.g. an LE binary at 0x602c0). The table entries are
                    //   pre-fixup bytes on LE, so the read below yields
                    //   nothing; instead continue decoding at the fallthrough
                    //   address -- the case bodies tile the bytes right after
                    //   the dispatch (verified: 602c0's five hidden 7d6ae
                    //   calls, previously mis-reported as HALLUCINATED).
                    //   Gated on switch evidence (a compare/test plus a
                    //   conditional branch in this block) so vtable tail-jumps
                    //   like `jmp [ecx+0x44]` keep today's behavior.
                    let has_index = instr.memory_index() != Register::None;
                    // The base must be produced locally (e.g. the scaled
                    // index): an incoming register like a vtable `this`
                    // is never a switch table.
                    let mut base_written = false;
                    if instr.memory_base() != Register::None {
                        // CMP/TEST only write flags, not their operands --
                        // without this carve-out the evidence check itself
                        // (`cmp reg,...`) would trivially satisfy "written".
                        for b in block_buf.iter() {
                            match b.mnemonic() {
                                Mnemonic::Cmp | Mnemonic::Test => continue,
                                _ => {}
                            }
                            if b.op0_kind() == OpKind::Register
                                && b.op0_register() == instr.memory_base()
                            {
                                base_written = true;
                                break;
                            }
                        }
                    }
                    let unindexed_switch =
                        !has_index && base_written && is_switch_dispatch(&block_buf);
                    follow_jump_table(
                        &instr,
                        pe,
                        lo,
                        hi,
                        unindexed_switch,
                        translate_le,
                        &mut cases,
                    );
                    // GCC -O0 switch lowering keeps the scale in a separate
                    // `shl`, adds the table base as an immediate, loads the
                    // entry, then jumps through a register:
                    //   shl $2,%eax; add $TABLE,%eax; mov (%eax),%eax; jmp *%eax
                    // The JMP itself has no memory operand, so the readers
                    // above see nothing (MinGW `c_callgraph_od` classify:
                    // 1 indirect jump, 0 cases, 0 calls). Recover the table
                    // base from the `add` and read it like any other table,
                    // gated on the same switch evidence so a vtable
                    // `mov eax,[ecx+slot]; jmp eax` (no bound check, `this`
                    // never `add`ed with an in-image base) stays untouched.
                    if cases.is_empty()
                        && instr.op_count() > 0
                        && instr.op_kind(0) == OpKind::Register
                        && is_switch_dispatch(&block_buf)
                    {
                        if let Some(mut table) =
                            register_table_base(&block_buf, pe, instr.op_register(0))
                        {
                            // LE bases are pre-fixup too; translate only when
                            // the raw base is not already a valid section VA.
                            if translate_le && table != 0 && pe.section_of(table).is_none() {
                                if let Some(post) = pe.fixup_post_image(table) {
                                    if pe.section_of(post).is_some() {
                                        table = post;
                                    }
                                }
                            }
                            read_table_entries(pe, table, lo, hi, translate_le, None, &mut cases);
                        }
                    }
                    for c in &cases {
                        branch_seed.entry(*c).or_insert_with(|| block_buf.clone());
                        work.push(*c);
                    }
                    if unindexed_switch {
                        let ft = instr.next_ip();
                        if (lo..hi).contains(&ft) {
                            branch_seed.entry(ft).or_insert_with(|| block_buf.clone());
                            work.push(ft);
                        }
                    }
                    break;
                }
                FlowControl::Return => {
                    if has_memory_push_ret_dispatch(&block_buf) {
                        cg.ret_dispatches += 1;
                    }
                    break;
                }
                FlowControl::Exception => break,
                // Most `int n` instructions are returning DOS/DPMI API calls,
                // so keep decoding at next_ip(). DOS INT 21h/AH=4Ch terminates
                // the process, though; following that fallthrough would merge
                // the next adjacent function into this one.
                FlowControl::Interrupt => {
                    let dos_terminate = instr.op_count() == 1
                        && instr.op0_kind() == OpKind::Immediate8
                        && instr.immediate8() == 0x21
                        && block_buf
                            .get(block_buf.len().saturating_sub(2))
                            .is_some_and(|prior| {
                                prior.mnemonic() == Mnemonic::Mov
                                    && prior.op0_kind() == OpKind::Register
                                    && prior.op0_register() == Register::AX
                                    && prior.op1_kind() == OpKind::Immediate16
                                    && prior.immediate16() & 0xff00 == 0x4c00
                            });
                    if dos_terminate {
                        break;
                    }
                }
                FlowControl::Next | FlowControl::XbeginXabortXend => {}
            }
        }
    }
    Ok(cg)
}

#[cfg(test)]
mod ret_dispatch_tests {
    use super::*;

    fn decode(bytes: &[u8]) -> Vec<Instruction> {
        let mut decoder = Decoder::with_ip(32, bytes, 0x1000, DecoderOptions::NONE);
        let mut result = Vec::new();
        while decoder.can_decode() {
            let instruction = decoder.decode();
            assert!(!instruction.is_invalid());
            result.push(instruction);
        }
        result
    }

    #[test]
    fn recognizes_memory_push_then_register_moves_then_ret() {
        let block = decode(&[
            0xff, 0x34, 0x85, 0x40, 0xaf, 0x00, 0x00, // push [eax*4+0xaf40]
            0x8b, 0xc2, // mov eax,edx
            0x8b, 0xd3, // mov edx,ebx
            0x8b, 0xd9, // mov ebx,ecx
            0xc3, // ret
        ]);
        assert!(has_memory_push_ret_dispatch(&block));
    }

    #[test]
    fn rejects_stack_adjustment_between_push_and_ret() {
        let block = decode(&[
            0xff, 0x34, 0x85, 0x40, 0xaf, 0x00, 0x00, // push [eax*4+0xaf40]
            0x83, 0xc4, 0x04, // add esp,4
            0xc3, // ret
        ]);
        assert!(!has_memory_push_ret_dispatch(&block));
    }
}

/// Resolve a one-instruction JMP label just outside the walked origin when it
/// immediately jumps back into that origin's span. Such labels are commonly
/// shared epilogues placed before an entry point, not tail callees.
fn internal_jump_trampoline(pe: &Pe, target: u64, lo: u64, hi: u64) -> Option<u64> {
    let bytes = pe.read(target, 15)?;
    let mut decoder = Decoder::with_ip(pe.bitness(), bytes, target, DecoderOptions::NONE);
    let instr = decoder.decode();
    if instr.is_invalid() || instr.flow_control() != FlowControl::UnconditionalBranch {
        return None;
    }
    let dest = instr.near_branch_target();
    (lo..hi).contains(&dest).then_some(dest)
}

/// Recognize a standalone shared cleanup block. A true tail target can point
/// backward to an epilogue emitted next to another function; that block only
/// restores the current frame and returns, so it is not a missing callee.
pub(crate) fn is_epilogue_block(pe: &Pe, target: u64) -> bool {
    let Some(bytes) = pe.read(target, 64) else {
        return false;
    };
    let mut decoder = Decoder::with_ip(pe.bitness(), bytes, target, DecoderOptions::NONE);
    let mut instr = Instruction::default();
    let mut saw_stack_restore = false;
    let mut popped = 0u8;
    for _ in 0..10 {
        if !decoder.can_decode() {
            return false;
        }
        decoder.decode_out(&mut instr);
        if instr.is_invalid() {
            return false;
        }
        match instr.mnemonic() {
            Mnemonic::Lea
                if instr.op0_kind() == OpKind::Register
                    && instr.op0_register() == stack_reg(pe)
                    && instr.op1_kind() == OpKind::Memory
                    && instr.memory_base() == frame_reg(pe)
                    && instr.memory_index() == Register::None =>
            {
                saw_stack_restore = true;
            }
            Mnemonic::Mov
                if instr.op0_kind() == OpKind::Register
                    && instr.op0_register() == stack_reg(pe)
                    && instr.op1_kind() == OpKind::Register
                    && instr.op1_register() == frame_reg(pe) =>
            {
                saw_stack_restore = true;
            }
            Mnemonic::Pop if instr.op0_kind() == OpKind::Register => {
                popped = popped.saturating_add(1);
            }
            Mnemonic::Ret | Mnemonic::Retf => return saw_stack_restore && popped > 0,
            _ => return false,
        }
    }
    false
}

/// Addresses a tail-call target references (its globals, baked immediates,
/// and IAT slots), unioned over every `JMP`-out edge of `cg`.
///
/// A tail-call `JMP G` transfers control to G, so G's data references execute
/// as part of THIS function. The call-graph diff (`diff_body_calls`) already
/// counts a tail target's *callees* as acceptable spellings; this is the
/// address-side mirror for the HALLUCINATED-ADDR check: a port that
/// duplicates a shared tail body (e.g. a predicate tail-jumped into from two
/// origins) bakes the tail's addresses faithfully. Only ever ADDS acceptance
/// — a target that fails to analyze is skipped, never an error.
pub fn tail_referenced(pe: &Pe, cg: &CallGraph) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for t in &cg.tail_calls {
        if let Ok(tcg) = analyze(pe, *t) {
            out.extend(&tcg.globals);
            out.extend(&tcg.imm_addrs);
            out.extend(&tcg.iat_calls);
        }
    }
    out
}

/// Follow a switch jump table: `JMP dword ptr [idx*4 + TABLE_VA]`.
/// For PE, `TABLE_VA` (the operand displacement, an in-image .rdata address)
/// holds an array of u32 case addresses. A DOS4GW LE `CS:` operand instead
/// uses an offset from the containing code object's base, and its entries are
/// offsets from that same base. We read entries until one falls outside the
/// function `[lo, hi)` span -- switch cases always point back into the function,
/// so that's a reliable terminator. Recovers the case bodies (and their `CALL`s)
/// that a plain recursive descent, unable to follow an indirect jump, would miss.
///
/// `allow_unindexed` covers Watcom-style lowering where the scale lives in a
/// separate `shl` and the dispatch is a plain `[reg+TABLE]` with no SIB index
/// (e.g. an LE binary at `0x602c0`: `jmp dword ptr cs:[eax+0x502D8]`). Only set it
/// when the block already looks like a switch (see `is_switch_dispatch`):
/// without that evidence a vtable tail-jump would read arbitrary words as
/// "cases". LE CS-relative tables use the first executable section's VA as
/// the loaded code-object base; non-CS LE tables keep absolute-fixup handling.
pub(crate) fn follow_jump_table(
    instr: &Instruction,
    pe: &Pe,
    lo: u64,
    hi: u64,
    allow_unindexed: bool,
    translate_le: bool,
    work: &mut Vec<u64>,
) {
    for i in 0..instr.op_count() {
        if instr.op_kind(i) != OpKind::Memory {
            continue;
        }
        let mut disp = instr.memory_displacement64();
        let cs_relative_base = if pe.is_le() && instr.memory_segment() == Register::CS {
            pe.section_of(instr.ip())
                .map(|section| u64::from(section.virtual_address))
        } else {
            None
        };
        if let Some(base) = cs_relative_base {
            disp = base.saturating_add(disp);
        }
        // LE stores the table base pre-fixup (e.g. `jmp [ecx*4+0x549A9]`);
        // translate it to the runtime VA before the section check and the
        // page-map read. A LE absolute operand is always a link-time value, so
        // a fixup-site displacement is translated whenever its post image is a
        // valid section VA (a `0` terminator/offset is excluded). PE has no
        // fixup tables, so `fixup_post_image` is None and this is a no-op.
        if cs_relative_base.is_none() && translate_le && disp != 0 {
            if let Some(post) = pe.fixup_post_image(disp) {
                if pe.section_of(post).is_some() {
                    disp = post;
                }
            }
        }
        if instr.memory_index() == Register::None && !allow_unindexed {
            return;
        }
        if pe.section_of(disp).is_none() {
            return;
        }
        read_table_entries(pe, disp, lo, hi, translate_le, cs_relative_base, work);
        return;
    }
}

/// Read a u32 VA jump table at `table_va`, pushing entries while they point
/// back into the function `[lo, hi)` (the terminator shared by every table
/// shape: switch cases always target the function's own bodies).
fn read_table_entries(
    pe: &Pe,
    table_va: u64,
    lo: u64,
    hi: u64,
    translate_le: bool,
    relative_base: Option<u64>,
    work: &mut Vec<u64>,
) {
    let mut k = 0u64;
    while k < 1024 {
        let Some(b) = pe.read(table_va + k * 4, 4) else {
            break;
        };
        if b.len() < 4 {
            break;
        }
        let raw = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
        if raw == 0 {
            break; // zero terminator (and pre=0 fixup sites are not cases)
        }
        // LE table entries are pre-fixup case addresses; translate each to
        // its runtime VA *only* when the raw value is out of the function
        // span and the post image is inside it. In-span entries (PE, or
        // already-post values) pass through unchanged.
        let mut target = relative_base.map_or(raw, |base| base.saturating_add(raw));
        if relative_base.is_none() && translate_le && !(lo..hi).contains(&target) {
            if let Some(post) = pe.fixup_post_image(raw) {
                if (lo..hi).contains(&post) {
                    target = post;
                }
            }
        }
        if !(lo..hi).contains(&target) {
            break; // first entry outside the function ends the table
        }
        work.push(target);
        k += 1;
    }
}

/// Table base for a register-indirect switch dispatch (`jmp *%reg`).
/// Finds the entry load `mov %reg,[%base]` nearest the jump, then the
/// `add %base,$TABLE` / `lea %base,[...]` / `mov %base,$TABLE` that
/// established it with an in-image table address. Returns `None` when the
/// jump register comes straight from memory with no locally-built table
/// (e.g. a vtable `mov %eax,[%ecx+slot]; jmp *%eax`, whose `%ecx` is an
/// incoming `this` never `add`ed with an in-image base).
fn register_table_base(block: &[Instruction], pe: &Pe, jump_reg: Register) -> Option<u64> {
    // Nearest load into the jump register: `mov %reg,[%base]`.
    let mut load_base: Option<Register> = None;
    for b in block.iter().rev() {
        if matches!(
            b.mnemonic(),
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx
        ) && b.op0_kind() == OpKind::Register
            && b.op0_register() == jump_reg
            && b.op1_kind() == OpKind::Memory
        {
            load_base = Some(b.memory_base());
            break;
        }
    }
    let base = load_base?;
    // The table address built into the base register further up.
    for b in block.iter().rev() {
        match b.mnemonic() {
            Mnemonic::Add => {
                if b.op0_kind() == OpKind::Register && b.op0_register() == base {
                    for i in 0..b.op_count() {
                        if matches!(
                            b.op_kind(i),
                            OpKind::Immediate8
                                | OpKind::Immediate8to16
                                | OpKind::Immediate8to32
                                | OpKind::Immediate16
                                | OpKind::Immediate32
                        ) && pe.section_of(b.immediate(i)).is_some()
                        {
                            return Some(b.immediate(i));
                        }
                    }
                }
            }
            Mnemonic::Lea => {
                if b.op0_kind() == OpKind::Register
                    && b.op0_register() == base
                    && b.op1_kind() == OpKind::Memory
                    && pe.section_of(b.memory_displacement64()).is_some()
                {
                    return Some(b.memory_displacement64());
                }
            }
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx
                if b.op0_kind() == OpKind::Register && b.op0_register() == base =>
            {
                for i in 0..b.op_count() {
                    if matches!(
                        b.op_kind(i),
                        OpKind::Immediate8
                            | OpKind::Immediate8to16
                            | OpKind::Immediate8to32
                            | OpKind::Immediate16
                            | OpKind::Immediate32
                    ) && pe.section_of(b.immediate(i)).is_some()
                    {
                        return Some(b.immediate(i));
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Switch-dispatch evidence: a compare/test plus a conditional branch in
/// the current straight-line block (e.g. `cmp edx,6; ja default` ahead of
/// `jmp [reg+TABLE]`). Used to license fallthrough decoding past an
/// indirect jump only where a switch table is plausible, so vtable
/// tail-jumps (no bound check) never gain fallthrough coverage.
fn is_switch_dispatch(block: &[Instruction]) -> bool {
    let mut has_cmp = false;
    let mut has_jcc = false;
    for i in block {
        match i.mnemonic() {
            Mnemonic::Cmp | Mnemonic::Test => has_cmp = true,
            _ => {}
        }
        if matches!(i.flow_control(), FlowControl::ConditionalBranch) {
            has_jcc = true;
        }
    }
    has_cmp && has_jcc
}

/// Classify an indirect `CALL`/`JMP [...]` target: `[reg+disp]` is a vtable slot
/// (record the displacement); `[abs]` in the IAT range is an import (record addr).
fn record_indirect_target(instr: &Instruction, pe: &Pe, cg: &mut CallGraph) {
    // The branch target operand is the (single) memory operand, if any.
    for i in 0..instr.op_count() {
        if instr.op_kind(i) == OpKind::Memory {
            let base = instr.memory_base();
            let disp = instr.memory_displacement64();
            if base == Register::None && instr.memory_index() == Register::None {
                if pe.section_of(disp).is_some() {
                    cg.iat_calls.insert(disp); // CALL [0x00a28xxx]
                }
            } else if base != Register::None && disp < MAX_FIELD_OFFSET {
                cg.vcall_slots.insert(disp); // CALL [reg+slot]
            }
            return;
        }
    }
}
