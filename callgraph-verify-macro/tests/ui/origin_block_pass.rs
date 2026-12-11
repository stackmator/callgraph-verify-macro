use callgraph_verify_macro::{origin, origin_block};

#[origin(
    0x401000,
    unreferenced,
    span = [4],
    blocks = [0x401005, 0x401006],
    block_spans = [1, 1]
)]
fn owner() {}

#[origin_block(owner = 0x401000, addr = 0x401005, span = 1)]
fn interior_handoff() {}

#[origin_block(owner = 0x401000, addr = 0x401006, span = 1)]
fn interior_return() {}

fn main() {}
