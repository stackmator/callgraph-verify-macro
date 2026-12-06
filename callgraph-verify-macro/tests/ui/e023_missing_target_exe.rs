use callgraph_verify_macro::origin;

#[origin(0x00401000)]
fn unverified_build_must_fail() {}

fn main() {}
