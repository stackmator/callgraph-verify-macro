use callgraph_verify::{analyze, Pe};

fn flat_mz(module: &[u8], entry: u16) -> Pe {
    let header_size = 0x40usize;
    let file_size = header_size + module.len();
    assert!(file_size < 512);
    let mut image = vec![0u8; file_size];
    image[0..2].copy_from_slice(b"MZ");
    image[2..4].copy_from_slice(&(file_size as u16).to_le_bytes());
    image[4..6].copy_from_slice(&1u16.to_le_bytes());
    image[8..10].copy_from_slice(&4u16.to_le_bytes());
    image[0x14..0x16].copy_from_slice(&entry.to_le_bytes());
    image[0x16..0x18].copy_from_slice(&0u16.to_le_bytes());
    image[header_size..].copy_from_slice(module);
    Pe::parse(image).expect("flat MZ fixture")
}

#[test]
fn external_mz_far_jump_is_not_collapsed_to_module_zero() {
    let mut module = vec![0x90; 0x40];
    module[0x10..0x15].copy_from_slice(&[0xea, 0xf0, 0xff, 0x00, 0xf0]);
    let pe = flat_mz(&module, 0x10);

    let graph = analyze(&pe, 0x10).expect("analyze far jump");
    assert!(
        graph.tail_calls.is_empty(),
        "external transfer: {:?}",
        graph.tail_calls
    );
    assert!(graph.direct_branch_targets.is_empty());
    assert!(!pe.referenced_addrs().contains(&0));
}

#[test]
fn same_cs_mz_far_jump_uses_module_offset() {
    let mut module = vec![0x90; 0x40];
    module[0x10..0x15].copy_from_slice(&[0xea, 0x20, 0x00, 0x00, 0x00]);
    module[0x20] = 0xc3;
    let pe = flat_mz(&module, 0x10);

    let graph = analyze(&pe, 0x10).expect("analyze same-CS far jump");
    assert!(graph.direct_branch_targets.contains(&0x20));
    assert!(pe.referenced_addrs().contains(&0x20));
}

#[test]
fn mz_loader_entry_is_referenced_without_an_incoming_call() {
    let mut module = vec![0x90; 0x40];
    module[0x20] = 0xc3;
    let pe = flat_mz(&module, 0x20);
    assert!(pe.referenced_addrs().contains(&0x20));
}
