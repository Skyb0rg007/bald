mod base_reference;

use bald_pe_write_reloc::build_reloc;

fn compare(sites: &[(u64, u16)]) {
    assert_eq!(
        build_reloc(sites).map_err(|e| e.to_string()),
        base_reference::build_reloc(sites).map_err(|e| e.to_string())
    );
}

#[test]
fn pages_padding_duplicates_and_input_order_preserve_exact_bytes() {
    let mut seed = 0x12345678u64;
    for case in 0..400 {
        let mut sites = Vec::new();
        for _ in 0..case * 7 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let rva = match case % 4 {
                0 => (seed >> 32) % 64,
                1 => (seed >> 32) % 4096,
                2 => ((seed >> 32) % 4096) * 4096,
                _ => u64::from((seed >> 32) as u32),
            };
            sites.push((rva, (seed & 15) as u16));
        }
        compare(&sites);
    }
    compare(&[(0xffff_ffff, 10), (0, 3), (4095, 0), (4096, 15)]);
    compare(&[(0x1234, 3), (0x1234, 10), (0x1234, 0)]);
}

#[test]
fn invalid_rvas_and_kinds_keep_the_first_error() {
    for sites in [
        vec![(0x1000, 16)],
        vec![(u64::MAX, 10)],
        vec![(u64::MAX, 16)],
        vec![(1 << 32, 10), (0x1000, 16)],
        vec![(1 << 32, 16), (0x1000, 10)],
        vec![(0x1000, 17), (0x1000, 16)],
    ] {
        compare(&sites);
    }
}
