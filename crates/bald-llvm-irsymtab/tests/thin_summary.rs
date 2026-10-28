use bald_llvm_irsymtab::bitstream::is_thin;
use bald_test_support_bitcode::Writer;

#[test]
fn summary_probe_distinguishes_thin_and_full_blocks_and_checks_lengths() {
    for summary in [20, 24] {
        let mut module = Writer::default();
        module.bits(1, 3);
        module.vbr(summary, 8);
        module.vbr(3, 4);
        module.align();
        module.bits(1, 32);
        module.bits(0, 32);
        module.end();
        let mut file = Writer::bitcode();
        file.block(8, &[0; 4]);
        file.block(8, &module.bytes);
        assert_eq!(is_thin(&file.bytes).unwrap(), summary == 20);
        for end in 0..file.bytes.len() {
            let _ = is_thin(&file.bytes[..end]);
        }
    }
}
