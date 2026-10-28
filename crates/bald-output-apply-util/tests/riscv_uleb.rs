use bald_binary_write::write_uleb128_fixed;
use bald_output_apply_util::riscv::read_uleb128;

#[test]
fn fixed_width_relocation_preserves_padding_and_surrounding_bytes() {
    let mut bytes = [0xaa, 0x80, 0x80, 0x80, 0, 0xbb];
    let (value, len) = read_uleb128(&bytes, 1).unwrap();
    assert_eq!((value, len), (0, 4));
    write_uleb128_fixed(&mut bytes[1..1 + len], 129);
    assert_eq!(bytes, [0xaa, 0x81, 0x81, 0x80, 0, 0xbb]);
    assert_eq!(read_uleb128(&bytes, 1).unwrap(), (129, 4));
}

#[test]
fn malformed_relocation_values_return_errors() {
    for (bytes, offset, reason) in [
        (&[][..], 0, "truncated value"),
        (&[0][..], usize::MAX, "truncated value"),
        (&[0x80][..], 0, "truncated value"),
        (&[0x80; 10][..], 0, "value is too long"),
        (
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 2][..],
            0,
            "value overflows u64",
        ),
    ] {
        assert_eq!(
            read_uleb128(bytes, offset).unwrap_err().to_string(),
            format!("RISC-V ULEB128 relocation at {offset:#x}: {reason}")
        );
    }
}
