//! Wrap a serialized resource directory in a COFF input.
fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
/// Wraps a `.rsrc` payload in a one-section COFF object with ADDR32NB
/// relocations at `relocations` against the section symbol `$R000000`.
/// i386's also has cvtres's `@feat.00` of 0x11, SafeSEH-compatible.
pub fn wrap(
    resource: &[u8],
    relocations: &[usize],
    machine: u16,
    timestamp: u32,
) -> Option<Vec<u8>> {
    let i386 = machine == 0x14c;
    let reloc_table = 60usize.checked_add(resource.len())?;
    let symbols = reloc_table.checked_add(relocations.len() * 10)?;
    let strings = symbols + if i386 { 36 } else { 18 };
    let mut out = vec![0; strings.checked_add(4)?];
    put16(&mut out, 0, machine);
    put16(&mut out, 2, 1);
    put32(&mut out, 4, timestamp);
    put32(&mut out, 8, u32::try_from(symbols).ok()?);
    put32(&mut out, 12, if i386 { 2 } else { 1 });
    out[20..25].copy_from_slice(b".rsrc");
    put32(&mut out, 36, u32::try_from(resource.len()).ok()?);
    put32(&mut out, 40, 60);
    put32(&mut out, 44, u32::try_from(reloc_table).ok()?);
    put16(&mut out, 52, u16::try_from(relocations.len()).ok()?);
    put32(&mut out, 56, 0x4040_0040); // read-only initialized data, eight-byte alignment
    out[60..reloc_table].copy_from_slice(resource);
    for (i, &at) in relocations.iter().enumerate() {
        put32(&mut out, reloc_table + i * 10, u32::try_from(at).ok()?);
        put16(
            &mut out,
            reloc_table + i * 10 + 8,
            // ADDR32NB: ARM64's 2, AMD64's 3, i386's 7 (DIR32NB).
            match machine {
                0xaa64 => 2,
                0x14c => 7,
                _ => 3,
            },
        );
    }
    out[symbols..symbols + 8].copy_from_slice(b"$R000000");
    put16(&mut out, symbols + 12, 1);
    out[symbols + 16] = 3;
    if i386 {
        out[symbols + 18..symbols + 26].copy_from_slice(b"@feat.00");
        put32(&mut out, symbols + 26, 0x11);
        put16(&mut out, symbols + 30, 0xffff); // absolute
        out[symbols + 34] = 3;
    }
    put32(&mut out, strings, 4);
    Some(out)
}
