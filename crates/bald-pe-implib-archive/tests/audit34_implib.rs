//! Round-34 audit (IMPLIB) of the COFF import-library container against
//! the archives LLD 23's lld-link `/implib` and llvm-lib `/def:` write.

/// The `(name, size field, body)` of each member, walking the headers.
fn members(archive: &[u8]) -> Vec<(String, usize, &[u8])> {
    assert!(archive.starts_with(b"!<arch>\n"));
    let mut out = Vec::new();
    let mut at = 8;
    while at < archive.len() {
        let header = &archive[at..at + 60];
        let name = String::from_utf8_lossy(&header[..16]).trim_end().to_owned();
        let size: usize = std::str::from_utf8(&header[48..58]).unwrap().trim().parse().unwrap();
        out.push((name, size, &archive[at + 60..at + 60 + size]));
        at += 60 + size + (size & 1);
    }
    out
}

/// Severity: wrong-output (archive bytes differ from LLD's; low).
/// Reference: LLVM's archive writer (`computeSymbolTableSize` /
/// `writeSymbolTable` and the string-table member in ArchiveWriter.cpp)
/// pads the `/` linker members to an even size with NUL bytes *inside*
/// the recorded member size, and the `//` long-name member with `\n`
/// inside its size, so every special member's size field is even. GNU
/// BFD (x86_64-w64-mingw32-ld --out-implib) also writes an even `/` size
/// with a trailing NUL. Repro: `printf 'EXPORTS\n f2\n d1 DATA\n' >
/// x.def; lld-link /dll /noentry a.obj /def:x.def /out:abcdefghijkl.dll`
/// -> LLD 23: first `/` size 224 ending `\0`, `//` = `abcdefghijkl.dll\0\n`
/// (size 18); bald: `/` size 223 and `//` size 17, each followed by an
/// outside `\n` pad. Offending code: `write_named` in
/// crates/bald-pe-implib-archive/src/lib.rs (`first_size`/`second_size`
/// and the `//` body exclude the pad that `push_padding` adds after them).
#[test]
fn a34_implib_03_special_members_include_their_padding_like_llvm() {
    // One member and one 4-byte symbol: the first linker member is
    // 4 + 4 + 5 = 13 bytes before padding, the second 4 + 4 + 4 + 2 + 5 = 19.
    let dll = b"abcdefghijkl.dll";
    let archive = bald_pe_implib_archive::write(dll, &[vec![0; 4]], &[(b"sym1".to_vec(), 0)]).unwrap();
    let members = members(&archive);
    let (first, second, long) = (&members[0], &members[1], &members[2]);
    assert_eq!(first.0, "/");
    assert_eq!(second.0, "/");
    assert_eq!(long.0, "//");
    assert_eq!((first.1, first.2.last()), (14, Some(&0)), "first linker member size/pad");
    assert_eq!((second.1, second.2.last()), (20, Some(&0)), "second linker member size/pad");
    assert_eq!(long.2, b"abcdefghijkl.dll\0\n", "long-name member keeps its `\\n` pad inside its size");
}
