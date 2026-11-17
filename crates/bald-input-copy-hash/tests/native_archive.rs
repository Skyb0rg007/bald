#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use bald_input_copy_hash::{Digest, Plans};
use bald_input_fingerprint::{archive, probe_hash};
use bald_macho_copy_shape::body;

// A minimal ARM64 MH_OBJECT: one relocation-free data body, symbol and name.
fn object(size: usize) -> Vec<u8> {
    let mut data = vec![0; 208 + size + 48];
    for (at, word) in [
        (0, 0xfeed_facfu32),
        (4, 0x0100_000c),
        (12, 1),
        (16, 2),
        (20, 176),
        (32, 0x19),
        (36, 152),
        (96, 1),
        (152, 208),
        (184, 2),
        (188, 24),
        (192, (208 + size) as u32),
        (196, 1),
        (200, (224 + size) as u32),
        (204, 32),
    ] {
        data[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    data[40..46].copy_from_slice(b"__DATA");
    data[104..110].copy_from_slice(b"__data");
    data[120..126].copy_from_slice(b"__DATA");
    data[144..152].copy_from_slice(&(size as u64).to_le_bytes());
    for (index, byte) in data[208..208 + size].iter_mut().enumerate() {
        *byte = index.wrapping_mul(37).rotate_left(3) as u8;
    }
    let symbol = 208 + size;
    data[symbol..symbol + 4].copy_from_slice(&1u32.to_le_bytes());
    data[symbol + 4] = 0xf;
    data[symbol + 5] = 1;
    data[symbol + 17..symbol + 26].copy_from_slice(b"_payload\0");
    data
}

fn archive_bytes(object: &[u8], bsd: bool) -> Vec<u8> {
    let name = if bsd { b"part.o".as_slice() } else { b"" };
    let field = if bsd { "#1/6" } else { "part.o/" };
    let size = object.len() + name.len();
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(format!("{field:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 0).as_bytes());
    data.extend_from_slice(name);
    data.extend_from_slice(object);
    if !data.len().is_multiple_of(2) {
        data.push(b'\n');
    }
    data
}

#[test]
fn native_archive_immediate_and_deferred_copies_publish_member_composite_digests() {
    for size in [(4 << 20) + 13, (17 << 20) + 16] {
        for bsd in [false, true] {
            let object = object(size);
            let member_len = object.len() + if bsd { 6 } else { 0 };
            let data = archive_bytes(&object, bsd);
            let source = body(&data).expect("eligible native archive");
            assert_eq!(source.len(), size);
            for deferred in [false, true] {
                let digest = Digest::new(&data, data.len() as u64, true, None, true);
                let plan = digest.plan().expect("archive retains the copy-hash route");
                let plans = Plans::new(std::iter::once(plan));
                plans.prepare(std::iter::once((data[source.clone()].as_ptr() as usize, size)), true);
                let mut image = vec![91; size + 37];
                if deferred {
                    assert!(plans.copy_deferred(&data[source.clone()], &mut image[37..], 4096 + 37));
                    assert!(plans.has_deferred());
                    assert_eq!(digest.unwrap_or_else(|| panic!("required digest")), 0);
                    plans.hash_output(&image, 4096);
                } else {
                    assert!(plans.copy(&data[source.clone()], &mut image[37..]));
                }
                assert_eq!(&image[37..], &data[source.clone()]);
                assert!(image[..37].iter().all(|&byte| byte == 91));
                assert_eq!(plans.copied_bytes(), size);
                let hash = digest.unwrap_or_else(|| panic!("copied digest"));
                let members = archive::members(&data, hash).expect("composition retains the proved member");
                assert_eq!(members.len(), 1);
                let (at, len, of) = members[0];
                assert_eq!((at, len), (68, member_len));
                assert_eq!(of, probe_hash(&data[at..at + len]));
                assert_eq!(hash, probe_hash(&data));
            }
        }
    }
}

#[test]
fn deferred_archive_hash_never_reads_the_input_after_its_successful_copy() {
    const CHILD: &str = "BALD_TEST_DEFERRED_ARCHIVE_PROTECTED_INPUT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "deferred_archive_hash_never_reads_the_input_after_its_successful_copy", "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "protected-input child {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    unsafe extern "C" {
        fn mprotect(address: *mut std::ffi::c_void, len: usize, protection: i32) -> i32;
    }
    for bsd in [false, true] {
        let original = archive_bytes(&object((6 << 20) + 13), bsd);
        let expected = probe_hash(&original);
        let mut input = memmap2::MmapMut::map_anon(original.len()).unwrap();
        input.copy_from_slice(&original);
        let source = body(&input).unwrap();
        let digest = Digest::new(&input, input.len() as u64, true, None, true);
        let plans = Plans::new(std::iter::once(digest.plan().expect("native archive fusion")));
        plans.prepare(std::iter::once((input[source.clone()].as_ptr() as usize, source.len())), true);
        let mut image = vec![0; source.len()];
        assert!(plans.copy_deferred(&input[source.clone()], &mut image, 4096));
        assert!(plans.has_deferred());
        let address = input.as_ptr() as *mut std::ffi::c_void;
        // SAFETY: this child exclusively owns an anonymous, page-aligned mapping.
        // Publication must read only captured metadata and the private output;
        // PROT_NONE turns any accidental mapped-input read into a child failure.
        unsafe {
            assert_eq!(mprotect(address, input.len(), 0), 0);
        }
        plans.hash_output(&image, 4096);
        // SAFETY: restore read/write access on the same exclusively owned mapping.
        unsafe {
            assert_eq!(mprotect(address, input.len(), 3), 0);
        }
        assert_eq!(digest.unwrap_or_else(|| panic!("copied digest")), expected);
        assert_eq!(image.as_slice(), &original[source]);
        assert!(archive::members(&input, expected).is_some());
    }
}
