#![cfg(all(target_os = "macos", target_arch = "aarch64"))]
use bald_input_copy_hash::{Digest, Plans};
use bald_input_fingerprint::{UNKNOWN_CONTENT_HASH, probe_hash};
use std::process::Command;

#[test]
fn native_object_and_archive_copies_keep_the_exact_original_digest() {
    if !Command::new("xcrun")
        .args(["-f", "clang"])
        .output()
        .is_ok_and(|out| out.status.success())
    {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for size in [(4 << 20) + 31, (17 << 20) + 16] {
        std::fs::write(
            dir.path().join("body.s"),
            format!(
                ".data\n.globl _payload\n_payload:\n.fill {size},1,37\n.subsections_via_symbols\n"
            ),
        )
        .unwrap();
        let result = Command::new("xcrun")
            .args([
                "clang",
                "-target",
                "arm64-apple-macos11",
                "-c",
                "body.s",
                "-o",
                "body.o",
            ])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let _ = std::fs::remove_file(dir.path().join("body.a"));
        let result = Command::new("xcrun")
            .args(["ar", "-crs", "body.a", "body.o"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        for name in ["body.o", "body.a"] {
            let mut data = std::fs::read(dir.path().join(name)).unwrap();
            let body = bald_macho_copy_shape::body(&data)
                .unwrap_or_else(|| panic!("unsupported native shape: {name}"));
            for (index, byte) in data[body.clone()].iter_mut().enumerate() {
                *byte = (index.wrapping_mul(2654435761).rotate_left(13) >> 17) as u8;
            }
            let expected = probe_hash(&data);
            let digest = Digest::new(&data, data.len() as u64, true, None, true);
            let plans = Plans::new(digest.plan().into_iter());
            assert!(!plans.is_empty(), "{name}");
            let source = &data[body.clone()];
            plans.prepare(
                std::iter::once((source.as_ptr() as usize, source.len())),
                true,
            );
            let mut output = vec![91; source.len() + 96];
            assert!(plans.copy(source, &mut output[31..31 + source.len()]));
            assert_eq!(plans.copied_bytes(), source.len());
            assert_eq!(&output[31..31 + source.len()], source);
            assert!(
                output[..31]
                    .iter()
                    .chain(&output[31 + source.len()..])
                    .all(|&byte| byte == 91)
            );
            assert_eq!(
                digest.unwrap_or_else(|| panic!("missing copy digest")),
                expected
            );
            // Deferral hashes the private placed bytes, not a later source
            // observation; offsets must refer to the supplied image tail.
            let deferred = Digest::new(&data, data.len() as u64, true, None, true);
            let plans = Plans::new(deferred.plan().into_iter());
            plans.prepare(
                std::iter::once((source.as_ptr() as usize, source.len())),
                true,
            );
            assert!(plans.copy_deferred(source, &mut output[31..31 + source.len()], 8192 + 31));
            assert_eq!(deferred.unwrap_or_else(|| 99), UNKNOWN_CONTENT_HASH);
            plans.hash_output(&output, 8192 + output.len());
            assert_eq!(deferred.unwrap_or_else(|| 99), UNKNOWN_CONTENT_HASH);
            plans.hash_output(&output, 8192);
            assert_eq!(deferred.unwrap_or_else(|| 99), expected);
            assert_eq!(plans.copied_bytes(), source.len());
            {
                use std::os::unix::fs::FileExt as _;
                let path = dir.path().join("mapped-input");
                std::fs::write(&path, &data).unwrap();
                let file = std::fs::File::options()
                    .read(true)
                    .write(true)
                    .open(path)
                    .unwrap();
                // SAFETY: this descriptor stays open and its length never changes.
                let mapped = unsafe { memmap2::Mmap::map(&file).unwrap() };
                let digest = Digest::new(&mapped, mapped.len() as u64, true, None, true);
                let plans = Plans::new(digest.plan().into_iter());
                let source = &mapped[body.clone()];
                assert!(plans.copy_deferred(source, &mut output[31..31 + source.len()], 31));
                file.write_all_at(&[source[0] ^ 0xff], body.start as u64)
                    .unwrap();
                assert_ne!(probe_hash(&mapped), expected);
                plans.hash_output(&output, 0);
                assert_eq!(digest.unwrap_or_else(|| 99), expected);
            }
            let fallback = Digest::new(&data, data.len() as u64, true, None, true);
            let plans = Plans::new(fallback.plan().into_iter());
            assert!(!plans.copy(
                &data[body.start + 1..body.end],
                &mut output[..source.len() - 1]
            ));
            assert_eq!(fallback.unwrap_or_else(|| 99), UNKNOWN_CONTENT_HASH);
            plans.prepare(std::iter::empty(), true);
            assert_eq!(fallback.unwrap_or_else(|| 99), expected);
            assert!(!plans.copy(source, &mut output[..source.len()]));
            let settled = Digest::new(&data, data.len() as u64, false, None, true);
            assert!(
                settled.plan().is_none(),
                "old inputs keep their original digest policy"
            );
        }
    }
}
