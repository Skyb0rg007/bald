use super::Digest;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use super::{Plan, Plans};
use bald_input_fingerprint::probe_hash;

fn object(size: usize) -> Vec<u8> {
    let names = b"\0.data\0.shstrtab\0";
    let names_at = 64 + size;
    let table = (names_at + names.len() + 7) & !7;
    let mut data = vec![0; table + 192];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 1u16), (18, 62), (52, 64), (58, 64), (60, 3), (62, 2)] {
        data[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[40..48].copy_from_slice(&(table as u64).to_le_bytes());
    for (index, name, kind, flags, offset, len) in
        [(1, 1u32, 1u32, 3u64, 64, size), (2, 7, 3, 0, names_at, names.len())]
    {
        let at = table + index * 64;
        data[at..at + 4].copy_from_slice(&name.to_le_bytes());
        data[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        data[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
        data[at + 24..at + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        data[at + 32..at + 40].copy_from_slice(&(len as u64).to_le_bytes());
    }
    data[names_at..names_at + names.len()].copy_from_slice(names);
    data[64..64 + size].fill(37);
    data
}

#[test]
fn geometry_excludes_metadata_aliases_and_foreign_objects() {
    let mut bytes = object((4 << 20) + 64);
    assert_eq!(super::shape::body(&bytes), Some(64..128 + (4 << 20)));
    let table = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    bytes.extend_from_slice(&[0; 64]);
    bytes[60..62].copy_from_slice(&4u16.to_le_bytes());
    let at = table + 192;
    bytes[at + 4..at + 8].copy_from_slice(&1u32.to_le_bytes());
    bytes[at + 24..at + 32].copy_from_slice(&64u64.to_le_bytes());
    bytes[at + 32..at + 40].copy_from_slice(&(4u64 << 20).to_le_bytes());
    assert!(super::shape::body(&bytes).is_none());
    bytes[18..20].copy_from_slice(&183u16.to_le_bytes());
    assert!(super::shape::body(&bytes).is_none());
}

#[test]
fn supplied_and_settled_digests_keep_the_original_contract() {
    let medium = object((1 << 20) + 64);
    assert!(Digest::new(&medium, medium.len() as u64, false, None, true).plan().is_none());
    let bytes = object((4 << 20) + 64);
    let given = Digest::new(&bytes, bytes.len() as u64, true, Some(17), true);
    assert!(given.plan().is_none());
    assert_eq!(given.unwrap_or_else(|| panic!("known digest")), 17);
    let settled = Digest::new(&bytes, bytes.len() as u64, false, None, true);
    assert!(settled.is_none());
    assert_eq!(settled.unwrap_or_else(|| 29), 29);
    let converted = Digest::new(&bytes, bytes.len() as u64 + 1, true, None, true);
    assert!(converted.plan().is_none());
    assert_eq!(converted.unwrap_or_else(|| 0), probe_hash(&bytes));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn copied_digest_matches_the_reference_and_uncopied_inputs_remain_unknown() {
    if !std::is_x86_feature_detected!("avx512f") {
        return;
    }
    let bytes = object((1 << 20) + 23);
    let digest = Digest::new(&bytes, bytes.len() as u64, true, None, true);
    assert_eq!(digest.unwrap_or_else(|| 55), 0);
    let plan = digest.plan().unwrap();
    let mut output = vec![91; plan.body.len() + 128];
    let len = plan.body.len();
    let plans = Plans::new(std::iter::once(plan.clone()));
    assert!(!plans.copy(&bytes[..64], &mut output[..64]));
    assert!(plans.copy(&bytes[plan.body.clone()], &mut output[31..31 + len]));
    assert_eq!(&output[31..31 + len], &bytes[plan.body.clone()]);
    assert!(output[..31].iter().chain(&output[31 + len..]).all(|&b| b == 91));
    assert_eq!(digest.unwrap_or_else(|| 0), probe_hash(&bytes));
    let mut modified = Plan::new(&bytes, true).unwrap();
    modified.before[0] ^= 1;
    assert!(modified.copy(&bytes[modified.body.clone()], &mut output[..len]));
    assert!(modified.digest.get().is_none());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn vector_copy_preserves_every_tail_and_all_destination_alignments() {
    if !std::is_x86_feature_detected!("avx512f") {
        return;
    }
    let bytes: Vec<_> = (0..9000usize).map(|i| (i.wrapping_mul(2654435761).rotate_left(13) >> 17) as u8).collect();
    let mut output = vec![91; 9000];
    for size in 241..8193 {
        for offset in [0, 1, 7, 31, 63] {
            let input = &bytes[offset..offset + size];
            let body = 64 + size % 64;
            let len = size - body - 64;
            let start = size % 64 + 64;
            output.fill(91);
            // SAFETY: CPU checked, valid input/body bounds leave 64 suffix bytes.
            let wide = unsafe { super::avx512::copy_hash(input, body, &mut output[start..start + len]) };
            assert_eq!(wide, twox_hash::XxHash3_128::oneshot(input));
            assert_eq!(&input[body..body + len], &output[start..start + len]);
            assert!(output[..start].iter().chain(&output[start + len..]).all(|&b| b == 91));
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn repeated_input_notes_share_the_copied_digest() {
    if !std::is_x86_feature_detected!("avx512f") {
        return;
    }
    let bytes = object((4 << 20) + 64);
    let a = Digest::new(&bytes, bytes.len() as u64, true, None, true);
    let b = Digest::new(&bytes, bytes.len() as u64, true, None, true);
    let plan = a.plan().unwrap();
    let plans = Plans::new([plan.clone(), b.plan().unwrap()].into_iter());
    assert!(plans.copy(&bytes[plan.body.clone()], &mut vec![0; plan.body.len()]));
    assert_eq!(a.unwrap_or_else(|| 0), probe_hash(&bytes));
    assert_eq!(b.unwrap_or_else(|| 0), probe_hash(&bytes));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn vector_reads_and_streamed_writes_stop_before_guard_pages() {
    if !std::is_x86_feature_detected!("avx512f") {
        return;
    }
    // SAFETY: checked anonymous mappings; only the first pages remain
    // readable/writable. Every input and destination ends at its guard page.
    unsafe {
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        assert!(page >= 4096);
        let mut maps = [std::ptr::null_mut(); 2];
        for map in &mut maps {
            *map = libc::mmap(
                std::ptr::null_mut(),
                page * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(*map, libc::MAP_FAILED);
            std::slice::from_raw_parts_mut(map.cast::<u8>(), page).fill(77);
            assert_eq!(libc::mprotect(map.cast::<u8>().add(page).cast(), page, libc::PROT_NONE), 0);
        }
        for size in 241..=page {
            let input = std::slice::from_raw_parts(maps[0].cast::<u8>().add(page - size), size);
            let body = 64 + size % 64;
            let len = size - body - 64;
            let output = std::slice::from_raw_parts_mut(maps[1].cast::<u8>().add(page - len), len);
            let wide = super::avx512::copy_hash(input, body, output);
            assert_eq!(wide, twox_hash::XxHash3_128::oneshot(input));
            assert_eq!(output, &input[body..body + len]);
        }
        for map in maps {
            assert_eq!(libc::munmap(map, page * 2), 0);
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn absent_jobs_and_alternate_writers_seal_before_observation() {
    if !std::is_x86_feature_detected!("avx512f") {
        return;
    }
    let bytes = object((4 << 20) + 64);
    for fused in [false, true] {
        let digest = Digest::new(&bytes, bytes.len() as u64, true, None, true);
        let plan = digest.plan().unwrap();
        let plans = Plans::new(std::iter::once(plan.clone()));
        plans.prepare(std::iter::empty(), fused);
        assert_eq!(digest.unwrap_or_else(|| 0), probe_hash(&bytes));
        assert!(!plans.copy(plan.source(), &mut vec![0; plan.body.len()]));
    }
    let disabled = Digest::new(&bytes, bytes.len() as u64, true, None, false);
    assert!(disabled.plan().is_none());
    assert_eq!(disabled.unwrap_or_else(|| 0), probe_hash(&bytes));
}

#[test]
fn archive_indexes_cannot_turn_data_bytes_into_member_metadata() {
    let object = object((4 << 20) + 64);
    let header = |name: &str, len| format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{len:<10}`\n", 0, 0, 0, "100644");
    let mut archive = b"!<arch>\n".to_vec();
    archive.extend_from_slice(header("/", 16).as_bytes());
    archive.extend_from_slice(&1u32.to_be_bytes());
    archive.extend_from_slice(&84u32.to_be_bytes());
    archive.extend_from_slice(b"payload\0");
    archive.extend_from_slice(header("member.o/", object.len()).as_bytes());
    archive.extend_from_slice(&object);
    if !archive.len().is_multiple_of(2) {
        archive.push(b'\n');
    }
    assert!(super::shape::body(&archive).is_some());
    archive[72..76].copy_from_slice(&256u32.to_be_bytes());
    assert!(super::shape::body(&archive).is_none());
    let mut linked = object;
    let table = u64::from_le_bytes(linked[40..48].try_into().unwrap()) as usize;
    linked[table + 128 + 40..table + 128 + 44].copy_from_slice(&1u32.to_le_bytes());
    assert!(super::shape::body(&linked).is_none());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn settled_copies_may_publish_a_digest_without_hashing_uncopied_bodies() {
    if !std::is_x86_feature_detected!("avx512f") {
        return;
    }
    let bytes = object((4 << 20) + 64);
    let digest = Digest::new(&bytes, bytes.len() as u64, false, None, true);
    let plan = digest.plan().unwrap();
    let plans = Plans::new(std::iter::once(plan.clone()));
    plans.prepare(std::iter::empty(), true);
    assert!(digest.is_none());
    assert_eq!(digest.unwrap_or_else(|| 29), 29);
    assert!(!plans.copy(plan.source(), &mut vec![0; plan.body.len()]));
    let copied = Digest::new(&bytes, bytes.len() as u64, false, None, true);
    let plan = copied.plan().unwrap();
    let plans = Plans::new(std::iter::once(plan.clone()));
    plans.prepare(std::iter::once((plan.source().as_ptr() as usize, plan.source().len())), true);
    assert!(plans.copy(plan.source(), &mut vec![0; plan.body.len()]));
    assert!(!copied.is_none());
    assert_eq!(copied.unwrap_or_else(|| 0), probe_hash(&bytes));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn copied_archive_digests_keep_the_member_composition_without_another_body_pass() {
    if !std::is_x86_feature_detected!("avx512f") {
        return;
    }
    for size in [(1 << 20) + 64, (4 << 20) + 64, (6 << 20) + 80] {
        for inline_name in [false, true] {
            let object = object(size);
            let header = |name: &str, len| format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{len:<10}`\n", 0, 0, 0, "100644");
            let mut archive = b"!<arch>\n".to_vec();
            archive.extend_from_slice(header("/", 16).as_bytes());
            archive.extend_from_slice(&1u32.to_be_bytes());
            archive.extend_from_slice(&84u32.to_be_bytes());
            archive.extend_from_slice(b"payload\0");
            let name = if inline_name { b"member.o\0\0\0\0\0\0\0\0".as_slice() } else { b"" };
            archive.extend_from_slice(
                header(if inline_name { "#1/16" } else { "member.o/" }, object.len() + name.len()).as_bytes(),
            );
            archive.extend_from_slice(name);
            archive.extend_from_slice(&object);
            if !archive.len().is_multiple_of(2) {
                archive.push(b'\n');
            }
            let digest = Digest::new(&archive, archive.len() as u64, true, None, true);
            let plan = digest.plan().expect("archive still uses the fused copy");
            let plans = Plans::new(std::iter::once(plan.clone()));
            let mut output = vec![0; plan.body.len()];
            assert!(plans.copy(plan.source(), &mut output));
            assert_eq!(output, plan.source());
            assert_eq!(plans.copied_bytes(), size);
            let hash = digest.unwrap_or_else(|| panic!("copied digest must be available"));
            if archive.len() >= bald_input_fingerprint::archive::LEAST {
                let members = bald_input_fingerprint::archive::members(&archive, hash).unwrap();
                let member_len = object.len() + name.len();
                assert!(members.iter().any(|&(at, len, of)| {
                    at == 144 && len == member_len && of == probe_hash(&archive[at..at + len])
                }));
            }
            assert_eq!(hash, probe_hash(&archive));
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn recursive_archive_members_cannot_use_a_raw_fused_digest() {
    let object = object((4 << 20) + 64);
    let header = |name: &str, len| format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{len:<10}`\n", 0, 0, 0, "100644");
    let mut name = b"!<arch>\n".to_vec();
    name.extend_from_slice(header("nested.o/", object.len()).as_bytes());
    assert_eq!(name.len(), 68);
    let mut archive = b"!<arch>\n".to_vec();
    archive.extend_from_slice(header("#1/68", name.len() + object.len()).as_bytes());
    archive.extend_from_slice(&name);
    archive.extend_from_slice(&object);
    assert!(super::shape::body(&archive).is_some());
    let optional = Digest::new(&archive, archive.len() as u64, false, None, true);
    assert!(optional.plan().is_none());
    let required = Digest::new(&archive, archive.len() as u64, true, None, true);
    assert!(required.plan().is_none());
    assert_eq!(required.unwrap_or_else(|| panic!("required digest")), probe_hash(&archive));
}

#[test]
fn exact_wide_inputs_keep_the_piece_composite_hash_contract() {
    let overhead = object(0).len();
    let bytes = object(bald_input_fingerprint::WIDE - overhead);
    assert_eq!(bytes.len(), bald_input_fingerprint::WIDE);
    let optional = Digest::new(&bytes, bytes.len() as u64, false, None, true);
    assert!(optional.plan().is_none());
    assert_eq!(optional.unwrap_or_else(|| 17), 17);
    let required = Digest::new(&bytes, bytes.len() as u64, true, None, true);
    assert!(required.plan().is_none());
    assert_eq!(required.unwrap_or_else(|| panic!("required digest")), probe_hash(&bytes));
}
