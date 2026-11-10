use bald_input_cache_state::CacheHandles;
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_merge_core::{ScannedSectionsAny, merge_hash2};
use bald_layout_bin_merge_scan::{MergePipeline, scan_merge_sections_dispatch_pipelined};
use bald_layout_bin_names::DebugOutput;
use std::{fs, process::Command};

#[test]
fn giant_eager_strings_upgrade_small_archive_scans() {
    if Command::new("clang").arg("--version").output().is_err() {
        eprintln!("skipping: clang required for merge fixtures");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    for giant in [false, true] {
        let repeats = if giant { 131_072 } else { 1 };
        let mut data = Vec::new();
        for (index, count) in [1, repeats].into_iter().enumerate() {
            let source = temp.path().join(format!("{index}.s"));
            let object = temp.path().join(format!("{index}.o"));
            fs::write(
                &source,
                format!(
                    ".section .debug_str,\"MS\",@progbits,1\n.rept {count}\n\
                     .asciz \"a debug string longer than sixty-four bytes to cross the merge-byte threshold\"\n.endr\n"
                ),
            )
            .unwrap();
            let result = Command::new("clang")
                .args(["--target=x86_64-linux-gnu", "-x", "assembler", "-c", "-o"])
                .arg(&object)
                .arg(&source)
                .output()
                .unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
            data.push(fs::read(object).unwrap());
        }
        let storage = LinkStorage::new();
        let lazy = parse_object(&storage, "archive member", &data[0]).unwrap();
        lazy.origin = lazy.origin.with_extraction_order(1);
        let eager = parse_object(&storage, "eager object", &data[1]).unwrap();
        let files: [FileRef<'_>; 2] = [lazy, eager];
        let inputs: Vec<InputSectionId> = files
            .iter()
            .enumerate()
            .map(|(file, object)| {
                let section = object.sections.iter().position(|s| object.section_name(s) == b".debug_str").unwrap();
                InputSectionId::from_usize_unchecked(file, section)
            })
            .collect();
        let cache = CacheHandles::new(None).recorder().read();
        // This estimate enables archive pipelining, but not second hashes.
        let pipeline = MergePipeline::new(2, DebugOutput::Keep, 8 << 20);
        pipeline.fill(&storage, cache, 0, files[0]);
        let scans = scan_merge_sections_dispatch_pipelined(&storage, cache, &files, &inputs, false, &[0, 1], &pipeline)
            .unwrap();
        let ScannedSectionsAny::Large(scans) = scans else {
            panic!("an extracted archive member must retain the large shard regime");
        };
        for (input, (scan, _, hashed2, _)) in inputs.iter().zip(scans.sections) {
            assert_eq!(hashed2, giant, "all participating scans must agree");
            let object = files[input.file().index()];
            let bytes = object.section_bytes(input.section().index()).unwrap();
            for fragment in scan.0 {
                let start = fragment.in_off as usize;
                let bytes = &bytes[start..start + fragment.len as usize];
                let second_hash = fragment.h2;
                assert_eq!(second_hash, if giant { merge_hash2(bytes) } else { 0 });
            }
        }
    }
}

/// The shard regime decides merge order, so a layout that rescans without the
/// archive pipeline must pick the regime the pipelined scan used.
#[test]
fn scratch_scans_pick_the_pipelined_shard_regime() {
    use bald_layout_bin_merge_scan::scan_merge_sections_dispatch;
    if Command::new("clang").arg("--version").output().is_err() {
        eprintln!("skipping: clang required for merge fixtures");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("small.s");
    let object = temp.path().join("small.o");
    fs::write(&source, ".section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"one small string\"\n").unwrap();
    let result = Command::new("clang")
        .args(["--target=x86_64-linux-gnu", "-x", "assembler", "-c", "-o"])
        .arg(&object)
        .arg(&source)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let data = fs::read(object).unwrap();
    for extracted in [false, true] {
        let storage = LinkStorage::new();
        let member = parse_object(&storage, "input", &data).unwrap();
        if extracted {
            member.origin = member.origin.with_extraction_order(1);
        }
        let files: [FileRef<'_>; 1] = [member];
        let section = files[0].sections.iter().position(|s| files[0].section_name(s) == b".rodata.str1.1").unwrap();
        let inputs = [InputSectionId::from_usize_unchecked(0, section)];
        let cache = CacheHandles::new(None).recorder().read();
        let pipeline = MergePipeline::new(1, DebugOutput::Keep, 8 << 20);
        pipeline.fill(&storage, cache, 0, files[0]);
        let large = |scans: ScannedSectionsAny<'_>| matches!(scans, ScannedSectionsAny::Large(_));
        let pipelined = large(
            scan_merge_sections_dispatch_pipelined(&storage, cache, &files, &inputs, false, &[0], &pipeline).unwrap(),
        );
        let scratch = large(scan_merge_sections_dispatch(&storage, cache, &files, &inputs, false).unwrap());
        assert_eq!(pipelined, extracted, "only an extracted member keeps a small input in the large regime");
        assert_eq!(scratch, pipelined, "scratch and pipelined scans must agree (extracted: {extracted})");
    }
}
