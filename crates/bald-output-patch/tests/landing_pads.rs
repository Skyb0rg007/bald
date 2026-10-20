//! Exercise executor ordering: every alias must retain the same pre-rewrite word.
use bald_code_rewrite::{Kind, LandingPads};
use bald_input_cache_patch::PatchPlan;
use bald_output_io::{OutputMode, OutputTransaction};
use std::sync::{Arc, OnceLock};

#[test]
fn output_executor_observes_every_alias_before_rewriting_any_alias() {
    for (kind, big) in [
        (Kind::X64, false),
        (Kind::Arm64, false),
        (Kind::Arm64, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        let mut image = vec![0; 0x220];
        image[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, if big { 2 } else { 1 }, 1]);
        let mut put = |at: usize, width: usize, value: u64| {
            let bytes = if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            image[at..at + width].copy_from_slice(if big {
                &bytes[8 - width..]
            } else {
                &bytes[..width]
            });
        };
        put(18, 2, if kind == Kind::X64 { 62 } else { 183 });
        put(40, 8, 64);
        put(58, 2, 64);
        put(60, 2, 2);
        put(132, 4, 1);
        put(136, 8, 6);
        put(152, 8, 0x200);
        put(160, 8, 0x20);
        image[0x200..0x204].copy_from_slice(&kind.pad());
        std::fs::write(&path, image).unwrap();
        let groups: Vec<_> = (0..2)
            .map(|_| {
                Arc::new(LandingPads {
                    sites: vec![(0x200, true)],
                    kind,
                    observed: OnceLock::new(),
                })
            })
            .collect();
        let plan = PatchPlan {
            repairs: Vec::new(),
            strings: Vec::new(),
            originals: Vec::new(),
            code_rewrites: groups.clone(),
            files: Vec::new(),
            build_id: None,
        };
        let transaction = OutputTransaction::default();
        bald_output_patch::patch_output_mode(&path, &plan, &transaction, OutputMode::Regular)
            .unwrap();
        transaction.commit().unwrap();
        for group in groups {
            assert_eq!(group.observed.get().unwrap(), &[kind.pad()]);
        }
        assert_eq!(&std::fs::read(&path).unwrap()[0x200..0x204], &kind.nop());
    }
}
