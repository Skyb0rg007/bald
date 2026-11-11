use bald_pe_import::{Needed, delay};

#[test]
fn every_guarded_delay_thunk_has_its_own_aligned_call_target() {
    let needed: Vec<_> = [("a.dll", "first"), ("a.dll", "second"), ("b.dll", "third")]
        .into_iter()
        .map(|(dll, name)| Needed {
            dll: dll.to_owned().into(),
            symbol: name.to_owned().into(),
            name: name.to_owned().into(),
            hint: 0,
            by_ordinal: false,
        })
        .collect();
    for (arm64, i386) in [(false, false), (true, false), (false, true)] {
        let plan = delay::plan_with_guard(&needed, arm64, i386, true).unwrap();
        assert_eq!(plan.load_thunks.len(), needed.len());
        assert!(plan.load_thunks.values().all(|offset| offset % 16 == 0));
        let image_base = if i386 { 0x400000 } else { 0x140000000 };
        let written = delay::write(&plan, (0x1000, 0x2000), 0x3000, 0x4000, image_base, 0x5000).unwrap();
        assert_eq!(written.text.len() as u64, plan.text_size);
        assert_eq!(plan.code_chunks().text.len(), needed.len() + 2);
    }
}
