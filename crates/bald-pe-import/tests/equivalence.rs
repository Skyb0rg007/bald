mod reference;
use bald_pe_import::{Needed, delay, plan, plan_mixed, write, write_into};

#[test]
fn borrowed_groups_preserve_normal_mixed_and_delayed_plans_and_bytes() {
    for count in [0, 1, 7, 32, 257, 1024] {
        for shape in 0..4 {
            let needed: Vec<_> = (0..count)
                .map(|i| Needed {
                    dll: match shape {
                        0 => "library.dll".to_owned().into(),
                        1 => format!("library_{}.dll", i % 8).into(),
                        2 => format!("library_{i}.dll").into(),
                        _ => ["A.dll", "a.dll", "Ä.dll"][i % 3].to_owned().into(),
                    },
                    symbol: format!("symbol_{}", if shape == 3 { i % 17 } else { i }).into(),
                    name: if i % 5 == 0 {
                        String::new().into()
                    } else {
                        format!("export_{i}_{}", "Name".repeat(i % 19)).into()
                    },
                    hint: i as u16,
                    by_ordinal: i % 5 == 0,
                })
                .collect();
            let old: Vec<_> = needed
                .iter()
                .map(|n| reference::Needed {
                    dll: n.dll.to_string(),
                    symbol: n.symbol.to_string(),
                    name: n.name.to_string(),
                    hint: n.hint,
                    by_ordinal: n.by_ordinal,
                })
                .collect();
            for word in [4, 8] {
                for mixed in [false, true] {
                    let (p, q) = if mixed {
                        (
                            plan_mixed(&needed, 0x40, 0x10000, 0x20000, word).unwrap(),
                            reference::plan_mixed(&old, 0x40, 0x10000, 0x20000, word).unwrap(),
                        )
                    } else {
                        (
                            plan(&needed, word).unwrap(),
                            reference::plan(&old, word).unwrap(),
                        )
                    };
                    assert_eq!(
                        (
                            p.size, p.dir_off, p.dir_size, p.iat_off, p.iat_size, p.entry
                        ),
                        (
                            q.size, q.dir_off, q.dir_size, q.iat_off, q.iat_size, q.entry
                        )
                    );
                    assert_eq!(
                        p.slot_off,
                        q.slot_off
                            .clone()
                            .into_iter()
                            .map(|(k, v)| (k.into(), v))
                            .collect()
                    );
                    assert_eq!(
                        write(&p, 0x1000).unwrap(),
                        reference::write(&q, 0x1000).unwrap()
                    );
                    let (mut a, mut b) = (vec![0xa5; p.size as usize], vec![0xa5; q.size as usize]);
                    write_into(&p, 0x1000, &mut a).unwrap();
                    reference::write_into(&q, 0x1000, &mut b).unwrap();
                    assert_eq!(a, b);
                }
            }
            for (arm64, i386) in [(false, false), (true, false), (false, true)] {
                let p = delay::plan(&needed, arm64, i386).unwrap();
                let q = reference::delay::plan(&old, arm64, i386).unwrap();
                assert_eq!(
                    (p.size, p.writable_size, p.text_size, p.directory_size),
                    (q.size, q.writable_size, q.text_size, q.directory_size)
                );
                assert_eq!(
                    p.slots,
                    q.slots
                        .clone()
                        .into_iter()
                        .map(|(k, v)| (k.into(), v))
                        .collect()
                );
                assert_eq!(
                    p.load_thunks,
                    q.load_thunks
                        .clone()
                        .into_iter()
                        .map(|(k, v)| (k.into(), v))
                        .collect()
                );
                assert_eq!(p.dlls.len(), q.dlls.len());
                assert_eq!(p.code_symbols(), q.code_symbols());
                assert_eq!(p.unwind_size(), q.unwind_size());
                let (a, b) = (p.code_chunks(), q.code_chunks());
                assert_eq!((a.text, a.pdata), (b.text, b.pdata));
                let a = delay::write(
                    &p,
                    (0x1000, 0x100000),
                    0x200000,
                    0x300000,
                    0x10000000,
                    0x400000,
                )
                .unwrap();
                let b = reference::delay::write(
                    &q,
                    (0x1000, 0x100000),
                    0x200000,
                    0x300000,
                    0x10000000,
                    0x400000,
                )
                .unwrap();
                assert_eq!(
                    (
                        a.data,
                        a.writable,
                        a.text,
                        a.pdata,
                        a.xdata,
                        a.base_relocations
                    ),
                    (
                        b.data,
                        b.writable,
                        b.text,
                        b.pdata,
                        b.xdata,
                        b.base_relocations
                    )
                );
            }
        }
    }
}
