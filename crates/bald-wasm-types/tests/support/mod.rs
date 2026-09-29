// Frozen production implementation from 2988293f, used only as an oracle.
#[path = "old_types.rs"]
pub mod old;
use bald_wasm_types::types::{InputTypes, Types};

pub fn compare(bytes: &[u8]) {
    let mut old = old::InputTypes::default();
    let mut new = InputTypes::default();
    let a = old.read(bytes);
    let b = new.read(bytes);
    assert_eq!(
        a.is_ok(),
        b.is_ok(),
        "bytes={bytes:02x?}, old={a:?}, new={b:?}"
    );
    if a.is_err() {
        return;
    }
    assert_eq!(old.modern, new.modern);
    assert_eq!(old.len(), new.len());
    assert_eq!(old.section().unwrap(), new.section().unwrap());
    assert_eq!(
        old.shifted_section(17).unwrap(),
        new.shifted_section(17).unwrap()
    );
    let mut ot = old::Types::default();
    let mut nt = Types::default();
    for _ in 0..2 {
        assert_eq!(
            ot.intern_input(&old).unwrap(),
            nt.intern_input(&new).unwrap()
        );
        assert_eq!(ot.values, nt.values);
    }
    for i in 0..new.len().min(32) as u32 {
        let (a, b) = (old.function(i), new.function(i));
        assert_eq!(a.is_ok(), b.is_ok());
        if let (Ok(a), Ok(b)) = (a, b) {
            assert_eq!(
                (a.params().len(), a.results().len()),
                (b.params().len(), b.results().len())
            );
        }
        for j in 0..new.len().min(32) as u32 {
            assert_eq!(old.equivalent(i, &old, j), new.equivalent(i, &new, j));
        }
    }
    // Appending a shifted namespace exercises cross-read group identity.
    let shifted = new.shifted_section(new.len() as u32).unwrap();
    old.read(&shifted).unwrap();
    new.read(&shifted).unwrap();
    assert_eq!(
        ot.intern_input(&old).unwrap(),
        nt.intern_input(&new).unwrap()
    );
    assert_eq!(ot.values, nt.values);
}
