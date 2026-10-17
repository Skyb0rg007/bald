use bald_macho_input::MachoObject;
use bald_macho_names::{NameTable, ObjectNames};
pub fn names(objects: &[MachoObject]) -> (NameTable<'static>, ObjectNames) {
    let mut names = NameTable::default();
    let mut object_names = ObjectNames::with_capacity(
        objects.len(),
        objects.iter().map(|object| object.symbols.len()).sum(),
    );
    for object in objects {
        object_names.start_object();
        for symbol in &object.symbols {
            object_names.push(names.intern_unchecked(object.sym_name(symbol)));
        }
    }
    object_names.finish();
    (names, object_names)
}
