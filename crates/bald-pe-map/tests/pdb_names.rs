use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use std::path::PathBuf;

#[test]
fn module_and_archive_object_names_resolve_parent_components() {
    let mut data = [0; 20];
    Le::put_at::<u16>(&mut data, 0, 0x8664u16);
    let paths = [PathBuf::from("../main.o"), PathBuf::from("../lib/kernel32.lib")];
    let objects = [
        CoffObject::parse("../main.o", &data).unwrap(),
        CoffObject::parse("../lib/kernel32.lib(member.obj)", &data).unwrap(),
    ];
    let parent = std::env::current_dir().unwrap().parent().unwrap().to_owned();
    let names = bald_pe_map::pdb_names(&objects, &paths, None);
    let main = bald_input_file_name::of_path(&parent.join("main.o")).into_owned();
    // Removing `..` rebuilds the path with native separators, as in lld-link.
    let library = bald_input_file_name::of_path(&parent.join("lib").join("kernel32.lib")).into_owned();
    let dotted = bald_input_file_name::of_path(&parent.join("build/../main.o")).into_owned();
    assert_eq!(bald_pe_write_types::pdb_working_path(&dotted), main);
    assert_eq!(names, [(main.clone(), main), ("member.obj".to_owned(), library)]);
}
