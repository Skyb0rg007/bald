use bald_args_common::{Input, InputKind};
use std::borrow::Cow;
use std::path::Path;

pub fn input(path: &Path) -> Input<'static> {
    Input {
        kind: InputKind::File(Cow::Owned(path.to_str().unwrap().to_owned())),
        direct: true,
        script_applied: false,
        weak: false,
        as_needed: false,
        copy_needed: false,
        whole_archive: false,
        lazy: false,
        binary: false,
        link_static: false,
        group: 0,
    }
}
