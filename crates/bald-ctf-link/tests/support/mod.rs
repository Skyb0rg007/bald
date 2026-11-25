use bald_ctf_types::{Kind, Type};

pub fn ty(name: &[u8], kind: Kind) -> Type {
    Type { name: name.to_vec(), root: true, kind }
}
