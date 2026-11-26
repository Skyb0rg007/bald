use std::path::PathBuf;

pub struct Scratch {
    _tmp: tempfile::TempDir,
}

impl Scratch {
    pub fn new() -> (Self, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        (Self { _tmp: tmp }, dir)
    }
}

#[macro_export]
macro_rules! scratch_case {
    ($vis:vis $name:ident) => {
        $vis struct $name {
            _tmp: $crate::Scratch,
            $vis dir: ::std::path::PathBuf,
        }

        #[allow(dead_code)]
        impl $name {
            fn scratch() -> Self {
                let (_tmp, dir) = $crate::Scratch::new();
                Self { _tmp, dir }
            }

            $vis fn path(&self, name: &str) -> ::std::path::PathBuf {
                self.dir.join(name)
            }

            $vis fn write(&self, name: &str, contents: impl AsRef<[u8]>) -> ::std::path::PathBuf {
                let path = self.dir.join(name);
                ::std::fs::write(&path, contents).unwrap();
                path
            }
        }
    };
}
