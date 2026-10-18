//! Version policy shared by libLTO and LLVMgold discovery. Drivers retain
//! probe order, dependency recording, file names, and installation advice.
use crate::Found;
use std::path::Path;

pub struct Selection {
    producer: Option<u32>,
    older: Option<Found>,
}

impl Selection {
    pub fn new(producer: Option<u32>) -> Self {
        Self {
            producer,
            older: None,
        }
    }

    /// Accept readers at least as new as the bitcode producer. Unknown
    /// versions remain usable; retain the first rejected default for errors.
    pub fn accepts(&mut self, path: &Path, major: Option<u32>) -> bool {
        let Some((producer, major)) = self.producer.zip(major) else {
            return true;
        };
        if major >= producer {
            return true;
        }
        self.older.get_or_insert_with(|| Found {
            major,
            path: path.to_owned(),
        });
        false
    }

    /// Once defaults are exhausted, search the nearest compatible installed
    /// release. An unknown producer does not trigger a versioned search.
    pub fn fallback(&self, files: &[&str]) -> Option<Found> {
        crate::find(self.producer?, files)
    }

    pub fn found_description(&self) -> String {
        match &self.older {
            Some(found) => format!(
                "only LLVM {}'s {} was found",
                found.major,
                found.path.display()
            ),
            None => "none was found".to_owned(),
        }
    }
}
