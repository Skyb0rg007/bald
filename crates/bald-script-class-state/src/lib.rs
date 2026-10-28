//! Cold state for section classes; no ordinary input or output record changes.
use bald_script_name::Name;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub flags: u64,
    pub sh_type: u32,
    pub align: u64,
}
impl Header {
    pub fn merge(&mut self, other: Self) {
        self.flags |= other.flags;
        self.align = self.align.max(other.align);
        if self.sh_type == bald_elf_types::SHT_NOBITS {
            self.sh_type = other.sh_type;
        }
    }
}

#[derive(Debug)]
pub struct Class<T> {
    pub inputs: Vec<T>,
    pub used: bool,
    pub outputs: Vec<Name>,
    header: Mutex<Option<Header>>,
}
impl<T: Clone> Clone for Class<T> {
    fn clone(&self) -> Self {
        Self {
            inputs: self.inputs.clone(),
            used: self.used,
            outputs: self.outputs.clone(),
            header: Mutex::new(self.header()),
        }
    }
}
impl<T> Class<T> {
    pub fn new(inputs: Vec<T>) -> Self {
        Self {
            inputs,
            used: false,
            outputs: Vec::new(),
            header: Mutex::new(None),
        }
    }
    pub fn clear_header(&self) {
        *self.header.lock().expect("class header lock poisoned") = None;
    }
    pub fn header(&self) -> Option<Header> {
        *self.header.lock().expect("class header lock poisoned")
    }
    pub fn add_header(&self, value: Header) {
        let mut header = self.header.lock().expect("class header lock poisoned");
        match header.as_mut() {
            Some(header) => header.merge(value),
            None => *header = Some(value),
        }
    }
}
