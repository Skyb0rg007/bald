//! GNU-specific facts packed into the byte formerly holding the OSABI flag.
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct Features(u8);
impl Features {
    pub fn new(osabi: bool, warnings: bool) -> Self {
        Self(u8::from(osabi) | (u8::from(warnings) << 1))
    }
    pub fn osabi(self) -> bool {
        self.0 & 1 != 0
    }
    pub fn warnings(self) -> bool {
        self.0 & 2 != 0
    }
}
