//! Policies and temporal traces for balanced section ordering.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Compression {
    #[default]
    None,
    Function,
    Data,
    Both,
}

#[derive(Clone, Default)]
pub struct BalancedOrder {
    pub compression: Compression,
    pub startup: bool,
    pub startup_compression: bool,
    pub verbose: bool,
    pub traces: Option<Vec<Vec<Vec<u8>>>>,
}

impl BalancedOrder {
    pub fn orders_code(&self) -> bool {
        self.startup || matches!(self.compression, Compression::Function | Compression::Both)
    }

    pub fn enabled(&self) -> bool {
        self.startup || self.compression != Compression::None
    }
}
