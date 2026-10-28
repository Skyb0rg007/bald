//! Scoped stack capacity for exceptional, deeply nested parser inputs.
#![forbid(unsafe_code)]

pub struct Budget {
    depth: u32,
    limit: u32,
    exhausted: bool,
}
impl Budget {
    pub fn new(limit: u32) -> Self {
        Self {
            depth: 0,
            limit,
            exhausted: false,
        }
    }
    pub fn enter(&mut self) -> bool {
        self.depth += 1;
        if self.depth > self.limit {
            self.exhausted = true;
            false
        } else {
            true
        }
    }
    pub fn leave(&mut self) {
        self.depth -= 1;
    }
    pub fn enlarge(&mut self, limit: u32) {
        self.limit = limit;
    }
    pub fn exhausted(&self) -> bool {
        self.exhausted
    }
}

pub fn run<T: Send>(bytes: usize, work: impl FnOnce() -> T + Send) -> std::io::Result<T> {
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .stack_size(bytes)
            .spawn_scoped(scope, work)?;
        Ok(handle
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
    })
}
