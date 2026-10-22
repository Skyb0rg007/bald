//! Collect MEMORY exhaustion diagnostics through the whole layout walk.
use anyhow::Result;
use bald_layout_script_state::Region;

#[derive(Default)]
pub struct RegionChecks {
    exhausted: Vec<bool>,
    failures: Vec<String>,
}
impl RegionChecks {
    /// Match GNU's first failing section per region, then report final totals.
    pub fn check(&mut self, region: &Region, index: usize, section: &[u8]) {
        let end = u128::from(region.origin) + u128::from(region.length);
        if u128::from(region.cursor) <= end {
            return;
        }
        if self.exhausted.len() <= index {
            self.exhausted.resize(index + 1, false);
        }
        if !self.exhausted[index] {
            self.exhausted[index] = true;
            self.failures.push(format!(
                "section `{}' will not fit in region `{}'",
                String::from_utf8_lossy(section),
                region.name
            ));
        }
    }
    pub fn place(
        &mut self,
        region: &mut Region,
        index: usize,
        section: &[u8],
        (address, size): (u64, u64),
        (advances, overlay): (bool, bool),
    ) -> Result<()> {
        check_start(region, address, section)?;
        if advances {
            let floor = if overlay { region.cursor } else { 0 };
            region.cursor = address.saturating_add(size).max(floor);
        }
        self.check(region, index, section);
        Ok(())
    }
    pub fn finish(mut self, regions: &[Region]) -> Result<()> {
        if self.failures.is_empty() {
            return Ok(());
        }
        for region in regions {
            let end = u128::from(region.origin) + u128::from(region.length);
            if u128::from(region.cursor) > end {
                self.failures.push(format!(
                    "region `{}' overflowed by {} bytes",
                    region.name,
                    u128::from(region.cursor) - end
                ));
            }
        }
        Err(bald_error::invalid_invocation(format!(
            "linker script: {}",
            self.failures.join("\n")
        )))
    }
}
/// An address below the region is invalid even if its end would fit.
pub fn check_start(region: &Region, address: u64, section: &[u8]) -> Result<()> {
    if address < region.origin {
        return Err(bald_error::invalid_invocation(format!(
            "linker script: address {address:#x} of section `{}' is not within region `{}'",
            String::from_utf8_lossy(section),
            region.name
        )));
    }
    Ok(())
}

/// No explicit or attribute-selected MEMORY region can hold a loadable output.
#[cold]
pub fn missing(section: &[u8]) -> Result<()> {
    Err(bald_error::invalid_invocation(format!(
        "linker script: no memory region specified for loadable section `{}`",
        String::from_utf8_lossy(section)
    )))
}
