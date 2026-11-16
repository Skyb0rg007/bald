use bald_binary_read::read_u32_le as rd_u32;
/// The gc precompute's per-file tables, all pure functions of the input
/// file (edges are fi-free, FDEs a flat u32 stream). Cached as one blob
/// per entry; served back as slices into the cache mmap.
#[derive(Clone, Copy)]
pub struct GcPreParts<'link> {
    pub edges: &'link [u32],
    pub offsets: &'link [u32],
    pub referenced: &'link [u64],
    pub rank: &'link [u32],
    pub pinned: &'link [u32],
    pub fdes: &'link [u32],
    pub personalities: &'link [u32],
}

impl<'link> GcPreParts<'link> {
    /// Blob layout: 24B header (nsec, nedges, nrefw, npinned, nfdew, version —
    /// all u32) then referenced u64*, edges u32*, offsets u32[nsec+1],
    /// rank u32[nrefw+1], pinned u32*, fdes u32*, personality symbol indices u32*. The u64 array comes
    /// first so an 8-aligned blob keeps it aligned.
    pub fn decode(blob: &'link [u8], want_nsec: usize, want_nrefw: usize) -> Option<Self> {
        // Revision six stores one-word (u32) edges; revision five also kept
        // local CIE pointers conditional in GNU mode. Earlier GC graphs are
        // recomputed; raw input-table records stay usable.
        if blob.len() < 24 || rd_u32(blob, 20)? != 6 || !(blob.as_ptr() as usize).is_multiple_of(8) {
            return None;
        }
        let nsec = rd_u32(blob, 0)? as usize;
        let nedges = rd_u32(blob, 4)? as usize;
        let nrefw = rd_u32(blob, 8)? as usize;
        let npinned = rd_u32(blob, 12)? as usize;
        let nfdew = rd_u32(blob, 16)? as usize;
        if nsec != want_nsec || nrefw != want_nrefw {
            return None;
        }
        let mut off = 24usize;
        let mut take = |bytes: usize| -> Option<(usize, usize)> {
            let r = (off, off.checked_add(bytes)?);
            if r.1 > blob.len() {
                return None;
            }
            off = r.1;
            Some(r)
        };
        let rf = take(nrefw.checked_mul(8)?)?;
        let e = take(nedges.checked_mul(4)?)?;
        let o = take(nsec.checked_add(1)?.checked_mul(4)?)?;
        let rk = take(nrefw.checked_add(1)?.checked_mul(4)?)?;
        let pn = take(npinned.checked_mul(4)?)?;
        let fd = take(nfdew.checked_mul(4)?)?;
        let personalities = blob.get(off..)?;
        if !personalities.len().is_multiple_of(4) {
            return None;
        }
        Some(GcPreParts {
            edges: bytemuck::cast_slice(&blob[e.0..e.1]),
            referenced: bytemuck::cast_slice(&blob[rf.0..rf.1]),
            offsets: bytemuck::cast_slice(&blob[o.0..o.1]),
            rank: bytemuck::cast_slice(&blob[rk.0..rk.1]),
            pinned: bytemuck::cast_slice(&blob[pn.0..pn.1]),
            fdes: bytemuck::cast_slice(&blob[fd.0..fd.1]),
            personalities: bytemuck::cast_slice(personalities),
        })
    }

    pub fn encode_plan(self) -> Option<GcPreEncodePlan<'link>> {
        let section_count = u32::try_from(self.offsets.len().checked_sub(1)?).ok()?;
        let edge_count = u32::try_from(self.edges.len()).ok()?;
        let referenced_count = u32::try_from(self.referenced.len()).ok()?;
        let pinned_count = u32::try_from(self.pinned.len()).ok()?;
        let fde_word_count = u32::try_from(self.fdes.len()).ok()?;
        if self.rank.len() != self.referenced.len().checked_add(1)? {
            return None;
        }
        let encoded_len = [
            self.referenced.len().checked_mul(8)?,
            self.edges.len().checked_mul(4)?,
            self.offsets.len().checked_mul(4)?,
            self.rank.len().checked_mul(4)?,
            self.pinned.len().checked_mul(4)?,
            self.fdes.len().checked_mul(4)?,
            self.personalities.len().checked_mul(4)?,
        ]
        .into_iter()
        .try_fold(24usize, usize::checked_add)?;
        Some(GcPreEncodePlan {
            parts: self,
            section_count,
            edge_count,
            referenced_count,
            pinned_count,
            fde_word_count,
            encoded_len,
        })
    }
}

/// A validated GC-precompute wire plan. Counts and total size are checked
/// together once; the writer consumes that same proof instead of repeating
/// unchecked casts and assuming a separately calculated buffer length.
#[derive(Clone, Copy)]
pub struct GcPreEncodePlan<'link> {
    parts: GcPreParts<'link>,
    section_count: u32,
    edge_count: u32,
    referenced_count: u32,
    pinned_count: u32,
    fde_word_count: u32,
    encoded_len: usize,
}

impl GcPreEncodePlan<'_> {
    pub fn encoded_len(self) -> usize {
        self.encoded_len
    }

    pub fn encode_into(self, buf: &mut [u8]) -> Option<()> {
        if buf.len() != self.encoded_len {
            return None;
        }
        buf.get_mut(0..4)?.copy_from_slice(&self.section_count.to_le_bytes());
        buf.get_mut(4..8)?.copy_from_slice(&self.edge_count.to_le_bytes());
        buf.get_mut(8..12)?.copy_from_slice(&self.referenced_count.to_le_bytes());
        buf.get_mut(12..16)?.copy_from_slice(&self.pinned_count.to_le_bytes());
        buf.get_mut(16..20)?.copy_from_slice(&self.fde_word_count.to_le_bytes());
        buf.get_mut(20..24)?.copy_from_slice(&6u32.to_le_bytes());
        let mut off = 24usize;
        let mut put = |bytes: &[u8], buf: &mut [u8]| -> Option<()> {
            let end = off.checked_add(bytes.len())?;
            buf.get_mut(off..end)?.copy_from_slice(bytes);
            off = end;
            Some(())
        };
        put(bytemuck::cast_slice(self.parts.referenced), buf)?;
        put(bytemuck::cast_slice(self.parts.edges), buf)?;
        put(bytemuck::cast_slice(self.parts.offsets), buf)?;
        put(bytemuck::cast_slice(self.parts.rank), buf)?;
        put(bytemuck::cast_slice(self.parts.pinned), buf)?;
        put(bytemuck::cast_slice(self.parts.fdes), buf)?;
        put(bytemuck::cast_slice(self.parts.personalities), buf)?;
        (off == self.encoded_len).then_some(())
    }
}
