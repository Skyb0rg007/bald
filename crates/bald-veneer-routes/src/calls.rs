//! Call-site redirects, separate from unchanged generic branch-chain maps.

use super::VeneerRoutes;
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
use super::{ALIASED, dense, policy};
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
use rustc_hash::FxHashMap;

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[derive(Clone, Debug)]
struct Ranked {
    dense: Box<dense::DenseRoutes>,
    aliased: FxHashMap<u64, u64>,
}

#[derive(Clone, Debug)]
enum Routes {
    Maps(VeneerRoutes),
    #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
    Dense(Ranked),
}

impl Default for Routes {
    fn default() -> Self {
        Self::Maps(VeneerRoutes::default())
    }
}

/// Redirects for range-extension calls. Ordinary branch-chain lookups keep
/// their original map type and getter. On other production platforms this
/// wrapper has only the map variant, without a backend-selection branch.
#[derive(Clone, Debug, Default)]
pub struct CallRoutes {
    routes: Routes,
}

/// A statically selected lookup, without a backend test at each relocation.
pub trait Lookup: Copy {
    fn get_at(self, site: u64, offset: impl FnOnce() -> u64) -> Option<u64>;
}

impl Lookup for &VeneerRoutes {
    #[inline]
    fn get_at(self, site: u64, offset: impl FnOnce() -> u64) -> Option<u64> {
        VeneerRoutes::get_at(self, site, offset)
    }
}

// Non-AArch64 instantiations remove the entire call-route path.
impl Lookup for () {
    fn get_at(self, _: u64, _: impl FnOnce() -> u64) -> Option<u64> {
        None
    }
}

/// A zero-sized choice that borrows its lookup once in the section prologue.
pub trait Backend: Copy {
    fn absolute_fields(self) -> bool {
        false
    }
    fn compact_absolute(self) -> bool {
        false
    }
    type Routes<'a>: Lookup;
    fn prepare<'a>(self, calls: &'a CallRoutes) -> Option<Self::Routes<'a>>;
}

/// Select the data-only loop while preserving the underlying route lookup.
#[derive(Clone, Copy)]
pub struct Absolute<B>(pub B);
impl<B: Backend> Backend for Absolute<B> {
    type Routes<'a> = B::Routes<'a>;
    #[inline(always)]
    fn absolute_fields(self) -> bool {
        true
    }
    #[inline(always)]
    fn prepare(self, calls: &CallRoutes) -> Option<Self::Routes<'_>> {
        self.0.prepare(calls)
    }
}

#[derive(Clone, Copy)]
struct Maps;

impl Backend for Maps {
    type Routes<'a> = &'a VeneerRoutes;
    #[inline(always)]
    fn prepare(self, calls: &CallRoutes) -> Option<&VeneerRoutes> {
        match &calls.routes {
            Routes::Maps(maps) => Some(maps),
            #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
            Routes::Dense(_) => None,
        }
    }
}

impl Backend for () {
    type Routes<'a> = ();
    #[inline(always)]
    fn prepare(self, _: &CallRoutes) -> Option<()> {
        Some(())
    }
}

/// Runs a section with one concrete backend, chosen before its loop.
pub trait Visitor {
    type Output;
    fn apply(self, backend: impl Backend) -> Self::Output;
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[derive(Clone, Copy)]
struct RankedLookup<'a>(&'a Ranked);

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[derive(Clone, Copy)]
struct RankedBackend;

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
impl Backend for RankedBackend {
    #[inline(always)]
    fn compact_absolute(self) -> bool {
        true
    }
    type Routes<'a> = RankedLookup<'a>;
    #[inline(always)]
    fn prepare(self, calls: &CallRoutes) -> Option<RankedLookup<'_>> {
        match &calls.routes {
            Routes::Dense(ranked) => Some(RankedLookup(ranked)),
            Routes::Maps(_) => None,
        }
    }
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
impl Lookup for RankedLookup<'_> {
    #[inline]
    fn get_at(self, site: u64, offset: impl FnOnce() -> u64) -> Option<u64> {
        match self.0.dense.get(site) {
            Some(ALIASED) => self.0.aliased.get(&offset()).copied(),
            route => route,
        }
    }
}

impl CallRoutes {
    /// Select once per section; map sections call the original getter directly.
    pub fn visit<V: Visitor>(&self, visitor: V) -> V::Output {
        match &self.routes {
            Routes::Maps(_) => visitor.apply(Maps),
            #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
            Routes::Dense(_) => visitor.apply(RankedBackend),
        }
    }

    /// Prefer bounded ranked rows only for cache-heavy aligned calls on a
    /// fully occupied compact homogeneous pool with a known shared cache.
    pub fn from_parts<P: AsRef<[(u64, u64)]> + Sync>(parts: &[P]) -> Self {
        #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
        if policy::preferred(parts)
            && let Some(dense) = dense::DenseRoutes::from_parts(parts)
        {
            return Self::from_dense(dense);
        }
        Self {
            routes: Routes::Maps(VeneerRoutes::from_parts(parts)),
        }
    }

    #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
    fn from_dense(dense: dense::DenseRoutes) -> Self {
        Self {
            routes: Routes::Dense(Ranked {
                dense: Box::new(dense),
                aliased: FxHashMap::default(),
            }),
        }
    }

    /// Add file-offset routes for sites shared by OVERLAY members.
    #[must_use]
    pub fn with_aliased(self, aliased: impl IntoIterator<Item = (u64, u64)>) -> Self {
        let routes = match self.routes {
            Routes::Maps(maps) => Routes::Maps(maps.with_aliased(aliased)),
            #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
            Routes::Dense(mut ranked) => {
                ranked.aliased = aliased.into_iter().collect();
                Routes::Dense(ranked)
            }
        };
        Self { routes }
    }

    #[inline]
    pub fn get_at(&self, site: u64, offset: impl FnOnce() -> u64) -> Option<u64> {
        match &self.routes {
            Routes::Maps(maps) => maps.get_at(site, offset),
            #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
            Routes::Dense(ranked) => match ranked.dense.get(site) {
                Some(ALIASED) => ranked.aliased.get(&offset()).copied(),
                route => route,
            },
        }
    }

    #[inline]
    pub fn get(&self, site: u64) -> Option<u64> {
        match &self.routes {
            Routes::Maps(maps) => maps.get(site),
            #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
            Routes::Dense(ranked) => ranked.dense.get(site),
        }
    }

    pub fn len(&self) -> usize {
        match &self.routes {
            Routes::Maps(maps) => maps.len(),
            #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
            Routes::Dense(ranked) => ranked.dense.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
        {
            let (maps, dense) = match &self.routes {
                Routes::Maps(maps) => (Some(maps), None),
                Routes::Dense(ranked) => (None, Some(ranked.dense.as_ref())),
            };
            maps.into_iter()
                .flat_map(VeneerRoutes::iter)
                .chain(dense.into_iter().flat_map(dense::DenseRoutes::iter))
        }
        #[cfg(not(any(test, all(target_os = "linux", target_arch = "x86_64"))))]
        {
            let Routes::Maps(maps) = &self.routes;
            maps.iter()
        }
    }

    /// Replace values, drop omitted sites and discard aliased side routes.
    pub fn filter_map(&self, f: impl Fn(u64, u64) -> Option<u64> + Sync) -> Self {
        let maps = match &self.routes {
            Routes::Maps(maps) => maps.filter_map(f),
            #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
            Routes::Dense(ranked) => {
                let pairs: Vec<_> = ranked
                    .dense
                    .iter()
                    .filter_map(|(site, value)| f(site, value).map(|value| (site, value)))
                    .collect();
                VeneerRoutes::from_pairs(&pairs)
            }
        };
        Self {
            routes: Routes::Maps(maps),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CallRoutes;
    use crate::ALIASED;

    struct Query<'a>(&'a CallRoutes, u64, u64);
    impl super::Visitor for Query<'_> {
        type Output = (Option<u64>, usize);
        fn apply(self, backend: impl super::Backend) -> Self::Output {
            use super::Lookup;
            let routes = backend.prepare(self.0).unwrap();
            let calls = std::cell::Cell::new(0);
            let result = routes.get_at(self.1, || {
                calls.set(calls.get() + 1);
                self.2
            });
            (result, calls.get())
        }
    }

    #[test]
    fn section_dispatch_preserves_maps_ranked_routes_and_lazy_aliases() {
        use super::Backend;
        assert_eq!(std::mem::size_of::<super::Maps>(), 0);
        assert_eq!(std::mem::size_of::<super::RankedBackend>(), 0);
        let mut pairs: Vec<_> = (0..70_000u64).map(|site| (site * 4, site)).collect();
        pairs[0].1 = ALIASED;
        let maps = CallRoutes {
            routes: super::Routes::Maps(crate::VeneerRoutes::from_pairs(&pairs)),
        };
        let ranked =
            CallRoutes::from_dense(super::dense::DenseRoutes::from_parts(&[&pairs]).unwrap());
        assert!(super::Maps.prepare(&ranked).is_none());
        assert!(super::RankedBackend.prepare(&maps).is_none());
        for routes in [maps, ranked] {
            let routes = routes.with_aliased([(17, 42)]);
            assert_eq!(routes.visit(Query(&routes, 4, 17)), (Some(1), 0));
            assert_eq!(routes.visit(Query(&routes, 0, 17)), (Some(42), 1));
            assert_eq!(routes.visit(Query(&routes, 0, 18)), (None, 1));
            assert_eq!(routes.visit(Query(&routes, 70_000 * 4, 17)), (None, 0));
        }
    }

    #[test]
    fn optional_dense_backend_preserves_the_legacy_container_footprint() {
        type Map = rustc_hash::FxHashMap<u64, u64>;
        assert_eq!(
            std::mem::size_of::<CallRoutes>(),
            std::mem::size_of::<(Vec<Map>, Map)>()
        );
    }

    #[test]
    fn dense_calls_preserve_duplicates_holes_aliases_and_filtering() {
        let mut pairs: Vec<_> = (0..200_003u64)
            .map(|i| (0x40_0000 + (i % 70_001) * 8, i))
            .collect();
        pairs.push((0x40_0000, ALIASED));
        let parts = [
            &pairs[..1],
            &pairs[1..1007],
            &pairs[0..0],
            &pairs[1007..70_003],
            &pairs[70_003..],
        ];
        let expected: std::collections::HashMap<_, _> = pairs.iter().copied().collect();
        for workers in [1, 4, 16] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .unwrap();
            pool.install(|| {
                let dense = super::dense::DenseRoutes::from_parts(&parts).unwrap();
                let routes = CallRoutes::from_dense(dense).with_aliased([(99, 123)]);
                assert!(matches!(&routes.routes, super::Routes::Dense(_)));
                assert_eq!(routes.len(), expected.len());
                assert!(!routes.is_empty());
                assert_eq!(
                    routes.iter().collect::<std::collections::HashMap<_, _>>(),
                    expected
                );
                for (&site, &target) in &expected {
                    assert_eq!(routes.get(site), Some(target));
                }
                for absent in [0, 0x3f_ffff, 0x40_0001, 0x40_0004, u64::MAX] {
                    assert_eq!(routes.get(absent), None);
                }
                assert_eq!(routes.get_at(0x40_0000, || 99), Some(123));
                assert_eq!(routes.get_at(0x40_0000, || 100), None);
                let filtered = routes.filter_map(|_, target| {
                    (target != ALIASED && target & 1 == 0).then_some(target ^ 0x55)
                });
                let expected: std::collections::HashMap<_, _> = expected
                    .iter()
                    .filter_map(|(&site, &target)| {
                        (target != ALIASED && target & 1 == 0).then_some((site, target ^ 0x55))
                    })
                    .collect();
                assert_eq!(
                    filtered.iter().collect::<std::collections::HashMap<_, _>>(),
                    expected
                );
            });
        }
    }

    #[test]
    fn sparse_or_unaligned_call_sites_keep_bounded_maps() {
        for pairs in [
            (0..70_000u64)
                .map(|i| ((i % 3) << 60, i))
                .collect::<Vec<_>>(),
            (0..70_000u64)
                .map(|i| (i * 4 + u64::from(i == 3), i))
                .collect(),
        ] {
            assert!(super::dense::DenseRoutes::from_parts(&[&pairs]).is_none());
            let routes = CallRoutes::from_parts(&[&pairs]);
            assert!(matches!(&routes.routes, super::Routes::Maps(_)));
            let expected: std::collections::HashMap<_, _> = pairs.into_iter().collect();
            assert_eq!(
                routes.iter().collect::<std::collections::HashMap<_, _>>(),
                expected
            );
        }
    }

    #[test]
    fn dense_routes_preserve_the_full_destination_range() {
        for (low, high) in [
            (0, 0),
            (ALIASED, ALIASED),
            (0x1_0000_0000, 0x2_0000_0000),
            (u64::MAX - 100, u64::MAX - 1),
            (0, u64::MAX - 1),
        ] {
            let pairs: Vec<_> = (0..70_000u64)
                .map(|i| {
                    (
                        0x40_0000 + i * 4,
                        match i % 3 {
                            0 => low,
                            1 => high,
                            _ => ALIASED,
                        },
                    )
                })
                .collect();
            let routes =
                CallRoutes::from_dense(super::dense::DenseRoutes::from_parts(&[&pairs]).unwrap());
            assert_eq!(
                routes.iter().collect::<std::collections::HashMap<_, _>>(),
                pairs.iter().copied().collect()
            );
            for &(site, target) in &pairs {
                assert_eq!(routes.get(site), Some(target));
            }
        }
    }
}
