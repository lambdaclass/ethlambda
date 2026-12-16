//! A bounded count of live tracking entries, taken and returned without a
//! lock: the one counter every holder shares is what keeps their total at or
//! below the bound, whatever they do side by side.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// At most `capacity` [`Permit`]s at once.
#[derive(Debug)]
pub(crate) struct Budget {
    used: Arc<AtomicUsize>,
    capacity: usize,
}

impl Budget {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            used: Arc::default(),
            capacity,
        }
    }

    /// One entry, unless every one is taken.
    pub(crate) fn reserve(&self) -> Option<Permit> {
        self.used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                (used < self.capacity).then_some(used + 1)
            })
            .ok()
            .map(|_| Permit(self.used.clone()))
    }

    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }
}

/// One entry of a [`Budget`], returned when dropped. Moved, never copied: an
/// entry handed from one holder to the next is not free in between.
#[derive(Debug)]
pub(crate) struct Permit(Arc<AtomicUsize>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Threads taking and returning entries side by side never hold more than
    /// the bound between them, and all of it is free once they are done.
    #[test]
    fn concurrent_holders_never_exceed_the_bound() {
        const CAPACITY: usize = 8;
        let budget = Budget::new(CAPACITY);
        let held = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..2_000 {
                        let permits: Vec<Permit> =
                            (0..CAPACITY).filter_map(|_| budget.reserve()).collect();
                        let now = held.fetch_add(permits.len(), Ordering::SeqCst) + permits.len();
                        assert!(now <= CAPACITY, "{now} held");
                        held.fetch_sub(permits.len(), Ordering::SeqCst);
                        drop(permits);
                    }
                });
            }
        });
        assert_eq!(budget.used(), 0);
        let all: Vec<_> = (0..CAPACITY).map(|_| budget.reserve().unwrap()).collect();
        assert!(budget.reserve().is_none());
        drop(all);
        assert!(budget.reserve().is_some());
    }
}
