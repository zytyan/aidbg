use std::collections::BTreeMap;

// These caches are bounded. Hits take one tree lookup, eviction scans ages
// only when a new key arrives at capacity.
pub(super) struct Recent<K, T> {
    entries: BTreeMap<K, (u64, T)>,
    clock: u64,
}
impl<K, T> Default for Recent<K, T> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            clock: 0,
        }
    }
}
impl<K: Ord + Clone, T> Recent<K, T> {
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
    pub(super) fn get(&mut self, key: &K) -> Option<&T> {
        let (age, v) = self.entries.get_mut(key)?;
        self.clock = self.clock.saturating_add(1);
        *age = self.clock;
        Some(v)
    }
    pub(super) fn put(&mut self, key: K, value: T, limit: usize) {
        if self.get(&key).is_some() {
            return;
        }
        if self.entries.len() >= limit
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.0)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest);
        }
        self.clock = self.clock.saturating_add(1);
        self.entries.insert(key, (self.clock, value));
    }
}
#[test]
fn retains_hot_low_address() {
    let mut c = Recent::default();
    c.put(1, 1, 2);
    c.put(2, 2, 2);
    assert_eq!(c.get(&1), Some(&1));
    c.put(3, 3, 2);
    assert!(c.get(&2).is_none());
}
