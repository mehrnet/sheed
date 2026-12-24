//! Lock helpers that keep long-lived in-memory state available after a panic.

use std::sync::{Mutex, MutexGuard, PoisonError};

/// Lock `mutex`, recovering its value if an earlier holder panicked.
///
/// Most locks guarded here protect caches, metrics, session registries, or
/// bounded logs. A panic in one request must not poison those structures and
/// take down every later request.
pub(crate) fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_after_the_lock_was_poisoned() {
        let mutex = Mutex::new(1u32);
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut guard = mutex.lock().unwrap();
            *guard = 2;
            panic!("simulated holder panic");
        }));
        assert!(poisoned.is_err());
        assert_eq!(*lock_or_recover(&mutex), 2);
    }
}
