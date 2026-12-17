//! Counting permit set bounding simultaneous gate handlers.
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct Limiter {
    active: Arc<AtomicUsize>,
    max: usize,
}

pub struct Permit {
    active: Arc<AtomicUsize>,
}

impl Limiter {
    pub fn new(max: usize) -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            max: max.max(1),
        }
    }

    pub fn try_acquire(&self) -> Option<Permit> {
        let mut current = self.active.load(Ordering::Relaxed);
        loop {
            if current >= self.max {
                return None;
            }
            match self.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(Permit {
                        active: Arc::clone(&self.active),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_up_to_max_then_rejects_and_recovers() {
        let limiter = Limiter::new(2);
        let a = limiter.try_acquire().expect("first");
        let b = limiter.try_acquire().expect("second");
        assert!(limiter.try_acquire().is_none());
        drop(b);
        let _c = limiter.try_acquire().expect("released slot");
        drop(a);
    }
}
