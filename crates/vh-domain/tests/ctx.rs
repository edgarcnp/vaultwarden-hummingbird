use std::time::{Duration, Instant};
use vh_domain::ctx::{Cancel, Cancelled, Ctx};
use vh_domain::time::{Clock, Timestamp};

struct FrozenClock(Timestamp);

impl Clock for FrozenClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

#[test]
fn fresh_context_is_usable() {
    let ctx = Ctx::timeout(Duration::from_secs(30), Cancel::new());
    assert_eq!(ctx.check(), Ok(()));
    assert!(!ctx.is_cancelled());
    let remaining = ctx.remaining().expect("bounded");
    assert!(remaining <= Duration::from_secs(30));
    assert!(remaining > Duration::from_secs(25));
}

#[test]
fn unbounded_context_has_no_deadline() {
    let ctx = Ctx::unbounded(Cancel::new());
    assert_eq!(ctx.check(), Ok(()));
    assert!(ctx.remaining().is_none());
}

#[test]
fn cancellation_is_shared_and_sticky() {
    let cancel = Cancel::new();
    let ctx = Ctx::unbounded(cancel.clone());
    assert_eq!(ctx.check(), Ok(()));
    cancel.cancel();
    assert!(cancel.is_cancelled());
    assert!(ctx.is_cancelled());
    assert_eq!(ctx.check(), Err(Cancelled));
}

#[test]
fn past_deadline_refuses_work_even_without_cancel() {
    let deadline = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("past instant");
    let ctx = Ctx::at(deadline, Cancel::new());
    assert_eq!(ctx.check(), Err(Cancelled));
    assert_eq!(ctx.remaining(), Some(Duration::ZERO));
}

#[test]
fn scoped_context_inherits_cancel_but_narrows_deadline() {
    let cancel = Cancel::new();
    let parent = Ctx::timeout(Duration::from_secs(60), cancel.clone());
    let child = parent.with_timeout(Duration::from_millis(10));
    assert!(child.remaining().expect("bounded") <= Duration::from_millis(10));
    cancel.cancel();
    assert_eq!(child.check(), Err(Cancelled));
}

#[test]
fn timestamps_are_unix_seconds_and_saturate() {
    let clock = FrozenClock(Timestamp::from_unix(1_700_000_000));
    let now = clock.now();
    assert_eq!(now.as_unix(), 1_700_000_000);
    assert_eq!(now.plus(Duration::from_secs(30)).as_unix(), 1_700_000_030);
    let later = Timestamp::from_unix(1_700_000_100);
    assert_eq!(later.since(now), Some(Duration::from_secs(100)));
    assert_eq!(now.since(later), None);
    assert_eq!(now.as_unix().saturating_sub(u64::MAX), 0);
}

#[test]
fn oversized_timeouts_saturate_without_panicking() {
    let ctx = Ctx::timeout(Duration::MAX, Cancel::new());
    assert_eq!(ctx.check(), Ok(()));
    assert!(
        ctx.remaining().is_none(),
        "an unrepresentable deadline is unbounded"
    );
    let child = Ctx::unbounded(Cancel::new()).with_timeout(Duration::MAX);
    assert_eq!(child.check(), Ok(()));
    assert!(child.remaining().is_none());
}
