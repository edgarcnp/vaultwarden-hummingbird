use nix::sys::signal::{Signal, raise};
use vh_platform::signals::StopSignals;

#[test]
fn blocked_stop_signals_are_readable_from_signalfd_in_the_same_thread() {
    let signals = StopSignals::block_current_thread().expect("block signals");
    raise(Signal::SIGTERM).expect("raise SIGTERM");
    assert_eq!(signals.wait_for_signal(), Ok(Signal::SIGTERM));
    raise(Signal::SIGINT).expect("raise SIGINT");
    assert_eq!(signals.wait_for_signal(), Ok(Signal::SIGINT));
}
