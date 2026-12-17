//! Stop-signal delivery via signalfd.
//!
//! Signals must be blocked in every supervisor thread before any thread is
//! spawned. Children unblock their mask in pre_exec, so this mask never leaks
//! into managed processes.
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};

const STOP_SIGNALS: [Signal; 4] = [
    Signal::SIGTERM,
    Signal::SIGINT,
    Signal::SIGHUP,
    Signal::SIGQUIT,
];

/// Block stop signals in the calling thread and expose them through signalfd.
pub struct StopSignals {
    fd: SignalFd,
    previous: SigSet,
}

impl StopSignals {
    pub fn block_current_thread() -> Result<Self, String> {
        let mut set = SigSet::empty();
        for signal in STOP_SIGNALS {
            set.add(signal);
        }
        let previous = set
            .thread_swap_mask(SigmaskHow::SIG_BLOCK)
            .map_err(|e| format!("cannot block stop signals: {e}"))?;
        let fd = match SignalFd::with_flags(&set, SfdFlags::SFD_CLOEXEC) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = previous.thread_set_mask();
                return Err(format!("cannot create signal fd: {e}"));
            }
        };
        Ok(Self { fd, previous })
    }

    /// Block until one of the blocked stop signals arrives.
    pub fn wait_for_signal(&self) -> Result<Signal, String> {
        loop {
            match self.fd.read_signal() {
                Ok(Some(info)) => {
                    let number = info.ssi_signo as i32;
                    return Signal::try_from(number)
                        .map_err(|_| format!("unknown signal number {number}"));
                }
                Ok(None) => continue,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => return Err(format!("cannot read signal fd: {e}")),
            }
        }
    }
}

/// Block stop signals in the caller, then deliver each one to `on_signal`.
///
/// Call this before spawning any other thread. The listener thread inherits
/// the blocked mask from the caller.
pub fn forward_stop_signals<F>(on_signal: F) -> Result<(), String>
where
    F: Fn() + Send + 'static,
{
    let signals = StopSignals::block_current_thread()?;
    let previous = signals.previous;
    match std::thread::Builder::new()
        .name("vh-signals".into())
        .spawn(move || {
            loop {
                if signals.wait_for_signal().is_err() {
                    on_signal();
                    break;
                }
                on_signal();
            }
        }) {
        Ok(_) => Ok(()),
        Err(e) => {
            let _ = previous.thread_set_mask();
            Err(format!("cannot start signal thread: {e}"))
        }
    }
}
