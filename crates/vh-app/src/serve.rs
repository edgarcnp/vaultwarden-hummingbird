//! Optional tailscale serve configuration and verification for boot.
use std::time::Instant;

use vh_domain::config::Settings;
use vh_domain::ctx::Cancel;
use vh_domain::process::ProcessHost;

use crate::services::{self, Programs};
use crate::supervise_support::{
    TempFile, Timeouts, log, run_bounded, run_bounded_capture, stage_path,
};

pub(crate) fn serve(
    settings: &Settings,
    host: &dyn ProcessHost,
    programs: &Programs,
    timeouts: &Timeouts,
    cancel: &Cancel,
) -> Result<(), i32> {
    let cancel = cancel.clone();
    let deadline = Instant::now() + timeouts.serve;
    if let Some(clear) = services::tailscale_serve_clear_spec(settings, programs) {
        let left = deadline.saturating_duration_since(Instant::now());
        if !left.is_zero() {
            let _ = run_bounded(host, &clear, left, &cancel);
        }
    }
    let left = deadline.saturating_duration_since(Instant::now());
    let serve_spec = services::tailscale_serve_spec(settings, programs);
    if left.is_zero() || !run_bounded(host, &serve_spec, left, &cancel) {
        log("tailscale serve failed");
        return Err(if cancel.is_cancelled() { 0 } else { 1 });
    }
    let target = format!("http://127.0.0.1:{}", settings.vault_port());
    let mut verified = false;
    for _ in 0..3 {
        if cancel.is_cancelled() || Instant::now() >= deadline {
            break;
        }
        let Ok(out_path) = stage_path(settings.layout(), "serve-status") else {
            break;
        };
        let temp = TempFile::new(out_path.clone());
        let spec = services::tailscale_serve_status_spec(settings, programs, out_path);
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if let Some(status) = run_bounded_capture(host, &spec, left, &cancel)
            && status.contains(&target)
        {
            verified = true;
            drop(temp);
            break;
        }
        drop(temp);
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(timeouts.serve_retry_delay.min(left));
    }
    if !verified {
        log("tailscale serve status did not show the vault target");
        return Err(if cancel.is_cancelled() { 0 } else { 1 });
    }
    Ok(())
}
