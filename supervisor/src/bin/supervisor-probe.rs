//! Test-only isolation probe for the image smoke. It is not the container
//! entrypoint; `supervisor` rejects these modes.

fn main() {
    supervisor::run_probe()
}
