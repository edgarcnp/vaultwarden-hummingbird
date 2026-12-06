//! Thin entrypoint for the `supervisor` binary. Boot and health-check
//! behavior live in the library; isolation probes live in `supervisor-probe`.

fn main() {
    supervisor::run()
}
