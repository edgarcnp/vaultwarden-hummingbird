//! The supervised payload children: tailscaled + the tailscale CLI
//! ([`tailscale`]) and the vaultwarden server ([`vaultwarden`]).

mod tailscale;
mod vaultwarden;

pub(crate) use tailscale::TAILSCALED_CREDS;
pub use tailscale::{spawn_tailscaled, tailscale_serve, tailscale_up};
pub(crate) use vaultwarden::VAULT_CREDENTIALS;
pub use vaultwarden::run_vaultwarden;
