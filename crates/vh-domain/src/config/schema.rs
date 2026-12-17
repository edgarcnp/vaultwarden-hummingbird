/// How a schema value is parsed and validated.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Bool,
    Port,
    Seconds { min: u64, max: u64 },
    Count { min: u64, max: u64 },
    Text,
    Hostname,
    Endpoint,
    Bucket,
    Prefix,
    Choice(&'static [&'static str]),
    ContainedPath,
    Service,
}

/// One declared configuration key.
#[derive(Clone, Copy, Debug)]
pub struct KeyDef {
    pub name: &'static str,
    pub kind: Kind,
    pub default: Option<&'static str>,
    pub secret: bool,
    pub summary: &'static str,
}

/// The complete supervisor key universe. Sorted by name; kept exhaustive by test.
pub const SCHEMA: &[KeyDef] = &[
    KeyDef {
        name: "VH_BACKUP_ADOPT",
        kind: Kind::Bool,
        default: Some("false"),
        secret: false,
        summary: "Adopt the bucket's newest backup generation for a non-empty database.",
    },
    KeyDef {
        name: "VH_BACKUP_ENABLED",
        kind: Kind::Bool,
        default: Some("false"),
        secret: false,
        summary: "Enable periodic SQLite dumps to S3.",
    },
    KeyDef {
        name: "VH_BACKUP_INTERVAL",
        kind: Kind::Seconds {
            min: 1,
            max: 604_800,
        },
        default: Some("21600"),
        secret: false,
        summary: "Seconds between database dumps.",
    },
    KeyDef {
        name: "VH_BACKUP_KEEP",
        kind: Kind::Count { min: 1, max: 1000 },
        default: Some("3"),
        secret: false,
        summary: "Number of database dumps retained.",
    },
    KeyDef {
        name: "VH_BACKUP_RESTORE",
        kind: Kind::Bool,
        default: Some("false"),
        secret: false,
        summary: "Restore the newest usable dump into an empty database at boot.",
    },
    KeyDef {
        name: "VH_GATE_PORT",
        kind: Kind::Port,
        default: Some("8080"),
        secret: false,
        summary: "Public health-gate listen port.",
    },
    KeyDef {
        name: "VH_S3_ACCESS_KEY",
        kind: Kind::Text,
        default: None,
        secret: true,
        summary: "S3 access key id.",
    },
    KeyDef {
        name: "VH_S3_ALLOW_HTTP",
        kind: Kind::Bool,
        default: Some("false"),
        secret: false,
        summary: "Permit plaintext HTTP to a non-loopback S3 endpoint.",
    },
    KeyDef {
        name: "VH_S3_BUCKET",
        kind: Kind::Bucket,
        default: None,
        secret: false,
        summary: "S3 bucket name.",
    },
    KeyDef {
        name: "VH_S3_CA_FILE",
        kind: Kind::ContainedPath,
        default: None,
        secret: false,
        summary: "PEM CA bundle inside /state/control.",
    },
    KeyDef {
        name: "VH_S3_ENDPOINT",
        kind: Kind::Endpoint,
        default: None,
        secret: false,
        summary: "S3 endpoint origin (https required unless loopback or allowed).",
    },
    KeyDef {
        name: "VH_S3_PATH_STYLE",
        kind: Kind::Bool,
        default: Some("true"),
        secret: false,
        summary: "Use path-style bucket addressing.",
    },
    KeyDef {
        name: "VH_S3_PREFIX",
        kind: Kind::Prefix,
        default: None,
        secret: false,
        summary: "Bucket key prefix.",
    },
    KeyDef {
        name: "VH_S3_REGION",
        kind: Kind::Text,
        default: Some("auto"),
        secret: false,
        summary: "SigV4 region.",
    },
    KeyDef {
        name: "VH_S3_SECRET_KEY",
        kind: Kind::Text,
        default: None,
        secret: true,
        summary: "S3 secret access key.",
    },
    KeyDef {
        name: "VH_S3_SYNC_INTERVAL",
        kind: Kind::Seconds {
            min: 0,
            max: 604_800,
        },
        default: Some("3600"),
        secret: false,
        summary: "Seconds between state-sync pushes; 0 disables periodic pushes.",
    },
    KeyDef {
        name: "VH_SINGLE_UID",
        kind: Kind::Bool,
        default: Some("false"),
        secret: false,
        summary: "Run children as the supervisor uid/gid; process env only.",
    },
    KeyDef {
        name: "VH_TAILSCALE_AUTHKEY",
        kind: Kind::Text,
        default: None,
        secret: true,
        summary: "Tailscale auth key for first join.",
    },
    KeyDef {
        name: "VH_TAILSCALE_HOSTNAME",
        kind: Kind::Hostname,
        default: Some("vaultwarden-hummingbird"),
        secret: false,
        summary: "Tailscale node hostname.",
    },
    KeyDef {
        name: "VH_TAILSCALE_SERVE",
        kind: Kind::Bool,
        default: Some("true"),
        secret: false,
        summary: "Publish the vault over tailnet HTTPS.",
    },
    KeyDef {
        name: "VH_TAILSCALE_SERVICE",
        kind: Kind::Service,
        default: None,
        secret: false,
        summary: "Optional Tailscale service reference (svc:name).",
    },
    KeyDef {
        name: "VH_TAILSCALE_STATE",
        kind: Kind::Choice(&["file", "memory"]),
        default: Some("file"),
        secret: false,
        summary: "Node identity persistence mode.",
    },
    KeyDef {
        name: "VH_TAILSCALE_USERSPACE",
        kind: Kind::Bool,
        default: Some("true"),
        secret: false,
        summary: "Use userspace networking rather than TUN.",
    },
    KeyDef {
        name: "VH_VAULT_PORT",
        kind: Kind::Port,
        default: None,
        secret: false,
        summary: "Loopback Vaultwarden port; defaults to gate port + 1.",
    },
];

/// Keys that may only be set in the process environment, never the env file.
pub(crate) const PROCESS_ONLY_KEYS: &[&str] = &["VH_SINGLE_UID"];

/// Keys that activate S3 configuration when present and non-empty.
pub(crate) const S3_KEYS: &[&str] = &[
    "VH_S3_ACCESS_KEY",
    "VH_S3_ALLOW_HTTP",
    "VH_S3_BUCKET",
    "VH_S3_CA_FILE",
    "VH_S3_ENDPOINT",
    "VH_S3_PATH_STYLE",
    "VH_S3_PREFIX",
    "VH_S3_REGION",
    "VH_S3_SECRET_KEY",
    "VH_S3_SYNC_INTERVAL",
];

/// Child environment names the supervisor pins or considers unsafe to inherit.
pub(crate) const RESERVED_CHILD_KEYS: &[&str] = &[
    "DATABASE_URL",
    "DATA_FOLDER",
    "PATH",
    "ROCKET_ADDRESS",
    "ROCKET_PORT",
    "WEB_VAULT_ENABLED",
    "WEB_VAULT_FOLDER",
];

pub(crate) fn schema_def(name: &str) -> Option<&'static KeyDef> {
    SCHEMA.iter().find(|def| def.name == name)
}
