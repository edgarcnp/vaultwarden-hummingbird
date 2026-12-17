//! Pure SQLite backup manifest, lineage, and tick/restore planning.

mod lineage;
mod manifest;
mod plan;

pub use lineage::{LINEAGE_HEADER, LineageVerdict, decode_lineage, encode_lineage, verdict};
pub use manifest::{BACKUP_MANIFEST_HEADER, BackupEntry, BackupId, BackupManifest};
pub use plan::{
    AfterCandidate, CandidateVerdict, DumpFingerprint, DumpUpload, RestorePlan, TickError,
    TickInput, TickOutcome, TickPlan, adopt_generation, after_candidate, plan_restore, plan_tick,
};
