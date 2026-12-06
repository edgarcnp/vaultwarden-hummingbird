//! DB backup knob resolution (SUPERVISOR_DB_BACKUP*): builds a
//! [`DbBackupConfig`] from the env/file layer. Periodic dumps arm
//! independently and degrade to disabled on misconfiguration; an explicit
//! boot restore or lineage adoption refuses the boot instead, because
//! silently booting fresh would hide both the request and the backups.

use std::time::Duration;

use super::super::consts::{
    BACKUP_INTERVAL_DEFAULT, BACKUP_KEEP_DEFAULT, BACKUP_STAGING, MAX_BACKUP_KEEP,
    MAX_INTERVAL_SECS, SUPERVISOR_STATE,
};
use super::super::dburl;
use super::super::env::{parse_count, parse_flag};
use super::super::sync::SyncConfig;
use super::spec::DbBackupConfig;
use crate::util::log;

/// Resolve `SUPERVISOR_DB_BACKUP*` from the merged knob layer and the vault's
/// DB URL.
///
/// `Ok(None)` = dumps/restore/adopt are all off, or a periodic-only setup
/// degraded to disabled. `Err` = an explicit restore or adoption cannot be
/// satisfied: the caller must refuse the boot rather than start fresh, or
/// the next boot would adopt the fresh database over the real backups.
pub(crate) fn resolve_backup(
    knob: &dyn Fn(&str, &str) -> String,
    sync: Option<&SyncConfig>,
    db_url: Option<String>,
) -> anyhow::Result<Option<DbBackupConfig>> {
    let periodic = parse_flag(
        "SUPERVISOR_DB_BACKUP",
        &knob("SUPERVISOR_DB_BACKUP", ""),
        false,
    );
    let restore = parse_flag(
        "SUPERVISOR_DB_BACKUP_RESTORE",
        &knob("SUPERVISOR_DB_BACKUP_RESTORE", ""),
        false,
    );
    let adopt = parse_flag(
        "SUPERVISOR_DB_BACKUP_ADOPT",
        &knob("SUPERVISOR_DB_BACKUP_ADOPT", ""),
        false,
    );
    if !periodic && !restore && !adopt {
        return Ok(None);
    }
    // A restore or adoption is an explicit operator request for the
    // bucket's state. Degrading it to "disabled" would boot a fresh DB and
    // make the request invisible; refuse the boot instead.
    let explicit = restore || adopt;
    let Some(sync) = sync else {
        if explicit {
            anyhow::bail!(
                "SUPERVISOR_DB_BACKUP_RESTORE/ADOPT is set but SUPERVISOR_S3_* is \
                 unusable; refusing to start without the requested backup source"
            );
        }
        log::err(
            "config: SUPERVISOR_DB_BACKUP* set without SUPERVISOR_S3_REMOTE and \
             SUPERVISOR_S3_ACCESS_KEY_ID/SECRET_ACCESS_KEY; backup disabled",
        );
        return Ok(None);
    };

    // The vault's sqlite DB: explicit VAULTWARDEN_DATABASE_URL (vaultwarden
    // is built for sqlite only), else vaultwarden's own default (sqlite
    // under DATA_FOLDER, which the image pins to /data).
    let db_path = match db_url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        Some(url) => match dburl::sqlite_path(url) {
            Some(path) => path,
            None => {
                let scheme = dburl::scheme_for_log(url);
                if explicit {
                    anyhow::bail!(
                        "VAULTWARDEN_DATABASE_URL scheme '{}' is not a usable sqlite path; \
                         refusing to start while a restore/adoption is requested",
                        log::sanitize(&scheme)
                    );
                }
                if scheme == "sqlite" {
                    log::err(
                        "config: VAULTWARDEN_DATABASE_URL names an empty sqlite path; \
                         backup disabled",
                    );
                } else {
                    log::err(&format!(
                        "config: VAULTWARDEN_DATABASE_URL scheme '{}' is not sqlite (the \
                         image builds sqlite only); backup disabled",
                        log::sanitize(&scheme)
                    ));
                }
                return Ok(None);
            }
        },
        None => {
            log::info(
                "config: no VAULTWARDEN_DATABASE_URL; backup assumes the default sqlite DB at /data/db.sqlite3",
            );
            "/data/db.sqlite3".to_string()
        }
    };

    let raw_interval = knob("SUPERVISOR_DB_BACKUP_INTERVAL", "");
    let secs = match parse_count(
        "SUPERVISOR_DB_BACKUP_INTERVAL",
        &raw_interval,
        BACKUP_INTERVAL_DEFAULT,
    ) {
        0 => {
            log::err("config: SUPERVISOR_DB_BACKUP_INTERVAL=0; using default");
            BACKUP_INTERVAL_DEFAULT
        }
        s if s > MAX_INTERVAL_SECS => {
            log::err(&format!(
                "config: SUPERVISOR_DB_BACKUP_INTERVAL={s} exceeds the \
                 {MAX_INTERVAL_SECS}-second cap; using default"
            ));
            BACKUP_INTERVAL_DEFAULT
        }
        s => s,
    };

    let raw_keep = knob("SUPERVISOR_DB_BACKUP_KEEP", "");
    let keep = match parse_count("SUPERVISOR_DB_BACKUP_KEEP", &raw_keep, BACKUP_KEEP_DEFAULT) {
        0 => {
            log::err(
                "config: SUPERVISOR_DB_BACKUP_KEEP=0 would delete every backup; using default",
            );
            BACKUP_KEEP_DEFAULT
        }
        k if k > MAX_BACKUP_KEEP => {
            log::err(&format!(
                "config: SUPERVISOR_DB_BACKUP_KEEP={k} exceeds the {MAX_BACKUP_KEEP}-entry \
                 cap (the manifest must stay readable); using default"
            ));
            BACKUP_KEEP_DEFAULT
        }
        k => k,
    };

    Ok(Some(DbBackupConfig {
        sync: sync.clone(),
        db_path,
        periodic,
        interval: Duration::from_secs(secs),
        keep: keep as usize,
        restore,
        adopt,
        staging: BACKUP_STAGING.to_string(),
        state_dir: SUPERVISOR_STATE.to_string(),
    }))
}

#[cfg(test)]
mod tests {
    //! Backup enablement, knob degradation, and DB URL handling.

    use std::collections::BTreeMap;
    use std::time::Duration;

    use super::super::spec::DbBackupConfig;
    use super::*;

    /// S3 knobs shared by the resolver test cases.
    const S3_KNOBS: &[(&str, &str)] = &[
        ("SUPERVISOR_S3_REMOTE", "r2:vw-state"),
        ("SUPERVISOR_S3_ACCESS_KEY_ID", "id"),
        ("SUPERVISOR_S3_SECRET_ACCESS_KEY", "secret"),
        ("SUPERVISOR_S3_ENDPOINT", "https://s3.example.invalid"),
    ];

    /// Build a backup config from an explicit knob map, preserving a
    /// fail-closed resolution error; the process env is never touched.
    fn try_resolved(vars: &[(&str, &str)]) -> anyhow::Result<Option<DbBackupConfig>> {
        try_resolved_with_url(vars, None)
    }

    /// Like [`try_resolved`], with the vault's DB URL injected.
    fn try_resolved_with_url(
        vars: &[(&str, &str)],
        db_url: Option<&str>,
    ) -> anyhow::Result<Option<DbBackupConfig>> {
        let map: BTreeMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let sync = crate::config::sync::resolve_sync(&|key, default| {
            map.get(key)
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| default.to_string())
        });
        resolve_backup(
            &|key, default| {
                map.get(key)
                    .filter(|v| !v.is_empty())
                    .cloned()
                    .unwrap_or_else(|| default.to_string())
            },
            sync.as_ref(),
            db_url.map(str::to_string),
        )
    }

    /// Build a backup config from an explicit knob map; the process env is
    /// never touched. Panics on a fail-closed resolution error.
    fn resolved(vars: &[(&str, &str)]) -> Option<DbBackupConfig> {
        try_resolved(vars).expect("config resolves")
    }

    /// Like [`resolved`], with the vault's DB URL injected.
    fn resolved_with_url(vars: &[(&str, &str)], db_url: &str) -> Option<DbBackupConfig> {
        try_resolved_with_url(vars, Some(db_url)).expect("config resolves")
    }

    #[test]
    fn disabled_by_default_and_by_bad_flags() {
        assert!(resolved(S3_KNOBS).is_none());
        assert!(resolved(&[("SUPERVISOR_DB_BACKUP", "true")]).is_none());
        // invalid flag values degrade to disabled (warn only)
        assert!(
            resolved(&[
                S3_KNOBS[0],
                S3_KNOBS[1],
                S3_KNOBS[2],
                ("SUPERVISOR_DB_BACKUP", "definitely")
            ])
            .is_none()
        );
    }

    #[test]
    fn requires_s3_state_sync() {
        // Periodic-only backup degrades to disabled.
        assert!(resolved(&[("SUPERVISOR_DB_BACKUP", "true")]).is_none());
        // remote without credentials disables sync itself -> no backup
        assert!(
            resolved(&[
                ("SUPERVISOR_S3_REMOTE", "r2:vw-state"),
                ("SUPERVISOR_DB_BACKUP", "true"),
            ])
            .is_none()
        );
    }

    /// An explicitly requested restore or adoption must never degrade to
    /// "disabled" and boot fresh: the operator asked for the bucket's
    /// state, so an unusable S3 configuration refuses the boot.
    #[test]
    fn explicit_restore_and_adopt_refuse_unusable_s3() {
        assert!(try_resolved(&[("SUPERVISOR_DB_BACKUP_RESTORE", "true")]).is_err());
        assert!(try_resolved(&[("SUPERVISOR_DB_BACKUP_ADOPT", "true")]).is_err());
        // Remote configured but credentials missing: sync itself resolves
        // to None, and restore must still refuse.
        assert!(
            try_resolved(&[
                ("SUPERVISOR_S3_REMOTE", "r2:vw-state"),
                ("SUPERVISOR_DB_BACKUP_RESTORE", "true"),
            ])
            .is_err()
        );
        // An unusable DB URL is equally fatal when a restore is requested.
        assert!(
            try_resolved_with_url(
                &[
                    S3_KNOBS[0],
                    S3_KNOBS[1],
                    S3_KNOBS[2],
                    S3_KNOBS[3],
                    ("SUPERVISOR_DB_BACKUP_RESTORE", "true"),
                ],
                Some("postgres://u:p@h/db"),
            )
            .is_err()
        );
        // Periodic-only backup keeps the documented fail-open behavior.
        assert!(
            try_resolved_with_url(
                &[
                    S3_KNOBS[0],
                    S3_KNOBS[1],
                    S3_KNOBS[2],
                    S3_KNOBS[3],
                    ("SUPERVISOR_DB_BACKUP", "true"),
                ],
                Some("postgres://u:p@h/db"),
            )
            .expect("periodic-only degrades")
            .is_none()
        );
    }

    /// Adoption is its own one-shot action: it does not arm normal restore,
    /// and normal restore does not arm adoption.
    #[test]
    fn adopt_is_separate_from_restore() {
        let mut vars: Vec<(&str, &str)> = S3_KNOBS.to_vec();
        vars.push(("SUPERVISOR_DB_BACKUP_ADOPT", "true"));
        let cfg = resolved(&vars).expect("adopt enabled");
        assert!(cfg.adopt);
        assert!(!cfg.restore);
        assert!(!cfg.periodic);

        let mut vars: Vec<(&str, &str)> = S3_KNOBS.to_vec();
        vars.push(("SUPERVISOR_DB_BACKUP_RESTORE", "true"));
        let cfg = resolved(&vars).expect("restore enabled");
        assert!(cfg.restore);
        assert!(!cfg.adopt);
    }

    #[test]
    fn periodic_enables_with_defaults() {
        let mut vars: Vec<(&str, &str)> = S3_KNOBS.to_vec();
        vars.push(("SUPERVISOR_DB_BACKUP", "true"));
        let cfg = resolved(&vars).expect("backup enabled");
        assert!(cfg.periodic);
        assert!(!cfg.restore);
        assert_eq!(cfg.interval, Duration::from_secs(BACKUP_INTERVAL_DEFAULT));
        assert_eq!(cfg.keep, BACKUP_KEEP_DEFAULT as usize);
        // no VAULTWARDEN_DATABASE_URL -> default sqlite
        assert_eq!(cfg.db_path, "/data/db.sqlite3");
        // prefix() is now bucket-relative: <sync prefix>db/
        assert_eq!(cfg.prefix(), "db/");
        assert_eq!(cfg.sync.prefix(), "");
    }

    #[test]
    fn restore_only_arms_restore() {
        let cfg = resolved_with_url(
            &[
                S3_KNOBS[0],
                S3_KNOBS[1],
                S3_KNOBS[2],
                S3_KNOBS[3],
                ("SUPERVISOR_DB_BACKUP_RESTORE", "true"),
            ],
            "sqlite:///data/vault.sqlite3",
        )
        .expect("restore enabled");
        assert!(!cfg.periodic);
        assert!(cfg.restore);
        assert_eq!(cfg.db_path, "/data/vault.sqlite3");
    }

    #[test]
    fn knobs_parse_and_degrade_to_defaults() {
        let mut vars: Vec<(&str, &str)> = S3_KNOBS.to_vec();
        vars.push(("SUPERVISOR_DB_BACKUP", "true"));
        vars.push(("SUPERVISOR_DB_BACKUP_INTERVAL", "90"));
        vars.push(("SUPERVISOR_DB_BACKUP_KEEP", "5"));
        let cfg = resolved(&vars).expect("enabled");
        assert_eq!(cfg.interval, Duration::from_secs(90));
        assert_eq!(cfg.keep, 5);

        for (knob, value) in [
            ("SUPERVISOR_DB_BACKUP_INTERVAL", "not-a-number"),
            ("SUPERVISOR_DB_BACKUP_INTERVAL", "0"),
            ("SUPERVISOR_DB_BACKUP_KEEP", "not-a-number"),
            ("SUPERVISOR_DB_BACKUP_KEEP", "0"),
            // absurd values beyond the caps degrade to the defaults
            ("SUPERVISOR_DB_BACKUP_INTERVAL", "18446744073709551615"),
            ("SUPERVISOR_DB_BACKUP_KEEP", "1000000"),
        ] {
            let mut vars: Vec<(&str, &str)> = S3_KNOBS.to_vec();
            vars.push(("SUPERVISOR_DB_BACKUP", "true"));
            vars.push((knob, value));
            let cfg = resolved(&vars).expect("still enabled");
            if knob.ends_with("INTERVAL") {
                assert_eq!(cfg.interval, Duration::from_secs(BACKUP_INTERVAL_DEFAULT));
            } else {
                assert_eq!(cfg.keep, BACKUP_KEEP_DEFAULT as usize);
            }
        }
    }

    #[test]
    fn non_sqlite_url_disables() {
        // VAULTWARDEN_DATABASE_URL is not a supervisor knob; it reaches the
        // resolver through the db_url argument, mirroring what env::build does.
        for url in [
            "oracle://u:p@h/db",
            "postgres://u:p@h/db",
            "mysql://u:p@h/db",
        ] {
            assert!(
                resolved_with_url(
                    &[
                        S3_KNOBS[0],
                        S3_KNOBS[1],
                        S3_KNOBS[2],
                        S3_KNOBS[3],
                        ("SUPERVISOR_DB_BACKUP", "true"),
                    ],
                    url,
                )
                .is_none(),
                "{url}"
            );
        }
    }
}
