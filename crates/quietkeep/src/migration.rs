use std::fs;
use std::path::{Path, PathBuf};

const LEGACY_ID: &str = "dev.quietwire.quietkeep";
const DATABASE: &str = "quietkeep.db";
const IDENTITY: &str = "identity_ed25519";
const EXTRA_FILES: [&str; 2] = ["cisa_kev.json", "osv_fixed_versions.json"];

fn has_user_data(dir: &Path) -> bool {
    dir.join(DATABASE).is_file() || dir.join(IDENTITY).is_file()
}

fn copy_file(from: &Path, to: &Path) -> Result<(), String> {
    fs::copy(from, to).map_err(|e| format!("Could not copy {}: {e}", from.display()))?;
    Ok(())
}

fn copy_legacy_data(old: &Path, new: &Path) -> Result<(), String> {
    let parent = new
        .parent()
        .ok_or_else(|| format!("Could not use {}", new.display()))?;
    let stage = parent.join(format!(".quietkeep-migration-{}", std::process::id()));
    if stage.exists() {
        fs::remove_dir_all(&stage)
            .map_err(|e| format!("Could not clear {}: {e}", stage.display()))?;
    }
    fs::create_dir_all(&stage).map_err(|e| format!("Could not create {}: {e}", stage.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Could not protect {}: {e}", stage.display()))?;
    }

    let result = copy_to_stage(old, &stage);
    if result.is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    result?;

    if !new.exists() {
        fs::rename(&stage, new)
            .map_err(|e| format!("Could not move migrated data to {}: {e}", new.display()))?;
        return Ok(());
    }

    for entry in
        fs::read_dir(&stage).map_err(|e| format!("Could not read {}: {e}", stage.display()))?
    {
        let entry = entry.map_err(|e| format!("Could not read {}: {e}", stage.display()))?;
        let target = new.join(entry.file_name());
        if target.exists() {
            continue;
        }
        fs::rename(entry.path(), &target)
            .map_err(|e| format!("Could not move migrated data to {}: {e}", target.display()))?;
    }
    fs::remove_dir_all(&stage).map_err(|e| format!("Could not remove {}: {e}", stage.display()))?;
    Ok(())
}

fn copy_to_stage(old: &Path, stage: &Path) -> Result<(), String> {
    let old_db = old.join(DATABASE);
    if old_db.is_file() {
        qk_store::backup_database(&old_db, &stage.join(DATABASE))
            .map_err(|e| format!("Could not copy {}: {e}", old_db.display()))?;
    }
    let old_identity = old.join(IDENTITY);
    if old_identity.is_file() {
        copy_file(&old_identity, &stage.join(IDENTITY))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(stage.join(IDENTITY), fs::Permissions::from_mode(0o600)).map_err(
                |e| format!("Could not protect {}: {e}", stage.join(IDENTITY).display()),
            )?;
        }
    }
    for file in EXTRA_FILES {
        let from = old.join(file);
        if from.is_file() {
            copy_file(&from, &stage.join(file))?;
        }
    }
    Ok(())
}

/// Chooses the data directory for this start. Copying the legacy quietwire.dev installation's
/// user data is preferred. If copying fails, the old directory is used so the
/// existing hosts and access key remain available instead of starting with an empty database.
pub fn choose_data_dir(new_dir: &Path) -> (PathBuf, Option<String>) {
    if has_user_data(new_dir) {
        return (new_dir.to_path_buf(), None);
    }
    let Some(parent) = new_dir.parent() else {
        return (new_dir.to_path_buf(), None);
    };
    let old_dir = parent.join(LEGACY_ID);
    if old_dir == new_dir || !has_user_data(&old_dir) {
        return (new_dir.to_path_buf(), None);
    }
    match copy_legacy_data(&old_dir, new_dir) {
        Ok(()) => (new_dir.to_path_buf(), None),
        Err(e) => (old_dir, Some(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_dir(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("quietkeep-{name}-{}-{stamp}", std::process::id()))
    }

    #[test]
    fn copies_legacy_user_data_and_leaves_backup() {
        let root = test_dir("copy");
        let old = root.join(LEGACY_ID);
        let new = root.join("com.networkoptional.quietkeep");
        fs::create_dir_all(&old).unwrap();
        qk_store::Store::open(&old.join(DATABASE)).unwrap();
        fs::write(old.join(IDENTITY), b"identity").unwrap();
        fs::write(old.join(EXTRA_FILES[0]), b"kev").unwrap();

        let (chosen, error) = choose_data_dir(&new);

        assert_eq!(chosen, new);
        assert_eq!(error, None);
        assert!(new.join(DATABASE).is_file());
        assert_eq!(fs::read(new.join(IDENTITY)).unwrap(), b"identity");
        assert_eq!(fs::read(new.join(EXTRA_FILES[0])).unwrap(), b"kev");
        assert!(old.join(DATABASE).is_file());
        assert!(old.join(IDENTITY).is_file());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn keeps_existing_new_data() {
        let root = test_dir("existing");
        let old = root.join(LEGACY_ID);
        let new = root.join("com.networkoptional.quietkeep");
        fs::create_dir_all(&old).unwrap();
        fs::create_dir_all(&new).unwrap();
        fs::write(old.join(IDENTITY), b"old").unwrap();
        fs::write(new.join(IDENTITY), b"new").unwrap();

        let (chosen, error) = choose_data_dir(&new);

        assert_eq!(chosen, new);
        assert_eq!(error, None);
        assert_eq!(fs::read(new.join(IDENTITY)).unwrap(), b"new");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn falls_back_to_legacy_when_copy_fails() {
        let root = test_dir("fallback");
        let old = root.join(LEGACY_ID);
        let new = root.join("com.networkoptional.quietkeep");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join(DATABASE), b"not sqlite").unwrap();

        let (chosen, error) = choose_data_dir(&new);

        assert_eq!(chosen, old);
        assert!(error.is_some());
        assert!(!new.join(DATABASE).exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn no_legacy_data_uses_new_dir() {
        let root = test_dir("empty");
        let new = root.join("com.networkoptional.quietkeep");

        let (chosen, error) = choose_data_dir(&new);

        assert_eq!(chosen, new);
        assert_eq!(error, None);
        let _ = fs::remove_dir_all(root);
    }
}
