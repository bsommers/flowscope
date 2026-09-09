//! Remote Git repository ingestion and sandboxed cloning (Spec 018).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SANDBOX_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Determines whether a path or string specifies a remote Git repository URL.
pub fn is_git_url(path: &Path) -> bool {
    let s = path.to_string_lossy();
    is_git_url_str(&s)
}

/// Checks whether a string is a Git URL (HTTPS, SSH, git protocol, or .git suffix).
pub fn is_git_url_str(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.starts_with("https://")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("git@")
        || trimmed.starts_with("ssh://")
        || trimmed.starts_with("git://")
        || trimmed.starts_with("file://")
    {
        return true;
    }
    if trimmed.ends_with(".git") {
        return true;
    }
    false
}

/// Represents an ephemeral, sandboxed clone of a remote Git repository.
/// Automatically cleans up and removes its temporary directory upon `Drop`.
#[derive(Debug)]
pub struct ClonedRepoSandbox {
    pub temp_dir: PathBuf,
    pub repository_url: String,
    pub target_path: PathBuf,
    pub commit_sha: Option<String>,
    pub git_ref: Option<String>,
}

impl Drop for ClonedRepoSandbox {
    fn drop(&mut self) {
        if self.temp_dir.exists() {
            let _ = fs::remove_dir_all(&self.temp_dir);
        }
    }
}

/// Clones a remote Git repository into an isolated, ephemeral sandbox directory.
pub fn clone_remote_repo(
    url: &str,
    git_ref: Option<&str>,
    subpath: Option<&Path>,
) -> Result<ClonedRepoSandbox, String> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let counter = SANDBOX_COUNTER.fetch_add(1, Ordering::SeqCst);
    let pid = std::process::id();
    let temp_dir = std::env::temp_dir().join(format!("flowscope_git_{pid}_{timestamp}_{counter}"));

    if let Err(e) = fs::create_dir_all(&temp_dir) {
        return Err(format!("Failed to create temporary sandbox directory: {e}"));
    }

    // Step 1: Clone repository
    let clone_status = if let Some(r) = git_ref {
        // Try shallow clone with specific branch/tag
        let mut cmd = Command::new("git");
        cmd.arg("clone")
            .arg("--depth")
            .arg("1")
            .arg("--branch")
            .arg(r)
            .arg(url)
            .arg(&temp_dir);

        let res = cmd.output();
        match res {
            Ok(output) if output.status.success() => Ok(()),
            _ => {
                // If branch/tag clone failed, it might be a commit SHA. Try full clone and checkout.
                let _ = fs::remove_dir_all(&temp_dir);
                let _ = fs::create_dir_all(&temp_dir);
                let mut full_cmd = Command::new("git");
                full_cmd.arg("clone").arg(url).arg(&temp_dir);
                let full_res = full_cmd
                    .output()
                    .map_err(|e| format!("Failed to execute 'git clone': {e}"))?;
                if !full_res.status.success() {
                    let err = String::from_utf8_lossy(&full_res.stderr);
                    return Err(format!("'git clone {url}' failed: {err}"));
                }
                let mut co_cmd = Command::new("git");
                co_cmd.current_dir(&temp_dir).arg("checkout").arg(r);
                let co_res = co_cmd
                    .output()
                    .map_err(|e| format!("Failed to execute 'git checkout {r}': {e}"))?;
                if !co_res.status.success() {
                    let err = String::from_utf8_lossy(&co_res.stderr);
                    return Err(format!("'git checkout {r}' failed in cloned repo: {err}"));
                }
                Ok(())
            }
        }
    } else {
        let mut cmd = Command::new("git");
        cmd.arg("clone")
            .arg("--depth")
            .arg("1")
            .arg(url)
            .arg(&temp_dir);
        let res = cmd
            .output()
            .map_err(|e| format!("Failed to execute 'git clone': {e}"))?;
        if !res.status.success() {
            let err = String::from_utf8_lossy(&res.stderr);
            return Err(format!("'git clone {url}' failed: {err}"));
        }
        Ok(())
    };

    if let Err(e) = clone_status {
        let _ = fs::remove_dir_all(&temp_dir);
        return Err(e);
    }

    // Step 2: Extract commit SHA via `git rev-parse HEAD`
    let mut rev_cmd = Command::new("git");
    rev_cmd.current_dir(&temp_dir).arg("rev-parse").arg("HEAD");
    let commit_sha = rev_cmd
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string());

    // Step 3: Compute target scan path
    let target_path = if let Some(sp) = subpath {
        let p = temp_dir.join(sp);
        if !p.exists() {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(format!(
                "Specified subpath '{}' does not exist in repository '{}'",
                sp.display(),
                url
            ));
        }
        p
    } else {
        temp_dir.clone()
    };

    Ok(ClonedRepoSandbox {
        temp_dir,
        repository_url: url.to_string(),
        target_path,
        commit_sha,
        git_ref: git_ref.map(|r| r.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_git_url_detection() {
        assert!(is_git_url(Path::new("https://github.com/owner/repo")));
        assert!(is_git_url(Path::new("http://gitlab.com/group/project.git")));
        assert!(is_git_url(Path::new("git@github.com:owner/repo.git")));
        assert!(is_git_url(Path::new("ssh://git@github.com/owner/repo.git")));
        assert!(is_git_url(Path::new("git://github.com/owner/repo.git")));
        assert!(is_git_url(Path::new("custom_repo.git")));

        assert!(!is_git_url(Path::new("src/main.py")));
        assert!(!is_git_url(Path::new("./tests/fixtures")));
        assert!(!is_git_url(Path::new("/home/user/project")));
    }

    #[test]
    fn test_sandbox_drop_cleanup() {
        let temp = std::env::temp_dir().join(format!("flowscope_test_drop_{}", std::process::id()));
        let _ = fs::create_dir_all(&temp);
        assert!(temp.exists());

        {
            let _sandbox = ClonedRepoSandbox {
                temp_dir: temp.clone(),
                repository_url: "https://example.com/repo.git".to_string(),
                target_path: temp.clone(),
                commit_sha: Some("1234567890abcdef".to_string()),
                git_ref: Some("main".to_string()),
            };
            assert!(temp.exists());
        }

        assert!(
            !temp.exists(),
            "Sandbox temporary directory must be deleted upon Drop"
        );
    }
}
