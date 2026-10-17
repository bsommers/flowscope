//! Remote Git repository ingestion and sandboxed cloning (Spec 018).

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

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

/// Validates and normalizes a repository-relative subpath, rejecting parent directory
/// traversal (`..`), root directories, and path prefixes so sandbox paths cannot escape.
pub fn sanitize_git_subpath(subpath: &Path) -> Result<PathBuf, String> {
    let mut sanitized = PathBuf::new();
    for component in subpath.components() {
        match component {
            Component::Normal(part) => sanitized.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!(
                    "Invalid repository subpath '{}': parent directory traversal ('..') is not allowed",
                    subpath.display()
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "Invalid repository subpath '{}': path must be relative",
                    subpath.display()
                ));
            }
        }
    }
    if sanitized.as_os_str().is_empty() {
        return Err(format!(
            "Invalid repository subpath '{}': path must not be empty",
            subpath.display()
        ));
    }
    Ok(sanitized)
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
    if url.trim().starts_with('-') {
        return Err("Invalid repository URL: must not start with '-'".to_string());
    }
    if git_ref.is_some_and(|r| r.trim().starts_with('-')) {
        return Err("Invalid git ref: must not start with '-'".to_string());
    }
    let validated_subpath = match subpath {
        Some(sp) => Some(sanitize_git_subpath(sp)?),
        None => None,
    };

    let temp_dir_guard = tempfile::Builder::new()
        .prefix("flowscope_git_")
        .tempdir()
        .map_err(|e| format!("Failed to create temporary sandbox directory: {e}"))?;
    let temp_dir = temp_dir_guard.path().to_path_buf();

    // Step 1: Clone repository
    if let Some(r) = git_ref {
        // Try shallow clone with specific branch/tag
        let mut cmd = Command::new("git");
        cmd.args(["clone", "--depth", "1", "--branch", r, "--", url])
            .arg(&temp_dir);

        let res = cmd.output();
        match res {
            Ok(output) if output.status.success() => {}
            _ => {
                // If branch/tag clone failed, it might be a commit SHA. Try full clone and checkout.
                let _ = fs::remove_dir_all(&temp_dir);
                let _ = fs::create_dir_all(&temp_dir);
                let mut full_cmd = Command::new("git");
                full_cmd.args(["clone", "--", url]).arg(&temp_dir);
                let full_res = full_cmd
                    .output()
                    .map_err(|e| format!("Failed to execute 'git clone': {e}"))?;
                if !full_res.status.success() {
                    let err = String::from_utf8_lossy(&full_res.stderr);
                    return Err(format!("'git clone {url}' failed: {err}"));
                }
                let mut co_cmd = Command::new("git");
                co_cmd.current_dir(&temp_dir).args(["checkout", r, "--"]);
                let co_res = co_cmd
                    .output()
                    .map_err(|e| format!("Failed to execute 'git checkout {r}': {e}"))?;
                if !co_res.status.success() {
                    let err = String::from_utf8_lossy(&co_res.stderr);
                    return Err(format!("'git checkout {r}' failed in cloned repo: {err}"));
                }
            }
        }
    } else {
        let mut cmd = Command::new("git");
        cmd.args(["clone", "--depth", "1", "--", url])
            .arg(&temp_dir);
        let res = cmd
            .output()
            .map_err(|e| format!("Failed to execute 'git clone': {e}"))?;
        if !res.status.success() {
            let err = String::from_utf8_lossy(&res.stderr);
            return Err(format!("'git clone {url}' failed: {err}"));
        }
    }

    // Step 2: Extract commit SHA via `git rev-parse HEAD`
    let mut rev_cmd = Command::new("git");
    rev_cmd.current_dir(&temp_dir).args(["rev-parse", "HEAD"]);
    let commit_sha = rev_cmd
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string());

    // Step 3: Compute target scan path
    let target_path = if let Some(sp) = validated_subpath {
        let p = temp_dir.join(&sp);
        if !p.exists() {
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

    let kept_temp_dir = temp_dir_guard.keep();
    Ok(ClonedRepoSandbox {
        temp_dir: kept_temp_dir,
        repository_url: url.to_string(),
        target_path,
        commit_sha,
        git_ref: git_ref.map(|r| r.to_string()),
    })
}

/// Runs `git diff <base_ref> -- <file_path>` inside `repo_root` after rejecting option-like refs.
pub fn git_diff_file(repo_root: &Path, base_ref: &str, file_path: &Path) -> Result<String, String> {
    if base_ref.trim().starts_with('-') {
        return Err("Invalid git base ref: must not start with '-'".to_string());
    }
    let output = Command::new("git")
        .current_dir(repo_root)
        .args(["diff", base_ref, "--"])
        .arg(file_path)
        .output()
        .map_err(|e| format!("Failed to execute 'git diff': {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(format!("'git diff {base_ref}' failed: {err}"));
    }
    String::from_utf8(output.stdout).map_err(|e| format!("Invalid UTF-8 in git diff output: {e}"))
}

/// Extracts `<git_ref>:<file_path>` from `repo_root` via `git show` and writes it into an
/// isolated `tempfile::TempDir` preserving its sanitized relative path.
pub fn git_show_file_to_temp(
    repo_root: &Path,
    git_ref: &str,
    file_path: &Path,
) -> Result<(tempfile::TempDir, PathBuf), String> {
    if git_ref.trim().starts_with('-') {
        return Err("Invalid git ref: must not start with '-'".to_string());
    }
    let rel_path = sanitize_git_subpath(file_path)?;
    let object_spec = format!("{git_ref}:{}", rel_path.display());
    let output = Command::new("git")
        .current_dir(repo_root)
        .arg("show")
        .arg(&object_spec)
        .arg("--")
        .output()
        .map_err(|e| format!("Failed to execute 'git show': {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(format!("'git show {object_spec}' failed: {err}"));
    }

    let temp_dir = tempfile::Builder::new()
        .prefix("flowscope_git_base_")
        .tempdir()
        .map_err(|e| format!("Failed to create temporary directory: {e}"))?;
    let written_path = temp_dir.path().join(&rel_path);
    if let Some(parent) = written_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create parent directory in temp sandbox: {e}"))?;
    }
    fs::write(&written_path, &output.stdout)
        .map_err(|e| format!("Failed to write temporary base file: {e}"))?;
    Ok((temp_dir, written_path))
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
        let temp = tempfile::Builder::new()
            .prefix("flowscope_test_drop_")
            .tempdir()
            .unwrap()
            .keep();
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

    #[test]
    fn test_clone_remote_repo_rejects_option_injection_and_subpath_traversal() {
        assert!(clone_remote_repo("--upload-pack=evil", None, None).is_err());
        assert!(
            clone_remote_repo(
                "https://example.com/repo.git",
                Some("--receive-pack=evil"),
                None
            )
            .is_err()
        );
        assert!(sanitize_git_subpath(Path::new("../secret")).is_err());
        assert!(sanitize_git_subpath(Path::new("a/../../secret")).is_err());
        assert!(
            clone_remote_repo(
                "https://example.com/repo.git",
                None,
                Some(Path::new("../secret"))
            )
            .is_err()
        );
    }

    #[test]
    fn test_git_diff_and_show_to_temp_with_dash_prefixed_or_nested_paths() {
        let repo = tempfile::tempdir().unwrap();
        let run_git = |args: &[&str]| {
            let status = Command::new("git")
                .current_dir(repo.path())
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {:?} failed", args);
        };

        run_git(&["init"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Test User"]);

        let nested_dir = repo.path().join("src");
        fs::create_dir_all(&nested_dir).unwrap();
        let file_path = nested_dir.join("handler.py");
        fs::write(&file_path, "def handle():\n    return 1\n").unwrap();

        run_git(&["add", "--", "src/handler.py"]);
        run_git(&["commit", "-m", "initial"]);

        fs::write(&file_path, "def handle():\n    return 2\n").unwrap();

        let diff = git_diff_file(repo.path(), "HEAD", Path::new("src/handler.py")).unwrap();
        assert!(diff.contains("-    return 1"));
        assert!(diff.contains("+    return 2"));

        let temp_root_path = {
            let (temp_dir, written_path) =
                git_show_file_to_temp(repo.path(), "HEAD", Path::new("src/handler.py")).unwrap();
            assert_eq!(written_path, temp_dir.path().join("src/handler.py"));
            assert_eq!(
                fs::read_to_string(&written_path).unwrap(),
                "def handle():\n    return 1\n"
            );
            temp_dir.path().to_path_buf()
        };
        assert!(
            !temp_root_path.exists(),
            "TempDir from git_show_file_to_temp must be removed on Drop"
        );

        assert!(git_diff_file(repo.path(), "--output=/tmp/evil", Path::new("src/handler.py")).is_err());
        assert!(git_show_file_to_temp(repo.path(), "--evil", Path::new("src/handler.py")).is_err());
        assert!(git_show_file_to_temp(repo.path(), "HEAD", Path::new("../escape.py")).is_err());
    }
}
