//! Pure sparse-checkout path normalization and matching helpers (zero OS or network I/O).

use thiserror::Error;

/// Error returned when a sparse-checkout path pattern is empty or unsafe.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SparsePathError {
    #[error(
        "invalid sparse path `{0}`: must be a normalized relative path without leading `/`, `..`, `\\`, `:`, or NUL"
    )]
    InvalidPath(String),
}

/// Validates, normalizes, sorts, and deduplicates user-supplied sparse-checkout path patterns.
///
/// Rejects empty patterns, leading `/`, `..` or empty segments, backslashes, `:`, and NUL bytes.
/// Accepts optional leading `./` and trailing `/` (normalized away so `crates/core/` becomes
/// `crates/core`). An empty input slice returns `Ok(Vec::new())` (full workspace checkout).
pub fn normalize_sparse_paths(paths: &[String]) -> Result<Vec<String>, SparsePathError> {
    let mut normalized = Vec::with_capacity(paths.len());
    for raw in paths {
        if raw.is_empty()
            || raw.starts_with('/')
            || raw.contains('\\')
            || raw.contains(':')
            || raw.contains('\0')
        {
            return Err(SparsePathError::InvalidPath(raw.clone()));
        }
        let no_leading_dot = raw.strip_prefix("./").unwrap_or(raw);
        let trimmed = no_leading_dot.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(SparsePathError::InvalidPath(raw.clone()));
        }
        for seg in trimmed.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(SparsePathError::InvalidPath(raw.clone()));
            }
        }
        normalized.push(trimmed.to_owned());
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

/// Returns true iff `prefix` matches `path` on a `/` segment boundary (`path == prefix` or
/// `path` starts with `"{prefix}/"`).
pub fn is_path_prefix(prefix: &str, path: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    path == prefix
        || (path.len() > prefix.len()
            && path.as_bytes()[prefix.len()] == b'/'
            && path.starts_with(prefix))
}

/// Returns true iff a workspace directory or file at `rel_path` matches `sparse_paths`.
///
/// - When `sparse_paths` is empty, every path matches (full checkout).
/// - For directories (`is_dir == true`): matches the root (`""`), any ancestor directory of a
///   sparse pattern (so traversal reaches nested targets), or the target directory and any of its
///   descendants.
/// - For files (`is_dir == false`): matches exact sparse file patterns or any file inside a sparse
///   directory pattern on a `/` segment boundary.
pub fn sparse_path_matches(rel_path: &str, is_dir: bool, sparse_paths: &[String]) -> bool {
    if sparse_paths.is_empty() {
        return true;
    }
    if rel_path.is_empty() {
        return is_dir;
    }
    if is_dir {
        sparse_paths.iter().any(|pattern| {
            let p = pattern.trim_end_matches('/');
            !p.is_empty() && (is_path_prefix(rel_path, p) || is_path_prefix(p, rel_path))
        })
    } else {
        sparse_paths.iter().any(|pattern| {
            let p = pattern.trim_end_matches('/');
            !p.is_empty() && is_path_prefix(p, rel_path)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_sparse_paths_validates_sorts_and_dedups() {
        assert_eq!(
            normalize_sparse_paths(&[]).expect("empty"),
            Vec::<String>::new()
        );

        let normalized = normalize_sparse_paths(&[
            "crates/compute-core/".into(),
            "./Cargo.toml".into(),
            "crates/compute-core".into(),
            "Cargo.lock".into(),
        ])
        .expect("valid paths");
        assert_eq!(
            normalized,
            vec!["Cargo.lock", "Cargo.toml", "crates/compute-core"]
        );

        for bad in [
            "",
            "/",
            "/etc/passwd",
            "..",
            "../secret",
            "crates/../secret",
            "crates/.",
            "./",
            ".",
            "crates\\compute-core",
            "crates//compute-core",
            "C:/workspace",
            "foo\0bar",
        ] {
            assert!(
                normalize_sparse_paths(&[bad.to_owned()]).is_err(),
                "pattern `{bad}` must be rejected"
            );
        }
    }

    #[test]
    fn sparse_path_matches_respects_directory_ancestors_and_segment_boundaries() {
        let sparse = normalize_sparse_paths(&[
            "Cargo.toml".into(),
            "crates/compute-core".into(),
            "docs/spec.md".into(),
        ])
        .expect("normalize");

        // Root always descended into.
        assert!(sparse_path_matches("", true, &sparse));
        assert!(!sparse_path_matches("", false, &sparse));

        // Ancestor directories needed to reach targets are descended into.
        assert!(sparse_path_matches("crates", true, &sparse));
        assert!(sparse_path_matches("crates/compute-core", true, &sparse));
        assert!(sparse_path_matches(
            "crates/compute-core/src",
            true,
            &sparse
        ));
        assert!(sparse_path_matches("docs", true, &sparse));
        assert!(!sparse_path_matches("docs/other_dir", true, &sparse));

        // Segment-boundary isolation: `crates/compute-core` must NOT match `crates/compute-core-extra`.
        assert!(!sparse_path_matches(
            "crates/compute-core-extra",
            true,
            &sparse
        ));
        assert!(!sparse_path_matches(
            "crates/compute-core-extra/src",
            true,
            &sparse
        ));
        assert!(!sparse_path_matches("desktop", true, &sparse));

        // File matching.
        assert!(sparse_path_matches("Cargo.toml", false, &sparse));
        assert!(!sparse_path_matches("Cargo.toml.bak", false, &sparse));
        assert!(!sparse_path_matches("README.md", false, &sparse));
        assert!(sparse_path_matches(
            "crates/compute-core/src/lib.rs",
            false,
            &sparse
        ));
        assert!(!sparse_path_matches(
            "crates/compute-core-extra/src/lib.rs",
            false,
            &sparse
        ));
        assert!(sparse_path_matches("docs/spec.md", false, &sparse));
        assert!(!sparse_path_matches("docs/other.md", false, &sparse));

        // Empty sparse_paths matches everything.
        assert!(sparse_path_matches("anywhere/file.txt", false, &[]));
        assert!(sparse_path_matches("anywhere", true, &[]));
    }
}
