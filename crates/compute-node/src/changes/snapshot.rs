use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use super::git::{checked, io, run, text};
use super::{Candidate, Repo, Result, Scratch, invalid};
use crate::bisect::{MAX_BISECT_ARCHIVE_BYTES as MAX_BYTES, MAX_BISECT_ARCHIVE_FILES as MAX_FILES};

#[derive(Debug)]
pub struct MaterializedCandidate {
    pub candidate: Candidate,
    dir: Scratch,
}

impl MaterializedCandidate {
    pub fn path(&self) -> &Path {
        &self.dir.0
    }
}

fn safe_path(path: &str) -> Result<()> {
    compute_crypto::validate_relative_path(path)?;
    if path.len() > 4096
        || path.chars().any(char::is_control)
        || path.split('/').any(|part| {
            part.eq_ignore_ascii_case(".git")
                || part.ends_with([' ', '.'])
                || matches!(
                    part.split('.')
                        .next()
                        .unwrap_or_default()
                        .to_ascii_uppercase()
                        .as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                )
        })
    {
        return Err(invalid("unsafe or ambiguous change path"));
    }
    Ok(())
}

struct Entry<'a> {
    path: &'a str,
    oid: &'a str,
    size: usize,
    executable: bool,
}

impl Repo {
    fn capture(
        &self,
        relative: &str,
        remaining: &mut u64,
    ) -> Result<Option<(&'static str, String)>> {
        let mut path = self.root.clone();
        let mut parts = relative.split('/').peekable();
        while let Some(part) = parts.next() {
            path.push(part);
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(io(error)),
            };
            if metadata.is_symlink()
                || if parts.peek().is_some() {
                    !metadata.is_dir()
                } else {
                    !metadata.is_file()
                }
            {
                return Err(invalid(
                    "checkpoint paths must be regular files without symbolic links",
                ));
            }
        }
        let resolved = path.canonicalize().map_err(io)?;
        if !resolved.starts_with(&self.root) {
            return Err(invalid("path escapes the repository"));
        }
        let mut bytes = Vec::new();
        let file = fs::File::open(&resolved).map_err(io)?;
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            file.metadata().map_err(io)?.permissions().mode() & 0o111 != 0
        };
        #[cfg(not(unix))]
        let executable = self
            .git(&["ls-files", "--stage", "--", relative], &[])?
            .starts_with("100755 ");
        file.take(*remaining + 1)
            .read_to_end(&mut bytes)
            .map_err(io)?;
        *remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or_else(|| invalid("checkpoint exceeds 512 MiB"))?;
        let oid = self.git(&["hash-object", "--no-filters", "-w", "--stdin"], &bytes)?;
        Ok(Some((if executable { "100755" } else { "100644" }, oid)))
    }

    pub fn snapshot(&self, parent: &str, paths: &[String]) -> Result<String> {
        if !checked(
            self.local().args(["ls-files", "-u", "-z"]),
            &[],
            1024 * 1024,
        )?
        .is_empty()
        {
            return Err(invalid(
                "resolve unmerged entries before taking a checkpoint",
            ));
        }
        self.git(&["read-tree", parent], &[])?;
        let mut seen = HashSet::new();
        let mut remaining = MAX_BYTES;
        let mut updates = String::new();
        for path in paths {
            safe_path(path)?;
            if !seen.insert(path.to_lowercase()) {
                return Err(invalid("duplicate or ambiguous selected path"));
            }
            let previous = self.git(&["ls-files", "--stage", "-z", "--", path], &[])?;
            if !previous.is_empty()
                && (!previous.ends_with(&format!("\t{path}\0"))
                    || previous.matches('\0').count() != 1
                    || !previous.starts_with("100"))
            {
                return Err(invalid("select one regular file per path"));
            }
            if previous.is_empty() {
                match run(
                    self.local().env_remove("GIT_LITERAL_PATHSPECS").args([
                        "check-ignore",
                        "-q",
                        "--",
                        path,
                    ]),
                    &[],
                    4096,
                )?
                .0
                {
                    1 => {}
                    0 => return Err(invalid("ignored files cannot be checkpointed")),
                    _ => {
                        return Err(invalid(
                            "could not check whether the selected file is ignored",
                        ));
                    }
                }
            }
            match self.capture(path, &mut remaining)? {
                Some((mode, oid)) => updates.push_str(&format!("{mode} {oid}\t{path}\0")),
                None if !previous.is_empty() => {
                    updates.push_str(&format!("0 {}\t{path}\0", "0".repeat(parent.len())))
                }
                None => {
                    return Err(invalid(
                        "selected path is absent from both the revision and the workspace",
                    ));
                }
            }
        }
        self.git(&["update-index", "-z", "--index-info"], updates.as_bytes())?;
        self.git(&["write-tree"], &[])
    }

    pub fn materialize(&self, candidate: Candidate) -> Result<MaterializedCandidate> {
        let dir = Scratch::new()?;
        let listing = text(checked(
            self.isolated().args(["ls-tree", "-rlz", &candidate.tree]),
            &[],
            32 * 1024 * 1024,
        )?)?;
        let mut remaining = MAX_BYTES;
        let mut names = HashSet::new();
        let mut group = Vec::new();
        let mut bytes = 0;
        for row in listing.split_terminator('\0') {
            let (info, path) = row
                .split_once('\t')
                .ok_or_else(|| invalid("invalid tree entry"))?;
            safe_path(path)?;
            if names.len() >= MAX_FILES || !names.insert(path.to_lowercase()) {
                return Err(invalid("too many candidate files or ambiguous file names"));
            }
            let fields: Vec<_> = info.split_ascii_whitespace().collect();
            let [mode @ ("100644" | "100755"), "blob", oid, size] = fields.as_slice() else {
                return Err(invalid(
                    "candidate contains a link, submodule or unsupported Git entry",
                ));
            };
            let size = size
                .parse::<usize>()
                .map_err(|_| invalid("missing or oversized Git blob"))?;
            remaining = remaining
                .checked_sub(size as u64)
                .ok_or_else(|| invalid("candidate exceeds 512 MiB"))?;
            group.push(Entry {
                path,
                oid,
                size,
                executable: *mode == "100755",
            });
            bytes += size;
            if bytes >= 8 * 1024 * 1024 || group.len() >= 512 {
                self.write_group(&dir.0, &group, bytes)?;
                group.clear();
                bytes = 0;
            }
        }
        if !group.is_empty() {
            self.write_group(&dir.0, &group, bytes)?;
        }
        Ok(MaterializedCandidate { candidate, dir })
    }

    fn write_group(&self, root: &Path, entries: &[Entry<'_>], bytes: usize) -> Result<()> {
        let input: String = entries
            .iter()
            .map(|entry| format!("{}\n", entry.oid))
            .collect();
        let blobs = checked(
            self.isolated().args(["cat-file", "--batch"]),
            input.as_bytes(),
            bytes + entries.len() * 128,
        )?;
        let mut data = blobs.as_slice();
        for entry in entries {
            let header = format!("{} blob {}\n", entry.oid, entry.size);
            data = data
                .strip_prefix(header.as_bytes())
                .ok_or_else(|| invalid("missing or mismatched candidate blob"))?;
            let (content, tail) = data
                .split_at_checked(entry.size)
                .ok_or_else(|| invalid("truncated candidate blob"))?;
            data = tail
                .strip_prefix(b"\n")
                .ok_or_else(|| invalid("truncated candidate batch"))?;
            let path = root.join(entry.path);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(io)?;
            }
            let mut options = OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(if entry.executable { 0o700 } else { 0o600 });
            }
            #[cfg(not(unix))]
            if entry.executable {
                return Err(invalid("cannot preserve executable bit on this host"));
            }
            options
                .open(path)
                .map_err(io)?
                .write_all(content)
                .map_err(io)?;
        }
        Ok(())
    }
}
