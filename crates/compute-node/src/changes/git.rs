//! Keep Git's writable index and merge configuration independent of the user's checkout.
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::de::DeserializeOwned;
use uuid::Uuid;

use super::{NodeError, Result, invalid};

pub(super) fn io(source: std::io::Error) -> NodeError {
    NodeError::Io {
        context: "local Git change",
        source,
    }
}

#[derive(Debug)]
pub(super) struct Scratch(pub PathBuf);

impl Scratch {
    pub(super) fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("orbyn-change-{}", Uuid::new_v4()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).map_err(io)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) struct Repo {
    pub root: PathBuf,
    scratch: Scratch,
    objects: PathBuf,
    oid_len: usize,
}

fn command(root: &Path, scratch: &Path) -> Command {
    let mut cmd = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            cmd.env_remove(key);
        }
    }
    cmd.current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", scratch.join("empty-config"))
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_AUTHOR_NAME", "Local Changes")
        .env("GIT_AUTHOR_EMAIL", "changes@localhost")
        .env("GIT_COMMITTER_NAME", "Local Changes")
        .env("GIT_COMMITTER_EMAIL", "changes@localhost")
        .arg("-c")
        .arg(format!(
            "core.hooksPath={}",
            scratch.join("no-hooks").display()
        ))
        .args(["-c", "core.fsmonitor=false", "-c", "gc.auto=0"]);
    cmd
}

const MAX_OUTPUT: usize = 32 * 1024 * 1024;

pub(super) fn run(command: &mut Command, input: &[u8], max: usize) -> Result<(i32, Vec<u8>)> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(io)?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| invalid("missing Git input"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| invalid("missing Git output"))?;
    let mut output = Vec::new();
    let (written, read) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || stdin.write_all(input));
        let read = stdout.take(max as u64 + 1).read_to_end(&mut output);
        if read.is_err() || output.len() > max {
            let _ = child.kill();
        }
        (writer.join(), read)
    });
    let status = child.wait().map_err(io)?;
    read.map_err(io)?;
    if output.len() > max {
        return Err(invalid("Git output exceeds the change limit"));
    }
    if status.success() {
        written
            .map_err(|_| invalid("Git input failed"))?
            .map_err(io)?;
    }
    Ok((status.code().unwrap_or(-1), output))
}

pub(super) fn checked(command: &mut Command, input: &[u8], max: usize) -> Result<Vec<u8>> {
    match run(command, input, max)? {
        (0, bytes) => Ok(bytes),
        _ => Err(invalid(
            "Git operation failed; check pinned objects, base and local Git support",
        )),
    }
}

pub(super) fn text(bytes: Vec<u8>) -> Result<String> {
    String::from_utf8(bytes)
        .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
        .map_err(|_| invalid("Git returned non-UTF-8 data"))
}

impl Repo {
    pub fn new(root: &Path) -> Result<Self> {
        let root = root.canonicalize().map_err(io)?;
        let scratch = Scratch::new()?;
        let query =
            |args: &[&str]| text(checked(command(&root, &scratch.0).args(args), &[], 16_384)?);
        let top = query(&["rev-parse", "--show-toplevel"])?;
        if Path::new(&top).canonicalize().map_err(io)? != root {
            return Err(invalid("select the repository root"));
        }
        let objects = PathBuf::from(query(&[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
        ])?);
        let format = query(&["rev-parse", "--show-object-format"])?;
        let oid_len = match format.as_str() {
            "sha1" => 40,
            "sha256" => 64,
            _ => return Err(invalid("unsupported Git object format")),
        };
        // No repository-provided merge drivers, hooks, checkout filters, or global templates.
        checked(
            command(&scratch.0, &scratch.0).args([
                "init",
                "--bare",
                "--template=",
                &format!("--object-format={format}"),
            ]),
            &[],
            4096,
        )?;
        Ok(Self {
            root,
            scratch,
            objects,
            oid_len,
        })
    }

    pub fn local(&self) -> Command {
        command(&self.root, &self.scratch.0)
    }

    pub fn isolated(&self) -> Command {
        let mut cmd = command(&self.scratch.0, &self.scratch.0);
        cmd.env("GIT_DIR", &self.scratch.0)
            .env("GIT_OBJECT_DIRECTORY", &self.objects);
        cmd
    }

    pub fn git(&self, args: &[&str], input: &[u8]) -> Result<String> {
        text(checked(self.isolated().args(args), input, MAX_OUTPUT)?)
    }

    pub fn check_oid(&self, oid: &str) -> Result<()> {
        if oid.len() == self.oid_len
            && oid
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            Ok(())
        } else {
            Err(invalid("expected a full immutable Git object ID"))
        }
    }

    pub fn check_base_ref(&self, name: &str) -> Result<()> {
        if name == "HEAD" {
            return Ok(());
        }
        let branch = name
            .strip_prefix("refs/heads/")
            .ok_or_else(|| invalid("expected local branch"))?;
        if branch.starts_with('-')
            || branch.len() > 256
            || branch.is_empty()
            || !branch
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/_+-.".contains(&c))
        {
            return Err(invalid("unsafe branch name"));
        }
        checked(self.isolated().args(["check-ref-format", name]), &[], 4096)?;
        Ok(())
    }

    pub fn resolve_base(&self, base: &str) -> Result<(String, String)> {
        let immutable = self.check_oid(base).is_ok();
        let name = if immutable || base == "HEAD" {
            "HEAD".to_string()
        } else if base.starts_with("refs/heads/") {
            base.into()
        } else {
            format!("refs/heads/{base}")
        };
        self.check_base_ref(&name)?;
        let oid = self.required(&name)?;
        if immutable && oid != base {
            return Err(invalid("stale base: commit no longer matches HEAD"));
        }
        Ok((name, oid))
    }

    pub fn find(&self, name: &str) -> Result<Option<String>> {
        match run(
            self.local()
                .args(["rev-parse", "--verify", "--quiet", "--end-of-options", name]),
            &[],
            128,
        )? {
            (0, bytes) => {
                let oid = text(bytes)?;
                self.check_oid(&oid)?;
                Ok(Some(oid))
            }
            (1, _) => Ok(None),
            _ => Err(invalid("cannot read local change reference")),
        }
    }

    pub fn required(&self, name: &str) -> Result<String> {
        self.find(name)?
            .ok_or_else(|| invalid("missing or expired reference; take a fresh snapshot"))
    }

    pub fn transaction(&self, commands: &str) -> Result<()> {
        checked(
            self.local().args(["update-ref", "--stdin"]),
            commands.as_bytes(),
            4096,
        )?;
        Ok(())
    }

    pub fn refs(&self, prefix: &str) -> Result<String> {
        text(checked(
            self.local()
                .args(["for-each-ref", "--format=%(refname) %(objectname)", prefix]),
            &[],
            MAX_OUTPUT,
        )?)
    }

    pub fn metadata<T: DeserializeOwned>(&self, pin: &str) -> Result<T> {
        let raw = checked(
            self.isolated().args(["cat-file", "commit", pin]),
            &[],
            1024 * 1024,
        )?;
        let split = raw
            .windows(2)
            .position(|w| w == b"\n\n")
            .ok_or_else(|| invalid("missing change metadata"))?;
        Ok(serde_json::from_slice(&raw[split + 2..])?)
    }

    pub fn tree(&self, pin: &str) -> Result<String> {
        self.git(&["rev-parse", "--verify", &format!("{pin}^{{tree}}")], &[])
    }

    pub fn commit(&self, tree: &str, parents: &[&str], message: &[u8]) -> Result<String> {
        let mut cmd = self.isolated();
        cmd.args(["commit-tree", tree]);
        for parent in parents {
            cmd.args(["-p", parent]);
        }
        text(checked(&mut cmd, message, 128)?)
    }

    pub fn merge(
        &self,
        left: &str,
        right: &str,
    ) -> Result<std::result::Result<String, Vec<String>>> {
        let (status, raw) = run(
            self.isolated().args([
                "merge-tree",
                "--write-tree",
                "--name-only",
                "--no-messages",
                "-z",
                left,
                right,
            ]),
            &[],
            MAX_OUTPUT,
        )?;
        let mut fields = raw.split(|b| *b == 0);
        let tree = text(fields.next().unwrap_or_default().to_vec())?;
        self.check_oid(&tree)?;
        match status {
            0 => Ok(Ok(tree)),
            1 => {
                let paths = fields
                    .take_while(|s| !s.is_empty())
                    .map(|bytes| {
                        String::from_utf8(bytes.to_vec())
                            .map_err(|_| invalid("non-UTF-8 conflicting path"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                if paths.is_empty() {
                    return Err(invalid("unable to identify conflicting files"));
                }
                Ok(Err(paths))
            }
            _ => Err(invalid("could not merge revisions")),
        }
    }
}
