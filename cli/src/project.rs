//! A folder set up with `smokeglass init`: which files are private (`.smokeglass.json`), and where
//! stand-ins, results, and the egress log live (`.smokeglass/`). The Claude Code hook, the MCP server,
//! and `smokeglass mask` all read it, so a stand-in the user types means the same thing everywhere.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use smokeglass_core::{AirlockConfig, LabelBook, LabelPolicy, ProfileConfig};

use crate::input::{LoadedTable, parse_table_spec, sanitize_flagged_headers};
use crate::workspace::{FrostOptions, load_tables};

pub const CONFIG_FILE: &str = ".smokeglass.json";
pub const STATE_DIR: &str = ".smokeglass";
pub const LABELS_FILE: &str = "labels.json";

/// Contents of `.smokeglass.json`. Unknown keys are refused: a misspelled one would otherwise look
/// like protection that is not there.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    /// `<FILE[:TABLE]>`, relative to this file.
    pub private: Vec<String>,
    #[serde(default)]
    pub strict: bool,
    #[serde(default)]
    pub sanitize_headers: bool,
    /// Columns whose real category labels may be shown to the model.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub release_labels: Vec<String>,
    #[serde(default = "default_k")]
    pub k: usize,
    /// Failed runs the MCP server answers per session. Each one can tell the model a little about the
    /// data, so there has to be an end to them.
    #[serde(default = "default_max_failures")]
    pub max_failures: usize,
}

fn default_k() -> usize {
    ProfileConfig::default().k_anonymity_threshold
}

fn default_max_failures() -> usize {
    25
}

#[derive(Debug, Clone)]
pub struct Project {
    pub root: PathBuf,
    pub config: ProjectConfig,
}

impl Project {
    /// The project of `start` or its nearest parent that has one.
    pub fn find(start: &Path) -> Result<Option<Self>, String> {
        for dir in start.ancestors() {
            let path = dir.join(CONFIG_FILE);
            if !path.is_file() {
                continue;
            }
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
            let config: ProjectConfig = serde_json::from_str(&text)
                .map_err(|e| format!("`{}` is not valid: {e}", path.display()))?;
            if config.private.is_empty() {
                return Err(format!("`{}` lists no private files", path.display()));
            }
            return Ok(Some(Self {
                root: dir.to_path_buf(),
                config,
            }));
        }
        Ok(None)
    }

    /// A new project in `root`. Nothing is written until `write_config`.
    pub fn create(root: &Path, private: Vec<String>, strict: bool) -> Result<Self, String> {
        let path = root.join(CONFIG_FILE);
        if path.exists() {
            return Err(format!(
                "`{}` already exists; edit it to change what is protected",
                path.display()
            ));
        }
        Ok(Self {
            root: root.to_path_buf(),
            config: ProjectConfig {
                private,
                strict,
                sanitize_headers: false,
                release_labels: Vec::new(),
                k: default_k(),
                max_failures: default_max_failures(),
            },
        })
    }

    pub fn write_config(&self) -> Result<(), String> {
        let path = self.root.join(CONFIG_FILE);
        let text = serde_json::to_string_pretty(&self.config).map_err(|e| e.to_string())?;
        fs::write(&path, text + "\n")
            .map_err(|e| format!("failed to write `{}`: {e}", path.display()))?;
        create_state_dir(&self.state_dir())
    }

    #[must_use]
    pub fn state_dir(&self) -> PathBuf {
        self.root.join(STATE_DIR)
    }

    #[must_use]
    pub fn label_store(&self) -> PathBuf {
        self.state_dir().join(LABELS_FILE)
    }

    #[must_use]
    pub fn options(&self) -> FrostOptions {
        FrostOptions {
            profile: ProfileConfig {
                k_anonymity_threshold: self.config.k.max(1),
                ..ProfileConfig::default()
            },
            airlock: AirlockConfig {
                min_token_len: if self.config.strict { 3 } else { 4 },
            },
            labels: LabelPolicy {
                release_columns: self.config.release_labels.clone(),
                ..LabelPolicy::default()
            },
        }
    }

    /// Absolute `<FILE[:TABLE]>` parts of every private table.
    fn specs(&self) -> Vec<(PathBuf, Option<String>)> {
        self.config
            .private
            .iter()
            .map(|spec| {
                let (path, table) = parse_table_spec(spec);
                (self.root.join(path), table)
            })
            .collect()
    }

    #[must_use]
    pub fn private_files(&self) -> Vec<PathBuf> {
        self.specs().into_iter().map(|(path, _)| path).collect()
    }

    pub fn load_tables(&self) -> Result<Vec<LoadedTable>, String> {
        let mut specs = self.specs().into_iter();
        let Some((primary, table)) = specs.next() else {
            return Err(format!("{CONFIG_FILE} lists no private files"));
        };
        let joins: Vec<String> = specs
            .map(|(path, table)| match table {
                Some(table) => format!("{}:{table}", path.display()),
                None => path.display().to_string(),
            })
            .collect();
        let mut tables = load_tables(&primary, None, table.as_deref(), &joins)?;
        if self.config.sanitize_headers {
            sanitize_flagged_headers(&mut tables);
        }
        Ok(tables)
    }

    /// True for the private files (under any name that reaches them), SQLite's companion files, and
    /// everything SmokeGlass keeps in `.smokeglass/`.
    #[must_use]
    pub fn protects(&self, path: &Path) -> bool {
        let target = resolve(path);
        if target.starts_with(resolve(&self.state_dir())) {
            return true;
        }
        self.private_files().iter().any(|file| {
            let file = resolve(file);
            let companion = ["-wal", "-shm", "-journal"].iter().any(|suffix| {
                let mut name = file.clone().into_os_string();
                name.push(suffix);
                target.as_os_str() == name
            });
            companion || target == file || is_same_file(&target, &file)
        })
    }

    #[must_use]
    pub fn is_config(&self, path: &Path) -> bool {
        let config = resolve(&self.root.join(CONFIG_FILE));
        let target = resolve(path);
        target == config || is_same_file(&target, &config)
    }
}

/// Follow links as far as the path exists, and clean up `.` and `..` in the rest by hand.
///
/// A file that does not exist yet has to be found too: `.smokeglass/results/run-9/result.csv` is
/// protected before the run that writes it. So the deepest folder that does exist says where the
/// path really is. Stopping at the parent was not enough: a project reached through a link, as
/// every temporary folder on macOS is, gave a path that no longer began with its own state folder.
fn resolve(path: &Path) -> PathBuf {
    if let Ok(real) = fs::canonicalize(path) {
        return real;
    }
    let mut clean = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            other => clean.push(other),
        }
    }
    // What comes after the deepest existing folder does not exist, so it has no links to follow.
    let mut missing = Vec::new();
    let mut existing = clean.as_path();
    loop {
        if let Ok(real) = fs::canonicalize(existing) {
            return missing
                .iter()
                .rev()
                .fold(real, |path, name| path.join(name));
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                missing.push(name);
                existing = parent;
            }
            _ => return clean,
        }
    }
}

#[cfg(unix)]
fn is_same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn is_same_file(_a: &Path, _b: &Path) -> bool {
    false
}

/// Create `.smokeglass/`, readable only by its owner and ignored by git.
pub fn create_state_dir(dir: &Path) -> Result<(), String> {
    let describe = |e: std::io::Error| format!("failed to create `{}`: {e}", dir.display());
    fs::create_dir_all(dir).map_err(describe)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(describe)?;
    }
    let ignore = dir.join(".gitignore");
    if !ignore.exists() {
        fs::write(ignore, "*\n").map_err(describe)?;
    }
    Ok(())
}

pub fn read_labels(path: &Path) -> Result<LabelBook, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(LabelBook::default()),
        Err(e) => return Err(format!("failed to read `{}`: {e}", path.display())),
    };
    serde_json::from_str(&text).map_err(|e| format!("`{}` is not valid: {e}", path.display()))
}

/// The saved stand-ins, locked while this value lives so that the hook and the MCP server never give
/// the same stand-in to two different values.
#[derive(Debug)]
pub struct LabelStore {
    path: PathBuf,
    labels: LabelBook,
    _lock: File,
}

impl LabelStore {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let dir = parent_dir(&path);
        if dir.file_name().is_some_and(|name| name == STATE_DIR) {
            create_state_dir(dir)?;
        }
        let mut lock_path = path.clone().into_os_string();
        lock_path.push(".lock");
        let lock = File::create(&lock_path)
            .and_then(|file| file.lock().map(|()| file))
            .map_err(|e| format!("failed to lock `{}`: {e}", path.display()))?;
        let labels = read_labels(&path)?;
        Ok(Self {
            path,
            labels,
            _lock: lock,
        })
    }

    #[must_use]
    pub fn labels(&self) -> &LabelBook {
        &self.labels
    }

    /// Replace the file in one step. It holds real values, so only its owner may read it.
    pub fn save(&self, labels: &LabelBook) -> Result<(), String> {
        if *labels == self.labels {
            return Ok(());
        }
        let describe =
            |e: &dyn std::fmt::Display| format!("failed to write `{}`: {e}", self.path.display());
        let json = serde_json::to_string_pretty(labels).map_err(|e| describe(&e))?;
        let mut file =
            tempfile::NamedTempFile::new_in(parent_dir(&self.path)).map_err(|e| describe(&e))?;
        file.write_all(json.as_bytes()).map_err(|e| describe(&e))?;
        file.persist(&self.path).map_err(|e| describe(&e))?;
        Ok(())
    }
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
