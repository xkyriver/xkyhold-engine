//! What is left out of a backup (PLAN.md 4.6, FORMAT-v2.md 5.4).

use crate::bytes::to_base64;
use crate::snapshot::Rule;

/// Signature that marks a cache folder (https://bford.info/cachedir/).
pub const CACHEDIR_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// A suggestion the user can switch on, shown with the space it uses.
pub struct Preset {
    pub id: &'static str,
    pub patterns: &'static [&'static str],
    /// When set, a match is left out only if a file of this name sits next
    /// to it: a `target` folder is a Rust build folder only beside a
    /// `Cargo.toml`. The recorded rule keeps the plain patterns (FORMAT-v2.md
    /// 5.4 is for display; a kept folder is in the tree anyway).
    pub beside: Option<&'static str>,
}

impl Preset {
    const fn new(id: &'static str, patterns: &'static [&'static str]) -> Self {
        Self { id, patterns, beside: None }
    }
}

#[cfg(not(windows))]
pub const PRESETS: &[Preset] = &[
    Preset::new("node-modules", &["**/node_modules"]),
    Preset { id: "rust-target", patterns: &["**/target"], beside: Some("Cargo.toml") },
    Preset { id: "maven-target", patterns: &["**/target"], beside: Some("pom.xml") },
    Preset::new("python-venv", &["**/.venv", "**/venv"]),
    Preset::new(
        "browser-caches",
        &[
            ".mozilla/firefox/*/cache2",
            ".config/google-chrome/*/Cache",
            ".config/google-chrome/*/Code Cache",
            ".config/google-chrome/*/Service Worker/CacheStorage",
            ".config/google-chrome/*/Service Worker/ScriptCache",
            ".config/chromium/*/Cache",
            ".config/chromium/*/Code Cache",
            ".config/chromium/*/Service Worker/CacheStorage",
            ".config/chromium/*/Service Worker/ScriptCache",
        ],
    ),
    // Apps built on a browser (Electron) keep its caches under their own
    // folder in ~/.config, not in ~/.cache.
    Preset::new(
        "app-caches",
        &[
            ".config/*/Cache",
            ".config/*/Code Cache",
            ".config/*/GPUCache",
            ".config/*/GPUPersistentCache",
            ".config/*/Dawn*Cache",
            ".config/*/CachedData",
            ".config/*/CachedExtensionVSIXs",
            ".config/*/Service Worker/CacheStorage",
            ".config/*/Service Worker/ScriptCache",
            ".config/*/*/Cache",
            ".config/*/*/Code Cache",
            ".config/*/*/GPUCache",
            ".config/*/Partitions/*/Cache",
            ".config/*/Partitions/*/Code Cache",
            ".config/*/Partitions/*/GPUCache",
        ],
    ),
    Preset::new("flatpak-caches", &[".var/app/*/cache"]),
    Preset::new("containers", &[".local/share/containers"]),
    Preset::new("steam", &[".local/share/Steam", ".steam"]),
    Preset::new("vm-images", &["**/*.qcow2", "**/*.vdi", "**/*.vmdk", ".local/share/libvirt/images"]),
    Preset::new("downloads", &["Downloads"]),
];

/// The suggestions on Windows (XkyHold-wd PLAN.md 4.6), relative to the
/// user folder and matched without regard to case. Ids shared with Linux
/// mean the same thing.
#[cfg(windows)]
pub const PRESETS: &[Preset] = &[
    Preset::new("node-modules", &["**/node_modules"]),
    Preset { id: "rust-target", patterns: &["**/target"], beside: Some("Cargo.toml") },
    Preset { id: "maven-target", patterns: &["**/target"], beside: Some("pom.xml") },
    Preset::new("python-venv", &["**/.venv", "**/venv"]),
    Preset::new(
        "browser-caches",
        &[
            "AppData/Local/Google/Chrome/User Data/*/Cache",
            "AppData/Local/Google/Chrome/User Data/*/Code Cache",
            "AppData/Local/Microsoft/Edge/User Data/*/Cache",
            "AppData/Local/Microsoft/Edge/User Data/*/Code Cache",
            "AppData/Local/BraveSoftware/Brave-Browser/User Data/*/Cache",
            "AppData/Local/Mozilla/Firefox/Profiles/*/cache2",
        ],
    ),
    Preset::new("app-caches", &["AppData/Local/Packages/*/LocalCache", "AppData/Local/Microsoft/Windows/INetCache"]),
    Preset::new("containers", &["AppData/Local/Docker"]),
    // Before vm-images, which would also match them: each item counts once.
    Preset::new("wsl-disks", &["AppData/Local/Packages/*/LocalState/ext4.vhdx", "AppData/Local/wsl/*/ext4.vhdx"]),
    Preset::new("steam", &["**/SteamLibrary"]),
    Preset::new("vm-images", &["**/*.vhdx", "**/*.vhd", "**/*.vdi", "**/*.vmdk", "**/*.qcow2"]),
    Preset::new("downloads", &["Downloads"]),
];

/// The exclusion settings of one backup. Paths and patterns are relative
/// to the home folder.
#[derive(Debug, Clone, Default)]
pub struct Exclusions {
    /// Ids from [`PRESETS`] the user switched on.
    pub presets: Vec<String>,
    /// Folders and files unticked in the leave-out tree.
    pub paths: Vec<Vec<u8>>,
    /// Glob patterns the user wrote.
    pub patterns: Vec<String>,
    /// Mount points the user chose to cross.
    pub cross_mounts: Vec<Vec<u8>>,
    /// The repository itself, when it is a folder inside the home folder.
    pub repository: Option<Vec<u8>>,
}

/// Always left out, whatever the settings.
#[cfg(not(windows))]
pub const DEFAULTS: &[(&str, &[&str])] = &[
    ("cache", &[".cache"]),
    ("trash", &[".local/share/Trash"]),
    // The window's web view keeps its data under the app identifier.
    ("app-state", &[".cache/xkyhold-lx", ".local/state/xkyhold-lx", ".local/share/com.xkyriver.xkyhold-lx"]),
];

/// Always left out on Windows (FORMAT-v2-windows.md 3.4).
#[cfg(windows)]
pub const DEFAULTS: &[(&str, &[&str])] = &[
    ("temp", &["AppData/Local/Temp"]),
    (
        "registry-hives",
        &["NTUSER.DAT*", "ntuser.dat.LOG*", "ntuser.ini", "AppData/Local/Microsoft/Windows/UsrClass.dat*"],
    ),
    // The window's web view keeps its data under the app identifier.
    ("app-state", &["AppData/Local/xkyhold-wd", "AppData/Roaming/xkyhold-wd", "AppData/Local/com.xkyriver.xkyhold-wd"]),
];

/// Windows matches names without regard to case (FORMAT-v2-windows.md 3.4).
/// ASCII folding only, which covers the default and preset patterns.
fn fold(bytes: &[u8]) -> Vec<u8> {
    if cfg!(windows) { bytes.to_ascii_lowercase() } else { bytes.to_vec() }
}

/// Whether a path is kept or left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Keep,
    LeaveOut,
}

pub struct Matcher {
    globs: Vec<Vec<u8>>,
    /// Globs that leave a match out only beside a file of the given name.
    beside: Vec<(Vec<u8>, Vec<u8>)>,
    paths: Vec<Vec<u8>>,
    cross: Vec<Vec<u8>>,
    rules: Vec<Rule>,
}

impl Matcher {
    pub fn new(ex: &Exclusions) -> Self {
        let mut rules = Vec::new();
        let mut globs: Vec<Vec<u8>> = Vec::new();
        let mut beside = Vec::new();
        let rule = |kind: &str| Rule { kind: kind.into(), id: None, patterns: None, path: None, path_bytes: None };
        for (id, patterns) in DEFAULTS {
            globs.extend(patterns.iter().map(|p| p.as_bytes().to_vec()));
            rules.push(Rule {
                id: Some((*id).into()),
                patterns: Some(patterns.iter().map(|p| (*p).into()).collect()),
                ..rule("default")
            });
        }
        let mut paths = ex.paths.clone();
        if let Some(repo) = &ex.repository {
            paths.push(repo.clone());
            rules.push(Rule {
                id: Some("repository".into()),
                patterns: Some(vec![String::from_utf8_lossy(repo).into_owned()]),
                ..rule("default")
            });
        }
        rules.push(Rule { id: Some("cachedir-tag".into()), ..rule("default") });
        if cfg!(windows) {
            rules.push(Rule { id: Some("cloud-only".into()), ..rule("default") });
        } else {
            rules.push(Rule { id: Some("other-file-systems".into()), ..rule("default") });
        }
        for preset in PRESETS.iter().filter(|p| ex.presets.iter().any(|id| id == p.id)) {
            let patterns: Vec<String> = preset.patterns.iter().map(|p| (*p).to_owned()).collect();
            match preset.beside {
                None => globs.extend(patterns.iter().map(|p| p.as_bytes().to_vec())),
                Some(file) => beside.extend(patterns.iter().map(|p| (p.as_bytes().to_vec(), file.as_bytes().to_vec()))),
            }
            rules.push(Rule { id: Some(preset.id.into()), patterns: Some(patterns), ..rule("preset") });
        }
        for path in &ex.paths {
            rules.push(path_rule("path", path));
        }
        if !ex.patterns.is_empty() {
            globs.extend(ex.patterns.iter().map(|p| p.as_bytes().to_vec()));
            rules.push(Rule { patterns: Some(ex.patterns.clone()), ..rule("pattern") });
        }
        for path in &ex.cross_mounts {
            rules.push(path_rule("cross-mount", path));
        }
        let globs = globs.iter().map(|g| fold(g)).collect();
        let beside = beside.iter().map(|(g, f)| (fold(g), f.clone())).collect();
        let paths = paths.iter().map(|p| fold(p)).collect();
        Self { globs, beside, paths, cross: ex.cross_mounts.clone(), rules }
    }

    /// The rules to record in the snapshot.
    pub fn rules(&self) -> Vec<Rule> {
        self.rules.clone()
    }

    /// Is this path (relative to home) left out by a path or pattern rule?
    pub fn check(&self, path: &[u8]) -> Verdict {
        let path = &fold(path)[..];
        if self.paths.iter().any(|p| p == path) || self.globs.iter().any(|g| glob_match(g, path)) {
            Verdict::LeaveOut
        } else {
            Verdict::Keep
        }
    }

    /// [`Matcher::check`], plus the rules that need a file next to the
    /// match: `has_sibling(name)` says whether the folder holding `path`
    /// has a regular file called `name`.
    pub fn check_beside(&self, path: &[u8], has_sibling: impl Fn(&[u8]) -> bool) -> Verdict {
        if self.check(path) == Verdict::LeaveOut
            || self.beside.iter().any(|(g, file)| glob_match(g, &fold(path)) && has_sibling(file))
        {
            Verdict::LeaveOut
        } else {
            Verdict::Keep
        }
    }

    pub fn crosses(&self, path: &[u8]) -> bool {
        self.cross.iter().any(|p| p == path)
    }
}

fn path_rule(kind: &str, path: &[u8]) -> Rule {
    let (text, bytes) = match std::str::from_utf8(path) {
        Ok(t) => (Some(t.to_owned()), None),
        Err(_) => (None, Some(to_base64(path))),
    };
    Rule { kind: kind.into(), id: None, patterns: None, path: text, path_bytes: bytes }
}

/// Matches a whole path against a pattern (FORMAT-v2.md 5.4): `*` and `?`
/// within one name, `**` any number of whole names, anchored at the root.
pub fn glob_match(pattern: &[u8], path: &[u8]) -> bool {
    let pat: Vec<&[u8]> = pattern.split(|&b| b == b'/').collect();
    let names: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    match_names(&pat, &names)
}

fn match_names(pat: &[&[u8]], names: &[&[u8]]) -> bool {
    match pat.split_first() {
        None => names.is_empty(),
        Some((&b"**", rest)) => (0..=names.len()).any(|skip| match_names(rest, &names[skip..])),
        Some((first, rest)) => !names.is_empty() && match_name(first, names[0]) && match_names(rest, &names[1..]),
    }
}

fn match_name(pat: &[u8], name: &[u8]) -> bool {
    match pat.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|skip| match_name(rest, &name[skip..])),
        Some((b'?', rest)) => !name.is_empty() && match_name(rest, &name[1..]),
        Some((c, rest)) => name.first() == Some(c) && match_name(rest, &name[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs_follow_the_spec() {
        assert!(glob_match(b".cache", b".cache"));
        assert!(!glob_match(b".cache", b"a/.cache"));
        assert!(glob_match(b"**/node_modules", b"node_modules"));
        assert!(glob_match(b"**/node_modules", b"work/app/node_modules"));
        assert!(!glob_match(b"**/node_modules", b"work/node_modules/x"));
        assert!(glob_match(b"**/*.iso", b"Downloads/arch.iso"));
        assert!(glob_match(b".var/app/*/cache", b".var/app/org.x.Y/cache"));
        assert!(!glob_match(b".var/app/*/cache", b".var/app/a/b/cache"));
        assert!(glob_match(b"file?.txt", b"file1.txt"));
    }

    #[test]
    fn rules_record_every_kind() {
        let m = Matcher::new(&Exclusions {
            presets: vec!["node-modules".into()],
            paths: vec![b"Downloads".to_vec()],
            patterns: vec!["**/*.iso".into()],
            cross_mounts: vec![b"Data".to_vec()],
            repository: Some(b"Backups/XkyHold".to_vec()),
        });
        assert_eq!(m.check(b"Backups/XkyHold"), Verdict::LeaveOut);
        let kinds: Vec<_> = m.rules().iter().map(|r| r.kind.clone()).collect();
        for k in ["default", "preset", "path", "pattern", "cross-mount"] {
            assert!(kinds.iter().any(|x| x == k), "{k}");
        }
        assert_eq!(m.check(b"Downloads"), Verdict::LeaveOut);
        if cfg!(windows) {
            // Windows defaults, matched without regard to case.
            assert_eq!(m.check(b"AppData/Local/Temp"), Verdict::LeaveOut);
            assert_eq!(m.check(b"appdata/local/temp"), Verdict::LeaveOut);
            assert_eq!(m.check(b"NTUSER.DAT"), Verdict::LeaveOut);
        } else {
            assert_eq!(m.check(b".cache"), Verdict::LeaveOut);
        }
        assert_eq!(m.check(b"code/x/node_modules"), Verdict::LeaveOut);
        assert_eq!(m.check(b"Documents"), Verdict::Keep);
        // A Rust build folder is one with a Cargo.toml beside it.
        let rust = Matcher::new(&Exclusions { presets: vec!["rust-target".into()], ..Exclusions::default() });
        assert_eq!(rust.check_beside(b"code/app/target", |f| f == b"Cargo.toml"), Verdict::LeaveOut);
        assert_eq!(rust.check_beside(b"Photos/target", |_| false), Verdict::Keep);
        assert_eq!(rust.check(b"code/app/target"), Verdict::Keep);
        let recorded = rust.rules().into_iter().find(|r| r.id.as_deref() == Some("rust-target")).unwrap();
        assert_eq!(recorded.patterns.unwrap(), ["**/target"]);
        // Maven builds into target too, next to a pom.xml.
        let maven = Matcher::new(&Exclusions { presets: vec!["maven-target".into()], ..Exclusions::default() });
        assert_eq!(maven.check_beside(b"work/svc/target", |f| f == b"pom.xml"), Verdict::LeaveOut);
        assert_eq!(maven.check_beside(b"code/app/target", |f| f == b"Cargo.toml"), Verdict::Keep);
        assert!(m.crosses(b"Data"));
    }

    #[cfg(not(windows))]
    #[test]
    fn app_caches_leave_the_apps_data() {
        let m = Matcher::new(&Exclusions { presets: vec!["app-caches".into()], ..Exclusions::default() });
        for cache in
            ["Claude/Cache", "Claude/Code Cache", "Codex/Default/Cache", "Cursor/CachedData", "a/DawnWebGPUCache"]
        {
            assert_eq!(m.check(format!(".config/{cache}").as_bytes()), Verdict::LeaveOut, "{cache}");
        }
        for data in ["Claude", "Claude/IndexedDB", "Code/User/settings.json", "app/cache", "Cache"] {
            assert_eq!(m.check(format!(".config/{data}").as_bytes()), Verdict::Keep, "{data}");
        }
        assert_eq!(m.check(b"work/app/Cache"), Verdict::Keep, "only in ~/.config");
    }

    #[cfg(windows)]
    #[test]
    fn windows_suggestions() {
        let on = |id: &str| Matcher::new(&Exclusions { presets: vec![id.into()], ..Exclusions::default() });
        let browsers = on("browser-caches");
        assert_eq!(browsers.check(b"AppData/Local/Google/Chrome/User Data/Default/Cache"), Verdict::LeaveOut);
        assert_eq!(browsers.check(b"appdata/local/microsoft/edge/user data/Profile 1/Code Cache"), Verdict::LeaveOut);
        assert_eq!(browsers.check(b"AppData/Local/Google/Chrome/User Data/Default/Bookmarks"), Verdict::Keep);
        let wsl = on("wsl-disks");
        assert_eq!(
            wsl.check(b"AppData/Local/Packages/CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc/LocalState/ext4.vhdx"),
            Verdict::LeaveOut
        );
        assert_eq!(on("vm-images").check(b"VMs/win.vhdx"), Verdict::LeaveOut);
        assert_eq!(
            on("app-caches").check(b"AppData/Local/Packages/Microsoft.Photos_8wekyb3d8bbwe/LocalCache"),
            Verdict::LeaveOut
        );
        assert_eq!(on("steam").check(b"Games/SteamLibrary"), Verdict::LeaveOut);
        // Every id is unique.
        let ids: std::collections::HashSet<_> = PRESETS.iter().map(|p| p.id).collect();
        assert_eq!(ids.len(), PRESETS.len());
    }
}
