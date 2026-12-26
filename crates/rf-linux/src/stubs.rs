//! Clean no-op / data-only Linux stubs for Windows-specific shell, registry, COM, and Explorer modules.
#![allow(dead_code, unused_variables)]

pub mod activate {
    use std::time::Duration;
    pub const ACTIVATION_WAIT: Duration = Duration::from_millis(600);
    pub fn packaged(_aumid: &str, _args: &str) -> anyhow::Result<()> {
        Ok(())
    }
}

pub mod app_icon {
    use std::path::PathBuf;
    pub fn candidates() -> Vec<PathBuf> {
        Vec::new()
    }
    pub fn apply(_wanted: Option<&str>) -> usize {
        0
    }
    pub fn apply_to_windows(_wanted: Option<&str>) -> usize {
        0
    }
}

pub mod apps_direct {}

pub mod appvolume {
    pub fn wheel_lines() -> u32 {
        3
    }
    pub fn notches_of_lines(lines: f32, lines_per_notch: u32) -> f32 {
        lines / lines_per_notch.max(1) as f32
    }
}

pub mod bench {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum AppKind {
        Rustyfiles,
        Explorer,
        Files,
        FilePilot,
        Arke,
        ExplorerPlusPlus,
        DoubleCommander,
        Sigma,
    }
    impl AppKind {
        pub fn name(self) -> &'static str {
            match self {
                AppKind::Rustyfiles => "rustyfiles",
                AppKind::Explorer => "Explorer",
                AppKind::Files => "Files",
                AppKind::FilePilot => "File Pilot",
                AppKind::Arke => "Arke",
                AppKind::ExplorerPlusPlus => "Explorer++",
                AppKind::DoubleCommander => "Double Commander",
                AppKind::Sigma => "Sigma",
            }
        }
        pub fn titles_its_folder(self) -> bool {
            true
        }
        pub fn opens_a_folder(self) -> bool {
            !matches!(self, AppKind::Sigma)
        }
    }

    #[derive(Debug, Clone)]
    pub struct App {
        pub kind: AppKind,
        pub exe: PathBuf,
        pub env: Vec<(String, String)>,
    }

    #[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
    pub struct OpenResult {
        pub settled_ms: f64,
        pub window_ms: f64,
        pub cpu_ms: f64,
        pub ram: u64,
        pub peak_ram: u64,
        #[serde(default)]
        pub private: u64,
        #[serde(default)]
        pub private_ws: u64,
        pub shared: bool,
        pub timed_out: bool,
        pub changes: Vec<f64>,
        pub process: String,
        #[serde(default)]
        pub processes: u32,
        #[serde(default, skip_serializing)]
        pub pid: u32,
    }

    #[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
    pub struct Machine {
        pub cpu: String,
        pub cores: u32,
        pub ram_gb: u32,
        pub windows: String,
        pub disk: String,
    }

    #[derive(Debug, Clone)]
    pub struct Picture {
        pub width: u32,
        pub height: u32,
        pub rgba: Vec<u8>,
        pub png: Vec<u8>,
    }

    #[derive(Debug, Clone, Default)]
    pub struct InProcess {
        pub ms: f64,
        pub cpu_ms: f64,
        pub extra_mb: f64,
    }

    pub fn detect() -> Vec<App> {
        Vec::new()
    }
    pub fn machine(_test_dir: &Path) -> Machine {
        Machine {
            cpu: String::new(),
            cores: std::thread::available_parallelism().map_or(4, |n| n.get() as u32),
            ram_gb: 0,
            windows: "Linux".into(),
            disk: String::new(),
        }
    }
    pub fn measure_open(
        _app: &App,
        _folder: &Path,
        _timeout: Duration,
        _cancel: &AtomicBool,
    ) -> anyhow::Result<OpenResult> {
        anyhow::bail!("benchmark not supported on Linux")
    }
    pub fn shell_copy_quiet(sources: &[PathBuf], dest_dir: &Path) -> anyhow::Result<()> {
        crate::fileops::shell_copy(sources, dest_dir, 0)
    }
    pub fn render_card(
        _svg: &str,
        _scale: f32,
        _fonts: &'static [&'static [u8]],
    ) -> anyhow::Result<Picture> {
        anyhow::bail!("not supported")
    }
    pub fn close_test_windows() -> usize {
        0
    }
    pub fn end_process(_pid: u32, _exe: &Path) -> bool {
        false
    }
    pub fn exe_version(_exe: &Path) -> Option<String> {
        None
    }
    pub fn measure_in_process<T>(f: impl FnOnce() -> T) -> (T, InProcess) {
        let t0 = std::time::Instant::now();
        let v = f();
        (
            v,
            InProcess {
                ms: t0.elapsed().as_secs_f64() * 1000.0,
                cpu_ms: 0.0,
                extra_mb: 0.0,
            },
        )
    }
}

pub mod cert {
    use std::path::Path;
    #[derive(Debug, Clone, Default)]
    pub struct CertInfo {
        pub subject: String,
        pub issuer: String,
        pub not_before: i64,
        pub not_after: i64,
    }
    pub fn info(_path: &Path) -> Option<CertInfo> {
        None
    }
}

pub mod compat {
    use std::path::Path;
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Mode {
        Win95,
        Win98,
        WinXpSp2,
        WinXpSp3,
        Vista,
        VistaSp1,
        VistaSp2,
        Win7,
        Win8,
    }
    impl Mode {
        pub const ALL: [Mode; 9] = [
            Mode::Win95,
            Mode::Win98,
            Mode::WinXpSp2,
            Mode::WinXpSp3,
            Mode::Vista,
            Mode::VistaSp1,
            Mode::VistaSp2,
            Mode::Win7,
            Mode::Win8,
        ];
        pub fn layer(self) -> &'static str {
            ""
        }
        pub fn label(self) -> &'static str {
            ""
        }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Color {
        C256,
        C16Bit,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Dpi {
        Application,
        System,
        SystemEnhanced,
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Compat {
        pub mode: Option<Mode>,
        pub color: Option<Color>,
        pub res_640: bool,
        pub disable_fso: bool,
        pub run_as_admin: bool,
        pub register_restart: bool,
        pub legacy_icc: bool,
        pub dpi: Option<Dpi>,
        pub other: Vec<String>,
    }
    pub fn read(_exe: &Path) -> Compat {
        Compat::default()
    }
    pub fn read_all_users(_exe: &Path) -> Compat {
        Compat::default()
    }
    pub fn write(_exe: &Path, _c: &Compat) -> anyhow::Result<()> {
        Ok(())
    }
}

pub mod ctxmenu {
    use std::path::{Path, PathBuf};
    pub const MAX_DEFERRED: usize = 4;

    #[derive(Clone)]
    pub struct ShellIcon {
        pub width: u32,
        pub height: u32,
        pub bgra: Vec<u8>,
        pub monochrome: bool,
    }

    #[derive(Clone)]
    pub struct ShellItem {
        pub id: u32,
        pub label: String,
        pub hint: Option<String>,
        pub mnemonic: Option<char>,
        pub verb: String,
        pub icon: Option<ShellIcon>,
        pub enabled: bool,
        pub separator: bool,
        pub children: Vec<ShellItem>,
        pub deferred: Option<u8>,
    }

    #[derive(Clone)]
    pub struct ExtraItem {
        pub id: u32,
        pub label: String,
        pub enabled: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum MenuOutcome {
        Dismissed,
        Rename,
        Invoked(String),
        Custom(u32),
        OpenLocation(PathBuf),
        NewFolder,
    }

    #[derive(Clone)]
    pub enum ShellTarget {
        Items(Vec<PathBuf>),
        One(PathBuf),
        Background(PathBuf),
    }

    pub fn parse_label(s: &str) -> (String, Option<String>, Option<char>) {
        (s.replace('&', ""), None, None)
    }
    pub fn build(
        _owner: isize,
        _target: &ShellTarget,
        _extended: bool,
    ) -> anyhow::Result<(u64, Vec<ShellItem>)> {
        Ok((0, Vec::new()))
    }
    pub fn build_deferring(
        _owner: isize,
        _target: &ShellTarget,
    ) -> anyhow::Result<(u64, Vec<ShellItem>)> {
        Ok((0, Vec::new()))
    }
    pub fn fill_deferred(_session: u64) -> anyhow::Result<Vec<(u8, Vec<ShellItem>)>> {
        Ok(Vec::new())
    }
    pub fn invoke(
        _owner: isize,
        _session: u64,
        _id: u32,
        _screen: (i32, i32),
    ) -> anyhow::Result<MenuOutcome> {
        Ok(MenuOutcome::Dismissed)
    }
    pub fn release(_session: u64) {}
    pub fn invoke_verb(
        _owner: isize,
        _target: &ShellTarget,
        _verb: &str,
        _screen: (i32, i32),
    ) -> anyhow::Result<()> {
        Ok(())
    }
    pub fn show_for_items(
        _owner: isize,
        _paths: &[PathBuf],
        _pt: (i32, i32),
        _extended: bool,
        _extras: &[ExtraItem],
    ) -> anyhow::Result<MenuOutcome> {
        Ok(MenuOutcome::Dismissed)
    }
    pub fn show_for_one(
        _owner: isize,
        _path: &Path,
        _pt: (i32, i32),
        _extended: bool,
        _extras: &[ExtraItem],
    ) -> anyhow::Result<MenuOutcome> {
        Ok(MenuOutcome::Dismissed)
    }
    pub fn show_for_background(
        _owner: isize,
        _dir: &Path,
        _pt: (i32, i32),
        _extended: bool,
        _extras: &[ExtraItem],
    ) -> anyhow::Result<MenuOutcome> {
        Ok(MenuOutcome::Dismissed)
    }
    pub fn show_simple(_owner: isize, _pt: (i32, i32), _extras: &[ExtraItem]) -> Option<u32> {
        None
    }
}

pub mod default_fm {
    use std::path::PathBuf;

    pub const APP_NAME: &str = "rustyfiles";
    pub const CLASSES: &str = "";

    #[derive(Debug, Clone)]
    pub struct OtherHandler {
        pub command: String,
        pub program: Option<PathBuf>,
        pub program_exists: bool,
    }

    // The default file manager on Linux is the program of `inode/directory` in mimeapps.list, set with `xdg-mime` (issue 2).
    pub const DESKTOP_ID: &str = "com.rustyfiles.linux.desktop";

    fn query() -> Option<String> {
        let out = std::process::Command::new("xdg-mime")
            .args(["query", "default", "inode/directory"])
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
    pub fn is_enabled(_classes: &str) -> bool {
        query().is_some_and(|d| d == DESKTOP_ID)
    }

    fn installed_entry() -> bool {
        let mut roots = vec![dirs::data_dir().unwrap_or_default()];
        let sys =
            std::env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".into());
        roots.extend(sys.split(':').map(PathBuf::from));
        roots
            .iter()
            .any(|d| d.join("applications").join(DESKTOP_ID).is_file())
    }

    /// The desktop entry, written for this user when no package installed one (a build run from its folder).
    pub fn entry_text(exe: &str) -> String {
        format!(
            "[Desktop Entry]\nType=Application\nName=RustyFiles\nGenericName=File Manager\nExec=\"{exe}\" %U\nIcon=rustyfiles\nTerminal=false\nCategories=System;FileTools;FileManager;Utility;Core;\nMimeType=inode/directory;\nStartupWMClass=com.rustyfiles.linux\n"
        )
    }

    pub fn enable(exe: &str, _classes: &str) -> anyhow::Result<()> {
        if !installed_entry() {
            let dir = dirs::data_dir()
                .ok_or_else(|| anyhow::anyhow!("no data folder"))?
                .join("applications");
            std::fs::create_dir_all(&dir)?;
            std::fs::write(dir.join(DESKTOP_ID), entry_text(exe))?;
        }
        let ok = std::process::Command::new("xdg-mime")
            .args(["default", DESKTOP_ID, "inode/directory"])
            .status()
            .map_err(|e| anyhow::anyhow!("xdg-mime (xdg-utils) could not be started: {e}"))?
            .success();
        anyhow::ensure!(ok, "xdg-mime could not set the default file manager");
        Ok(())
    }

    /// mimeapps.list without us as the program of `inode/directory`: our name leaves the line, another program's stays, and a
    /// line left empty goes.
    pub fn without_us(text: &str) -> String {
        let mut out = String::new();
        for line in text.lines() {
            if let Some(list) = line
                .trim()
                .strip_prefix("inode/directory=")
                .filter(|l| l.split(';').any(|d| d == DESKTOP_ID))
            {
                let rest: Vec<&str> = list
                    .split(';')
                    .filter(|d| !d.is_empty() && *d != DESKTOP_ID)
                    .collect();
                if rest.is_empty() {
                    continue;
                }
                out.push_str(&format!("inode/directory={};\n", rest.join(";")));
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    pub fn disable(_classes: &str) -> anyhow::Result<()> {
        let Some(path) = dirs::config_dir().map(|d| d.join("mimeapps.list")) else {
            return Ok(());
        };
        let Ok(text) = std::fs::read_to_string(&path) else {
            return Ok(());
        };
        let new = without_us(&text);
        if new != text {
            std::fs::write(&path, new)?;
        }
        Ok(())
    }
    pub fn heal(_exe: &str, _classes: &str) -> bool {
        false
    }
    pub fn add_archives(_exe: &str, _classes: &str) -> bool {
        false
    }
    pub fn forwarded_recently(_arg: &str) -> bool {
        false
    }
    pub fn note_forward(_arg: &str) {}
    pub fn other_folder_handler(_classes: &str) -> Option<OtherHandler> {
        None
    }
    pub fn take_over_folders(exe: &str, classes: &str) -> anyhow::Result<()> {
        enable(exe, classes)
    }
    pub fn is_shell_place(_arg: &str) -> bool {
        false
    }
    pub fn open_place_in_explorer(_arg: &str) -> bool {
        false
    }
}

pub mod desktop {
    pub mod cover {
        pub fn is_cover(_hwnd: isize) -> bool {
            false
        }
        pub fn activate(_hwnd: isize) {}
    }
    pub mod binwatch {
        use std::path::PathBuf;
        pub fn existing_bin_dirs() -> Vec<PathBuf> {
            Vec::new()
        }
    }
    pub mod explorer_icons {
        use std::path::Path;
        pub fn show_back_now() -> bool {
            false
        }
        pub fn recover(_record: &Path) {}
    }
    pub mod regnotify {
        use std::sync::Arc;
        pub struct RegWatch;
        pub fn watch_keys_with(
            _keys: &[&'static str],
            _subtree: bool,
            _on_change: Arc<dyn Fn(&'static str) + Send + Sync>,
        ) -> RegWatch {
            RegWatch
        }
    }
    pub mod shared_delete {
        pub const ARG: &str = "--delete-shared-desktop";
        pub fn helper_main(_args: &[String]) -> i32 {
            0
        }
    }
}

pub mod desktop_colour {
    use std::path::Path;
    pub fn give_back(_dir: &Path) -> bool {
        false
    }
}

pub mod dialog_reg {
    pub const CLASSES: &str = "";
    pub const DLL_NAME: &str = "rustyfiles_dialog.so";
    pub fn is_enabled(_classes: &str) -> bool {
        false
    }
    pub fn any_ours(_classes: &str) -> bool {
        false
    }
    pub fn any_ours_for_owner(_owner_exe: &str, _classes: &str) -> bool {
        false
    }
    pub fn enable(_dll: &str, _classes: &str) -> anyhow::Result<()> {
        Ok(())
    }
    pub fn enable_for_owner(
        _dll: &str,
        _owner_exe: &str,
        _classes: &str,
    ) -> anyhow::Result<()> {
        Ok(())
    }
    pub fn disable(_classes: &str) -> anyhow::Result<()> {
        Ok(())
    }
    pub fn point_to(_dll: &str, _classes: &str) -> bool {
        false
    }
    pub fn drop_dangling(_classes: &str) -> bool {
        false
    }
    pub fn registered_paths(_classes: &str) -> Vec<String> {
        Vec::new()
    }
    pub fn disable_for_owner(_owner_exe: &str, _classes_root: &str) -> anyhow::Result<()> {
        Ok(())
    }
}

pub mod dll_guard {
    pub fn harden_process_checked() -> std::io::Result<()> {
        Ok(())
    }
    pub fn harden_process() -> bool {
        true
    }
    pub fn harden_process_dll_search_order() -> std::io::Result<()> {
        Ok(())
    }
    pub fn media_foundation_available() -> bool {
        false
    }
}

pub mod dnd {
    use crate::fileops::Transfer;
    use std::path::{Path, PathBuf};
    pub fn default_transfer(
        sources: &[PathBuf],
        dest_dir: &Path,
        ctrl: bool,
        shift: bool,
    ) -> Transfer {
        if ctrl && !shift {
            return Transfer::Copy;
        }
        if shift && !ctrl {
            return Transfer::Move;
        }
        use std::os::unix::fs::MetadataExt;
        let same_dev = sources
            .first()
            .and_then(|s| std::fs::metadata(s).ok())
            .zip(std::fs::metadata(dest_dir).ok())
            .is_some_and(|(a, b)| a.dev() == b.dev());
        if same_dev {
            Transfer::Move
        } else {
            Transfer::Copy
        }
    }
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct DropEffect(pub u32);
    pub fn drag_asked() {}
    pub fn our_drag_running() -> bool {
        false
    }
    pub fn drag_out(
        _owner: isize,
        _ui_thread: u32,
        _paths: &[PathBuf],
    ) -> anyhow::Result<DropEffect> {
        Ok(DropEffect(0))
    }
    pub fn drag_out_copy_only(
        _owner: isize,
        _ui_thread: u32,
        _paths: &[PathBuf],
    ) -> anyhow::Result<DropEffect> {
        Ok(DropEffect(0))
    }
    pub fn drag_out_deferred(
        _owner: isize,
        _ui_thread: u32,
        _ready: std::thread::JoinHandle<anyhow::Result<Vec<PathBuf>>>,
    ) -> anyhow::Result<DropEffect> {
        Ok(DropEffect(0))
    }
    pub fn is_invalid_drop(sources: &[PathBuf], dest: &Path) -> bool {
        if sources.is_empty() {
            return true;
        }
        sources
            .iter()
            .any(|s| dest == s || dest.starts_with(s) || s.parent() == Some(dest))
    }
    pub fn is_invalid_drop_as(sources: &[PathBuf], dest: &Path, kind: Transfer) -> bool {
        if sources.is_empty() {
            return true;
        }
        if sources.iter().any(|s| dest == s || dest.starts_with(s)) {
            return true;
        }
        kind == Transfer::Move && sources.iter().all(|s| s.parent() == Some(dest))
    }
    pub fn set_plain_drag(_mode: u8) {}
    pub fn sweep_drag_images() {}
}

pub mod dock {
    pub fn foreground_root() -> isize {
        0
    }

    pub mod island {
        use super::layout::Rect;
        pub fn make_island(_hwnd: isize) -> anyhow::Result<()> {
            Ok(())
        }
        pub fn make_popup(_hwnd: isize) -> anyhow::Result<()> {
            Ok(())
        }
        pub fn place(_hwnd: isize, _r: Rect) -> bool {
            false
        }
        pub fn raise(_hwnd: isize) {}
        pub fn is_above(_above: isize, _below: isize) -> bool {
            false
        }
        pub fn set_visible(_hwnd: isize, _visible: bool) {}
        pub fn rect(_hwnd: isize) -> Option<Rect> {
            None
        }
    }

    pub mod startlist {
        use std::cmp::Ordering;
        pub fn compare(a: &str, b: &str, _turkish: bool) -> Ordering {
            a.to_lowercase().cmp(&b.to_lowercase())
        }
    }

    pub mod layout {
        pub const LEFT_CENTRE_SPACE: f32 = 34.0;
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize,
        )]
        #[serde(rename_all = "lowercase")]
        pub enum DockEdge {
            #[default]
            Bottom,
            Top,
            Left,
            Right,
        }
        #[derive(Debug, Clone, Copy, Default)]
        pub struct Rect {
            pub left: i32,
            pub top: i32,
            pub right: i32,
            pub bottom: i32,
        }
        impl Rect {
            pub fn from_xywh(x: i32, y: i32, w: i32, h: i32) -> Self {
                Self {
                    left: x,
                    top: y,
                    right: x + w,
                    bottom: y + h,
                }
            }
            pub fn width(&self) -> i32 {
                self.right - self.left
            }
            pub fn height(&self) -> i32 {
                self.bottom - self.top
            }
            pub fn contains(&self, x: i32, y: i32) -> bool {
                x >= self.left && x < self.right && y >= self.top && y < self.bottom
            }
        }
        pub fn set_radius(_r: f32) {}
    }
    pub mod magnify {
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize,
        )]
        #[serde(rename_all = "lowercase")]
        pub enum Strength {
            Off,
            Subtle,
            #[default]
            Full,
        }
    }
    pub mod monitors {
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize,
        )]
        #[serde(rename_all = "lowercase")]
        pub enum AppsWhere {
            #[default]
            Everywhere,
            WindowMonitor,
        }
        pub fn monitor_of_window(_hwnd: isize) -> Option<isize> {
            None
        }
    }
    pub mod panel {
        use super::layout::Rect;
        pub fn any_button_down() -> bool {
            false
        }
        pub fn cursor() -> Option<(i32, i32)> {
            None
        }
        pub fn menu_orphaned(_outside: bool, _front_is_ours: bool, _ms: u64) -> bool {
            false
        }
        pub fn show_at(_hwnd: isize, _r: Rect) -> bool {
            false
        }
        pub fn hide(_hwnd: isize) {}
    }
    pub mod preview {
        pub fn set_size(_scale: f32) {}
    }
    pub mod spring {
        pub fn curve_with(t: f32, _bounce: f32) -> f32 {
            let x = t.clamp(0.0, 1.0);
            1.0 - (1.0 - x).powi(3)
        }
    }
    pub mod startrecent {
        use std::path::PathBuf;
        // (Linux: the folder of the desktop's recently-used.xbel, watched so Home's Recent follows it)
        pub fn recent_dir() -> Option<PathBuf> {
            crate::recent::dir()
        }
        /// Whether the system keeps a list of recent items. Home's note for "off" sends the user to Windows Settings, which is
        /// no advice on Linux, where the desktop's programs write `recently-used.xbel` themselves: the note stays away.
        pub fn recent_tracking_on() -> bool {
            true
        }
    }
    pub mod startuser {
        pub fn current_sid() -> Option<String> {
            None
        }
    }
    pub mod status_order {
        pub const DEFAULT: &[&str] = &[];
    }
    pub mod fullscreen {
        pub fn set_ignored_apps(_list: &str) {}
        pub fn is_capture_overlay(_hwnd: isize) -> bool {
            false
        }
        pub fn is_capture_window(_hwnd: isize) -> bool {
            false
        }
    }
    pub mod startapps {
        use std::path::{Path, PathBuf};
        pub fn launch(_app: &crate::apps::App) -> anyhow::Result<()> {
            anyhow::bail!("not supported on Linux")
        }
        pub fn location(_app: &crate::apps::App) -> Option<PathBuf> {
            None
        }
        pub fn launch_as_admin(_app: &crate::apps::App) -> anyhow::Result<()> {
            anyhow::bail!("not supported on Linux")
        }
        pub fn launch_file_as_admin(_path: &Path) -> anyhow::Result<()> {
            anyhow::bail!("not supported on Linux")
        }
        pub fn is_cancelled(_e: &anyhow::Error) -> bool {
            false
        }
    }
    pub mod dragkeys {
        pub fn escape_down() -> bool {
            false
        }
    }
    pub mod thin {
        pub const INTENT_SLACK: f32 = 5.0;
        pub const INTENT_MS: u64 = 50;
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct Intent {
            rest: Option<(i32, i32, u64)>,
        }
        impl Intent {
            pub fn inside(&mut self, now: u64, x: i32, y: i32, slack: i32) -> bool {
                match self.rest {
                    Some((rx, ry, since)) if (x - rx).abs() <= slack && (y - ry).abs() <= slack => {
                        now.saturating_sub(since) >= INTENT_MS
                    }
                    _ => {
                        self.rest = Some((x, y, now));
                        false
                    }
                }
            }
            pub fn outside(&mut self) {
                self.rest = None;
            }
        }
    }
}

pub mod engine_guard {
    pub fn shell_present() -> bool {
        true
    }
    pub fn not_run_without_shell(_name: &str) -> bool {
        false
    }
}

pub mod ethernet {}

pub mod everything {
    use rf_core::{Entry, SortKey};
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};

    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct StatusInfo {
        pub major: u32,
        pub minor: u32,
        pub revision: u32,
        pub build: u32,
        pub instance_class: String,
        pub db_loaded: bool,
        pub db_busy: bool,
    }

    impl StatusInfo {
        pub fn version_string(&self) -> String {
            format!(
                "{}.{}.{}.{}",
                self.major, self.minor, self.revision, self.build
            )
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum EverythingStatus {
        Ready(StatusInfo),
        DbLoading(StatusInfo),
        NotRunning,
        ElevatedBlockedByUipi { pid: u32 },
        UntrustedOrUnavailable,
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct SearchFilters {
        pub extensions: Vec<String>,
        pub min_size: Option<u64>,
        pub max_size: Option<u64>,
        pub modified_after: Option<String>,
        pub modified_before: Option<String>,
        pub regex: bool,
        pub match_case: bool,
    }

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
    pub enum SearchHitOrigin {
        EverythingIpc,
        #[default]
        Native,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SearchActionContext<'a> {
        ScopedSearch { root: &'a Path },
        UnscopedFolderSearch,
        QuickSearch,
    }

    #[derive(Debug, Clone)]
    pub struct SearchHit {
        pub path: PathBuf,
        pub entry: Entry,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SearchOutcome {
        Completed { hits: usize, total_in_db: usize },
        PartiallyIndexed { hits: usize, total_in_db: usize },
        Cancelled,
        NotRunning,
        DbNotLoaded,
        RootNotIndexed,
        UnsupportedSyntax(String),
        IpcError(String),
    }

    impl SearchOutcome {
        pub fn should_fallback(&self) -> bool {
            matches!(
                self,
                SearchOutcome::PartiallyIndexed { .. }
                    | SearchOutcome::NotRunning
                    | SearchOutcome::DbNotLoaded
                    | SearchOutcome::RootNotIndexed
                    | SearchOutcome::UnsupportedSyntax(_)
                    | SearchOutcome::IpcError(_)
            )
        }
    }

    pub fn everything_uipi_guidance(rtl_ui: bool) -> &'static str {
        if rtl_ui {
            "يعمل برنامج Everything بصلاحيات المسؤول (UIPI)، لذا لا يمكن التواصل معه بأمان من وضع المستخدم العادي. يرجى تشغيل Everything كمستخدم عادي مع تفعيل خدمة Everything Service. تم التبديل تلقائياً إلى البحث المحلي."
        } else {
            "Everything is running elevated (blocked by Windows UIPI). Please run Everything as a standard user with Everything Service enabled. RustyFiles CE switched automatically to Native Search."
        }
    }

    pub fn available() -> bool {
        false
    }
    pub fn detailed_status() -> EverythingStatus {
        EverythingStatus::NotRunning
    }
    pub fn peek_cached_status() -> (Option<StatusInfo>, bool) {
        (None, true)
    }
    pub fn peek_cached_detailed_status() -> (Option<EverythingStatus>, bool) {
        (Some(EverythingStatus::NotRunning), true)
    }
    pub fn refresh_cached_status() -> bool {
        false
    }
    pub fn trigger_status_refresh_background() {}
    pub fn peek_is_ready_nonblocking() -> Option<bool> {
        Some(false)
    }
    pub fn is_all_local_drives_completely_indexed() -> bool {
        false
    }
    pub fn is_drive_root_completely_indexed(_root: &Path) -> bool {
        false
    }
    pub fn drive_root_of(_p: &Path) -> Option<PathBuf> {
        None
    }
    pub fn local_volume_roots() -> Vec<PathBuf> {
        vec![PathBuf::from("/")]
    }
    pub fn folder_sizes(_dirs: &[PathBuf]) -> HashMap<PathBuf, u64> {
        HashMap::new()
    }
    pub fn forget(_parent: &Path) {}
    pub fn search(_pattern: &str, _dirs_only: bool, _max: usize) -> Vec<(PathBuf, bool)> {
        Vec::new()
    }
    pub fn search_with_hidden(
        _pattern: &str,
        _dirs_only: bool,
        _include_hidden: bool,
        _max: usize,
    ) -> Vec<(PathBuf, bool)> {
        Vec::new()
    }
    #[allow(clippy::too_many_arguments)]
    pub fn search_stream(
        _raw_query: &str,
        _scope_root: Option<&Path>,
        _filters: &SearchFilters,
        _sort_key: SortKey,
        _sort_desc: bool,
        _include_hidden: bool,
        _max_results: usize,
        _cancel: &(dyn Fn() -> bool + Sync),
        _on_batch: &mut dyn FnMut(Vec<SearchHit>),
    ) -> SearchOutcome {
        SearchOutcome::NotRunning
    }
    pub fn authorize_search_target_for_action(
        origin: SearchHitOrigin,
        target: &Path,
        ctx: SearchActionContext<'_>,
    ) -> anyhow::Result<PathBuf> {
        if origin == SearchHitOrigin::EverythingIpc {
            anyhow::bail!("Everything IPC search hits are not authorized on Linux");
        }
        let raw = target.to_string_lossy();
        if raw.trim().is_empty() || raw.contains('\0') {
            anyhow::bail!("invalid search target path");
        }
        if raw.starts_with("\\\\") || raw.starts_with("//") {
            anyhow::bail!("UNC search targets are not authorized on Linux");
        }
        if let SearchActionContext::ScopedSearch { root } = ctx
            && !root.as_os_str().is_empty()
        {
            let norm_t = rf_core::addrcmd::normalize_lexical(target);
            let norm_r = rf_core::addrcmd::normalize_lexical(root);
            if !norm_t.starts_with(&norm_r) {
                anyhow::bail!("search target escapes scoped root");
            }
        }
        Ok(target.to_path_buf())
    }
}

pub mod explorer_catch {
    use std::path::PathBuf;
    use std::time::Duration;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Caught {
        pub folder: PathBuf,
        pub selected: Option<PathBuf>,
    }

    pub fn set(_on: bool, _cb: impl Fn(Caught) + Send + 'static) {}
    pub fn quiet_for(_d: Duration) {}
    pub fn args_for(_c: &Caught) -> Vec<String> {
        Vec::new()
    }
}

pub mod extpin {}

pub mod folder_custom {
    use std::path::Path;
    #[derive(Debug, Clone, Default)]
    pub struct FolderIcon {
        pub file: String,
        pub index: i32,
    }
    pub fn expand_env(s: &str) -> String {
        s.to_string()
    }
    pub fn folder_icon(_dir: &Path) -> Option<(String, i32)> {
        None
    }
    pub fn folder_icon_info(_dir: &Path) -> Option<FolderIcon> {
        None
    }
    pub fn pick_icon(_owner: isize, _file: &str, _index: i32) -> Option<(String, i32)> {
        None
    }
    pub fn set_folder_icon(_dir: &Path, _icon: Option<(&str, i32)>) -> anyhow::Result<()> {
        Ok(())
    }
    pub fn icon_on_another_computer(_icon: &Path, _from: Option<&Path>) -> bool {
        false
    }
}

pub mod ftp {
    use std::path::Path;
    pub fn is_ftp(p: &Path) -> bool {
        p.to_str().is_some_and(|s| {
            (s.len() > 6 && s.as_bytes()[..6].eq_ignore_ascii_case(b"ftp://"))
                || (s.len() > 7 && s.as_bytes()[..7].eq_ignore_ascii_case(b"ftps://"))
        })
    }
    pub fn is_remote(p: &Path) -> bool {
        is_ftp(p) || crate::sftp::is_sftp(p)
    }
    pub fn list(_url: &str) -> anyhow::Result<Vec<rf_core::Entry>> {
        anyhow::bail!("FTP not enabled yet")
    }
    pub fn download(_url: &str, _dest: &Path) -> anyhow::Result<()> {
        anyhow::bail!("FTP not enabled yet")
    }
    pub fn download_into(
        _url: &str,
        _is_dir: bool,
        _dest_dir: &Path,
    ) -> std::io::Result<std::path::PathBuf> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "FTP not enabled yet",
        ))
    }
    pub fn upload(_src: &Path, _url: &str) -> anyhow::Result<()> {
        anyhow::bail!("FTP not enabled yet")
    }
    pub fn upload_tree(_src: &Path, _url: &str) -> anyhow::Result<()> {
        anyhow::bail!("FTP not enabled yet")
    }
    pub fn delete(_url: &str, _is_dir: bool) -> anyhow::Result<()> {
        anyhow::bail!("FTP not enabled yet")
    }
    pub fn make_dir(_url: &str, _name: &str) -> anyhow::Result<()> {
        anyhow::bail!("FTP not enabled yet")
    }
    pub fn rename(_url: &str, _new_name: &str) -> anyhow::Result<()> {
        anyhow::bail!("FTP not enabled yet")
    }
    pub fn wininet_message(e: &anyhow::Error) -> String {
        e.to_string()
    }
}

pub mod glass {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum CaptureMode {
        #[default]
        Off,
        Affinity,
        Legacy,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub enum GlassState {
        #[default]
        Off,
        Starting,
        Running,
        Failed(String),
    }
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct LookParams {
        pub frost: f32,
        pub tint: f32,
        pub refraction: f32,
        pub saturation: f32,
    }
    impl LookParams {
        pub const DEFAULT: Self = Self {
            frost: 52.0,
            tint: 50.0,
            refraction: 67.0,
            saturation: 62.0,
        };
    }
    pub fn capture_mode() -> CaptureMode {
        CaptureMode::Off
    }
    pub fn state(_hwnd: isize) -> GlassState {
        GlassState::Off
    }
    pub fn attach(_hwnd: isize, _dark: bool) -> bool {
        false
    }
    pub fn detach(_hwnd: isize) {}
    pub fn set_dark(_hwnd: isize, _dark: bool) {}
    pub fn set_look(_look: LookParams) {}
    pub fn set_freezable(_hwnd: isize, _on: bool) {}
    pub fn set_freeze_when_behind(_on: bool) {}
    pub fn set_flat_maximized(_on: bool) {}
    pub fn set_tint_opacity_override(_opacity: Option<f32>) {}
    pub fn pointer_over(_hwnd: isize) {}
}

pub mod hotkey {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum HotkeyError {
        Invalid,
        Taken,
    }
    impl std::fmt::Display for HotkeyError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{self:?}")
        }
    }
    impl std::error::Error for HotkeyError {}
    pub fn set_handler(_f: impl Fn() + Send + 'static) {}
    pub fn set(_keys: Option<&str>) -> Result<(), HotkeyError> {
        Ok(())
    }
    pub fn set_second_handler(_f: impl Fn() + Send + 'static) {}
    pub fn set_second(_keys: Option<&str>) -> Result<(), HotkeyError> {
        Ok(())
    }
}

pub mod indexer {
    use std::path::{Path, PathBuf};
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum State {
        Building,
        Ready,
        Failed,
    }
    pub fn start(_roots: Vec<PathBuf>, _dir: PathBuf) {}
    pub fn stop() {}
    pub fn status() -> Vec<(PathBuf, State, usize, usize)> {
        Vec::new()
    }
    pub fn local_roots(_hard_drives: bool) -> Vec<PathBuf> {
        Vec::new()
    }
    pub fn network_roots() -> Vec<PathBuf> {
        Vec::new()
    }
    pub fn roots_for_letters(_letters: &[String]) -> Vec<PathBuf> {
        Vec::new()
    }
    pub fn running() -> bool {
        false
    }
    pub fn search(
        _query: &str,
        _under: &Path,
        _include_hidden: bool,
        _max: usize,
    ) -> Option<Vec<PathBuf>> {
        None
    }
    pub fn search_ranked(
        _query: &str,
        _under: &Path,
        _include_hidden: bool,
        _max: usize,
        _rank: &(dyn Fn(&str) -> Option<i32> + Sync),
    ) -> Option<Vec<(i32, PathBuf)>> {
        None
    }
    pub fn search_ranked_entries(
        _pattern: &str,
        _under: &Path,
        _include_hidden: bool,
        _dirs_only: bool,
        _max: usize,
        _rank: &(dyn Fn(&str) -> Option<i32> + Sync),
    ) -> Option<Vec<(i32, PathBuf, bool)>> {
        None
    }
    pub fn entries_so_far() -> Vec<(PathBuf, usize)> {
        Vec::new()
    }
    pub fn release_drive(_letter: char) -> usize {
        0
    }
}

pub mod inputlang {
    pub const SETTINGS_ARG: &str = "--ime-settings";
    pub fn settings_helper_main(_args: &[String]) -> i32 {
        0
    }
}

pub mod internet_shortcut {
    use std::path::Path;
    #[derive(Debug, Clone, Default)]
    pub struct InternetShortcut {
        pub url: String,
    }
    pub fn read(path: &Path) -> Result<InternetShortcut, String> {
        let txt = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        for line in txt.lines() {
            if let Some(u) = line.trim().strip_prefix("URL=") {
                return Ok(InternetShortcut {
                    url: u.trim().to_string(),
                });
            }
        }
        Ok(InternetShortcut::default())
    }
    pub fn save(
        path: &Path,
        _shortcut: &InternetShortcut,
        url: &str,
    ) -> Result<InternetShortcut, String> {
        std::fs::write(path, format!("[InternetShortcut]\nURL={url}\n"))
            .map_err(|e| e.to_string())?;
        Ok(InternetShortcut {
            url: url.to_string(),
        })
    }
}

pub mod journal {
    use std::fs::{File, OpenOptions};
    use std::io::{BufWriter, Write};
    use std::path::Path;

    pub struct Writer {
        out: BufWriter<File>,
    }

    impl Writer {
        pub fn create(path: &Path) -> std::io::Result<Self> {
            let f = OpenOptions::new().write(true).create_new(true).open(path)?;
            Ok(Self {
                out: BufWriter::new(f),
            })
        }
        pub fn append(path: &Path) -> std::io::Result<Self> {
            let f = OpenOptions::new().append(true).open(path)?;
            Ok(Self {
                out: BufWriter::new(f),
            })
        }
        pub fn record(&mut self, fields: &[&str]) -> std::io::Result<()> {
            writeln!(self.out, "{}", fields.join("\t"))
        }
        pub fn sync(&mut self) -> std::io::Result<()> {
            self.out.flush()?;
            self.out.get_ref().sync_data()
        }
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct ReadReport {
        pub records: Vec<Vec<String>>,
        pub has_corrupt_tail: bool,
    }

    pub fn read_checked(_path: &Path) -> std::io::Result<ReadReport> {
        Ok(ReadReport::default())
    }
    pub fn read(path: &Path) -> std::io::Result<Vec<Vec<String>>> {
        read_checked(path).map(|r| r.records)
    }
    pub fn rewrite(path: &Path, _records: &[Vec<String>]) -> std::io::Result<Writer> {
        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        Ok(Writer {
            out: BufWriter::new(f),
        })
    }
    pub fn in_use(_path: &Path) -> bool {
        false
    }
}

pub mod shutdown_guard {
    use std::time::Duration;

    pub const DEFAULT_SHUTDOWN_FLUSH_BUDGET: Duration = Duration::from_millis(3_500);

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct ShutdownFlushReport {
        pub active_hooks: usize,
        pub flushed_ok: usize,
        pub lock_timeouts: usize,
        pub sync_failures: usize,
        pub errors: Vec<String>,
    }

    impl ShutdownFlushReport {
        pub fn all_durable(&self) -> bool {
            self.lock_timeouts == 0 && self.sync_failures == 0 && self.errors.is_empty()
        }
    }

    pub struct ActiveSyncGuard;

    pub fn register_durable_sync_hook(
        _cb: impl Fn(Duration) -> Result<(), String> + Send + Sync + 'static,
    ) -> ActiveSyncGuard {
        ActiveSyncGuard
    }
    pub fn register_sync_hook(_cb: impl Fn() + Send + Sync + 'static) -> ActiveSyncGuard {
        ActiveSyncGuard
    }
    pub fn has_unresolved_flush_failure() -> bool {
        false
    }
    pub fn last_flush_report() -> ShutdownFlushReport {
        ShutdownFlushReport::default()
    }
    pub fn last_window_hwnd() -> isize {
        0
    }
    pub fn set_flush_callback(_cb: impl Fn() + Send + Sync + 'static) {}
    pub fn is_shutting_down() -> bool {
        false
    }
    pub fn wait_if_flushing() {}
    pub fn flush_for_shutdown_with_deadline(_total_budget: Duration) -> ShutdownFlushReport {
        ShutdownFlushReport::default()
    }
    pub fn flush_for_shutdown() {}
    pub fn cancel_shutdown_state() {}
    pub fn install_window_hook(_hwnd_raw: isize) {}

    pub struct ShutdownBlockGuard;
    impl ShutdownBlockGuard {
        pub fn acquire(_hwnd_raw: isize, _reason: &str) -> Self {
            Self
        }
        pub fn is_active(&self) -> bool {
            false
        }
    }
}

pub mod jumplist {
    use std::path::{Path, PathBuf};
    pub const NEW_WINDOW_ARG: &str = "--new-window";
    pub type Category = (String, Vec<(String, PathBuf)>);
    pub fn set(
        _exe: &Path,
        _tasks: &[(&str, &str)],
        _categories: &[Category],
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

pub mod jumplists {}

pub mod keys {
    pub fn shift_down() -> bool {
        false
    }
    pub fn ctrl_down() -> bool {
        false
    }
    pub fn alt_down() -> bool {
        false
    }
    pub fn left_button_down() -> bool {
        false
    }
    pub fn shifted_char(_vk: u16) -> Option<String> {
        None
    }
}

pub mod libraries {
    use std::path::PathBuf;
    #[derive(Debug, Clone)]
    pub struct Library {
        pub file: PathBuf,
        pub name: String,
        pub folders: Vec<PathBuf>,
        pub default_save: Option<PathBuf>,
    }
    pub fn list() -> Vec<Library> {
        Vec::new()
    }
    pub fn load(_path: &std::path::Path) -> Option<Library> {
        None
    }
}

pub mod localized {
    use std::path::{Path, PathBuf};
    pub fn expand_env(s: &str) -> String {
        s.to_string()
    }
    pub fn is_network(p: &Path) -> bool {
        let s = p.to_string_lossy();
        s.starts_with("\\\\") || s.starts_with("//") || crate::drives::is_network_path(p)
    }
    pub fn is_known(_p: &Path) -> bool {
        false
    }
    // (a network place GVfs connected is "docs on nas" in the breadcrumb and the tab title, not its mount folder's
    // "smb-share:server=nas,share=docs")
    pub fn folder_label(p: &Path, _attrs: Option<u32>) -> Option<std::sync::Arc<str>> {
        crate::gvfs::mount_label(p).map(Into::into)
    }
    pub fn label_if_known(p: &Path) -> Option<std::sync::Arc<str>> {
        crate::gvfs::mount_label(p).map(Into::into)
    }
    pub fn warm<I: IntoIterator<Item = PathBuf>>(_dirs: I) -> usize {
        0
    }
}

pub mod menu_theme {
    pub fn set_wanted(_dark: Option<bool>) {}
}

pub mod mft {}

pub mod nameindex {
    use std::path::PathBuf;
    pub fn default_excluded_names() -> &'static [&'static str] {
        &[".git", "node_modules", "target", ".cache", "__pycache__"]
    }
    pub fn set_excluded(_dirs: &[PathBuf]) {}
}

pub mod neighbours {
    pub const ARG: &str = "--open-with-folder";
    pub fn helper_main() -> i32 {
        0
    }
    pub fn opens_in_packaged_app(_p: &std::path::Path) -> bool {
        false
    }
    pub fn sort_property(_k: rf_core::sort::SortKey) -> &'static str {
        ""
    }
    pub fn launch(_file: &std::path::Path, _prop: &str, _all: bool) -> anyhow::Result<()> {
        Ok(())
    }
}

pub mod netprobe {}

pub mod network {
    use std::path::{Path, PathBuf};
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LinkType {
        Wifi,
        Ethernet,
        Other,
    }
    #[derive(Debug, Clone)]
    pub struct Share {
        pub name: String,
        pub remark: String,
        pub printer: bool,
    }
    pub fn server_root(_p: &Path) -> Option<String> {
        None
    }
    pub fn shares(_server: &str) -> std::io::Result<Vec<Share>> {
        Ok(Vec::new())
    }
    /// The link toward the outside and its rate in Mbit/s, as on Windows: the interface of the default route
    /// (/proc/net/route), Wi-Fi when it has a `wireless` folder in sysfs (its transmit rate from `iw`), else Ethernet's
    /// `speed`. Issue 2: Ferry's speed estimate had no link to start from on Linux.
    pub fn lan_link() -> Option<(LinkType, u32)> {
        let routes = std::fs::read_to_string("/proc/net/route").ok()?;
        let iface = default_route(&routes)?;
        let sys = Path::new("/sys/class/net").join(&iface);
        if sys.join("wireless").exists() {
            let out = std::process::Command::new("iw")
                .args(["dev", &iface, "link"])
                .output()
                .ok()?;
            return wifi_rate(&String::from_utf8_lossy(&out.stdout)).map(|m| (LinkType::Wifi, m));
        }
        let mbps = std::fs::read_to_string(sys.join("speed"))
            .ok()?
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|m| *m > 0)?;
        let kind = if sys.join("device").exists() {
            LinkType::Ethernet
        } else {
            LinkType::Other
        };
        Some((kind, mbps.min(i64::from(u32::MAX)) as u32))
    }
    /// The interface of the first default route (destination 0.0.0.0) in /proc/net/route's text.
    fn default_route(table: &str) -> Option<String> {
        table
            .lines()
            .skip(1)
            .map(|l| l.split_whitespace().collect::<Vec<_>>())
            .find(|f| f.len() > 2 && f[1] == "00000000")
            .map(|f| f[0].to_string())
    }
    /// "tx bitrate: 135.0 MBit/s ..." in `iw dev <if> link`'s text, in whole Mbit/s.
    fn wifi_rate(text: &str) -> Option<u32> {
        let rest = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("tx bitrate:"))?;
        let m = rest.split_whitespace().next()?.parse::<f32>().ok()?;
        (m >= 1.).then_some(m as u32)
    }
    #[cfg(test)]
    #[test]
    fn the_link_is_read_from_the_route_table_and_iw() {
        let table = "Iface\tDestination\tGateway\tFlags\nwlp3s0\t0044A8C0\t00000000\t0001\nwlp3s0\t00000000\t0144A8C0\t0003\n";
        assert_eq!(default_route(table).as_deref(), Some("wlp3s0"));
        assert_eq!(default_route("Iface\tDestination\n"), None);
        assert_eq!(
            wifi_rate(
                "Connected to x\n\trx bitrate: 150.0 MBit/s\n\ttx bitrate: 135.0 MBit/s MCS 6\n"
            ),
            Some(135)
        );
        assert_eq!(wifi_rate("Not connected.\n"), None);
    }
    /// Linux: the network places GVfs has connected ("docs on nas"), in the sidebar's Network section.
    pub fn network_shortcuts() -> Vec<(String, PathBuf)> {
        crate::gvfs::mounts()
    }
    pub fn map_drive_dialog(_owner: isize) {}
    pub fn disconnect_drive_dialog(_owner: isize) {}
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum SignInPlace {
        Drive(char),
        Share(String),
    }
    pub fn sign_in_place(_path: &std::path::Path) -> Option<SignInPlace> {
        None
    }
    pub fn sign_in_error(_text: &str) -> bool {
        false
    }
    pub fn sign_in_wanted(_path: &std::path::Path, _text: &str) -> bool {
        false
    }
    pub fn sign_in(_place: &SignInPlace) -> bool {
        false
    }
}

pub mod overlays {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    pub fn indexes(
        _dir: &Path,
        _names: Vec<String>,
        _cancel: Arc<AtomicBool>,
    ) -> Vec<(String, i32)> {
        Vec::new()
    }
    pub fn picture(_index: i32, _size: u32) -> Option<crate::thumbs::Bgra> {
        None
    }
}

pub mod pkgverbs {
    use std::path::PathBuf;
    #[derive(Debug, Clone)]
    pub struct IconSpec {
        pub path: PathBuf,
        pub index: Option<i32>,
    }
    #[derive(Debug, Clone)]
    pub struct Shown {
        pub id: usize,
        pub title: String,
        pub icon: Option<IconSpec>,
        pub enabled: bool,
        pub sub: Vec<Shown>,
    }
    pub fn for_items(_paths: &[PathBuf], _background: bool) -> Vec<Shown> {
        Vec::new()
    }
    pub fn invoke(_id: usize) -> anyhow::Result<()> {
        Ok(())
    }
    pub fn load_icon(_spec: &IconSpec, _size: u32) -> Option<crate::thumbs::Bgra> {
        None
    }
}

pub mod press_activate {
    pub fn install(_hwnd: isize) {}
    pub fn press_on_item() {}
}

pub mod preview_host {
    use std::path::Path;
    #[derive(Debug, Clone, Copy, Default)]
    pub struct Colors {
        pub background: u32,
        pub text: u32,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Default)]
    pub struct MediaState {
        pub playing: bool,
        pub position: f64,
        pub duration: f64,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MediaEvent {
        Playing(bool),
        DoubleClick,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum HandlerLookup {
        Found(u32),
        None,
        EmptyKey { ext: String },
        Unregistered { ext: String, clsid: String },
    }
    pub fn handler_for(_path: &Path) -> Option<u32> {
        None
    }
    pub fn lookup_handler(_path: &Path) -> HandlerLookup {
        HandlerLookup::None
    }
    pub fn is_playable(_path: &Path) -> bool {
        false
    }
    pub fn mf_decodes(_codec: &str) -> bool {
        false
    }
    pub fn begin_show(_hwnd: isize) -> u64 {
        0
    }
    pub fn show_gen(
        _epoch: u64,
        _hwnd: isize,
        _path: &Path,
        _rect: [i32; 4],
        _colors: &Colors,
    ) -> bool {
        false
    }
    pub fn reposition(_rect: [i32; 4]) {}
    pub fn hide() {}
    pub fn release_paths(_paths: &[std::path::PathBuf], _limit: std::time::Duration) -> bool {
        true
    }
    pub fn detach_for_hide() {}
    pub fn detach_from(_hwnd: isize) {}
    pub fn set_media_events(_cb: impl Fn(MediaEvent) + Send + 'static) {}
    pub fn media_play(_hwnd: isize, _path: &Path, _rect: Option<[i32; 4]>) {}
    pub fn media_play_from(
        _hwnd: isize,
        _path: &Path,
        _rect: Option<[i32; 4]>,
        _from: Option<f64>,
    ) {
    }
    pub fn media_pause() {}
    pub fn media_toggle() -> Option<bool> {
        None
    }
    pub fn media_seek(_fraction: f64) {}
    pub fn media_reposition(_rect: [i32; 4]) {}
    pub fn media_state() -> Option<MediaState> {
        None
    }
    pub fn media_set_sound(_volume: f32, _muted: bool) {}
}

pub mod propcols {
    use rf_core::propcols::{PropCell, PropKind};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    pub const COMMENT: &str = "System.Comment";

    #[derive(Debug, Clone)]
    pub struct PropInfo {
        pub canonical: String,
        pub display: String,
        pub kind: PropKind,
        pub default_width: u16,
        pub multiple: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Listing {
        Viewable,
        Column,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ReadFail {
        Timeout,
        Unavailable,
        OnlineOnly,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BatchEnd {
        Finished,
        Cancelled,
        Stalled,
    }

    pub trait PropSource: Send + Sync {
        fn read(&self, path: &Path, names: &[Arc<str>]) -> Result<Vec<PropCell>, ReadFail>;
    }

    pub struct SystemSource;
    impl SystemSource {
        pub fn new(_limit: Duration) -> Self {
            Self
        }
        pub fn with_flags(_limit: Duration, _flags: i32) -> Self {
            Self
        }
    }
    impl PropSource for SystemSource {
        fn read(&self, _path: &Path, _names: &[Arc<str>]) -> Result<Vec<PropCell>, ReadFail> {
            Err(ReadFail::Unavailable)
        }
    }

    type FakeAnswer = dyn Fn(&Path, &[Arc<str>]) -> Result<Vec<PropCell>, ReadFail> + Send + Sync;

    pub struct FakeSource {
        answer: Box<FakeAnswer>,
        pub calls: std::sync::atomic::AtomicUsize,
    }

    impl FakeSource {
        pub fn new(
            answer: impl Fn(&Path, &[Arc<str>]) -> Result<Vec<PropCell>, ReadFail>
            + Send
            + Sync
            + 'static,
        ) -> Self {
            Self {
                answer: Box::new(answer),
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl PropSource for FakeSource {
        fn read(&self, path: &Path, names: &[Arc<str>]) -> Result<Vec<PropCell>, ReadFail> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (self.answer)(path, names)
        }
    }

    #[derive(Debug, Clone)]
    pub struct QueueJob {
        pub path: PathBuf,
        pub size: u64,
        pub modified_ms: i64,
    }

    pub struct Done {
        pub job: QueueJob,
        pub names: Arc<[Arc<str>]>,
        pub result: Result<Vec<PropCell>, ReadFail>,
    }

    pub struct ReadQueue;
    impl ReadQueue {
        pub fn new(
            _src: Arc<dyn PropSource>,
            _sink: impl Fn(Done) + Send + Sync + 'static,
        ) -> Self {
            Self
        }
        pub fn replace(&self, _names: Arc<[Arc<str>]>, _jobs: Vec<QueueJob>) {}
        pub fn clear(&self) {}
        pub fn waiting(&self) -> usize {
            0
        }
        pub fn paused(&self) -> bool {
            false
        }
    }

    pub fn list_properties(_which: Listing) -> Vec<PropInfo> {
        Vec::new()
    }
    pub fn describe(names: &[Arc<str>]) -> Vec<Option<PropInfo>> {
        vec![None; names.len()]
    }
    pub const STRIKES: usize = 3;

    pub fn read_batch<T>(
        src: &dyn PropSource,
        jobs: impl IntoIterator<Item = (T, PathBuf)>,
        names: &[Arc<str>],
        cancel: &AtomicBool,
        mut on_result: impl FnMut(T, Result<Vec<PropCell>, ReadFail>),
    ) -> BatchEnd {
        let mut strikes = 0;
        for (tag, path) in jobs {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return BatchEnd::Cancelled;
            }
            let r = src.read(&path, names);
            if r == Err(ReadFail::Timeout) {
                strikes += 1;
                on_result(tag, r);
                if strikes >= STRIKES {
                    return BatchEnd::Stalled;
                }
            } else {
                strikes = 0;
                on_result(tag, r);
            }
        }
        BatchEnd::Finished
    }
}

pub mod recycle_settings {
    pub struct SystemBinSettings;
    impl rf_core::recycle_bin::BinSettingsStore for SystemBinSettings {
        fn read(&self) -> anyhow::Result<rf_core::recycle_bin::BinSettings> {
            Ok(rf_core::recycle_bin::BinSettings {
                volumes: Vec::new(),
                confirm_delete: false,
                confirm_locked: true,
            })
        }
        fn write(&self, _changes: &rf_core::recycle_bin::Changes) -> anyhow::Result<()> {
            Ok(())
        }
    }
}

pub mod removal {
    pub fn start(_on_eject: impl Fn(char, std::sync::mpsc::Sender<()>) + Send + 'static) {}
}

pub mod scrollbars {
    pub fn always_shown() -> bool {
        false
    }
}

pub mod security {
    use std::ffi::CStr;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Right {
        Full,
        Modify,
        ReadExecute,
        List,
        Read,
        Write,
        Special,
    }
    pub const RIGHTS: [Right; 7] = [
        Right::Full,
        Right::Modify,
        Right::ReadExecute,
        Right::List,
        Right::Read,
        Right::Write,
        Right::Special,
    ];
    #[derive(Debug, Clone, Default)]
    pub struct Entry {
        pub name: String,
        pub sid: String,
        pub allow: u32,
        pub deny: u32,
    }
    #[derive(Debug, Clone, Default)]
    pub struct Security {
        pub owner: Option<String>,
        pub group: Option<String>,
        pub uid: u32,
        pub gid: u32,
        pub mode: u32,
        pub entries: Vec<Entry>,
        pub null_dacl: bool,
        pub protected: bool,
    }

    fn user_name(uid: u32) -> String {
        unsafe {
            let pw = libc::getpwuid(uid as libc::uid_t);
            if !pw.is_null() && !(*pw).pw_name.is_null() {
                if let Ok(s) = CStr::from_ptr((*pw).pw_name).to_str() {
                    return format!("{s} ({uid})");
                }
            }
        }
        format!("uid:{uid}")
    }

    fn group_name(gid: u32) -> String {
        unsafe {
            let gr = libc::getgrgid(gid as libc::gid_t);
            if !gr.is_null() && !(*gr).gr_name.is_null() {
                if let Ok(s) = CStr::from_ptr((*gr).gr_name).to_str() {
                    return format!("{s} ({gid})");
                }
            }
        }
        format!("gid:{gid}")
    }

    /// Formats a POSIX mode bitmask as e.g. `rwxr-xr-x (0755)`.
    pub fn format_mode(mode: u32) -> String {
        let bits = mode & 0o7777;
        let mut s = String::with_capacity(9);
        for shift in [6, 3, 0] {
            s.push(if bits & (4 << shift) != 0 { 'r' } else { '-' });
            s.push(if bits & (2 << shift) != 0 { 'w' } else { '-' });
            s.push(if bits & (1 << shift) != 0 { 'x' } else { '-' });
        }
        format!("{s} ({bits:04o})")
    }

    pub fn read(path: &Path) -> anyhow::Result<Security> {
        let m = std::fs::metadata(path)?;
        let uid = m.uid();
        let gid = m.gid();
        let mode = m.mode() & 0o7777;
        Ok(Security {
            owner: Some(user_name(uid)),
            group: Some(group_name(gid)),
            uid,
            gid,
            mode,
            entries: Vec::new(),
            null_dacl: false,
            protected: false,
        })
    }

    pub fn set_mode(path: &Path, mode: u32) -> anyhow::Result<()> {
        let perms = std::fs::Permissions::from_mode(mode & 0o7777);
        std::fs::set_permissions(path, perms)?;
        Ok(())
    }

    pub fn ticks(_mask: u32, _is_dir: bool) -> Vec<Right> {
        Vec::new()
    }
}

pub mod sendto {
    use std::path::PathBuf;
    #[derive(Debug, Clone)]
    pub struct Target {
        pub name: String,
        pub path: PathBuf,
    }
    pub fn folder() -> Option<PathBuf> {
        None
    }
    pub fn targets() -> Vec<Target> {
        Vec::new()
    }
    /// Linux has no SendTo folder ([`targets`] is empty): what the menu's "Send to" offers here are the removable and network
    /// drives, folders, and the items are copied into the one clicked. A name that is taken there keeps both (Windows' drop asks
    /// first; with no one to ask, nothing on the stick is replaced). It did nothing and said nothing before.
    pub fn send(_owner: isize, target: &std::path::Path, paths: &[PathBuf]) -> anyhow::Result<()> {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        anyhow::ensure!(
            target.is_dir(),
            "{} is no folder to copy into",
            target.display()
        );
        let mut tracker =
            crate::fileops::Tracker::new(Box::new(|_, _, _| {}), Arc::new(AtomicBool::new(false)));
        tracker.ask = Some(Box::new(|conflicts| {
            Some(vec![crate::fastcopy::Resolve::KeepBoth; conflicts.len()])
        }));
        crate::ops::transfer(crate::fileops::Transfer::Copy, paths, target, &tracker)?;
        Ok(())
    }
    pub fn drop_on(
        _owner: isize,
        _target: &std::path::Path,
        _paths: &[PathBuf],
    ) -> anyhow::Result<()> {
        anyhow::bail!("drop_on not implemented on Linux yet")
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn sending_copies_into_the_drive_and_a_taken_name_keeps_both() {
            let root = std::env::temp_dir().join(format!("rf-sendto-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let (here, stick) = (root.join("here"), root.join("stick"));
            std::fs::create_dir_all(here.join("folder")).unwrap();
            std::fs::create_dir_all(&stick).unwrap();
            std::fs::write(here.join("a.txt"), b"new").unwrap();
            std::fs::write(here.join("folder/inner.txt"), b"x").unwrap();
            std::fs::write(stick.join("a.txt"), b"old").unwrap();
            super::send(0, &stick, &[here.join("a.txt"), here.join("folder")]).unwrap();
            // the stick's own a.txt is kept, the sent one is beside it; the originals stay
            assert_eq!(std::fs::read(stick.join("a.txt")).unwrap(), b"old");
            let names: Vec<String> = std::fs::read_dir(&stick)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(names.len(), 3, "{names:?}");
            assert!(stick.join("folder/inner.txt").exists() && here.join("a.txt").exists());
            assert!(super::send(0, &stick.join("a.txt"), &[here.join("a.txt")]).is_err());
            std::fs::remove_dir_all(&root).unwrap();
        }
    }
}

pub mod settingscat {
    use std::path::Path;
    use std::sync::Arc;
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Launch {
        Page(String),
        Control(String),
        Command(String),
        Shell(String),
    }
    impl Launch {
        pub fn encode(&self) -> String {
            String::new()
        }
        pub fn decode(_s: &str) -> Option<Launch> {
            None
        }
        pub fn is_classic(&self) -> bool {
            false
        }
    }
    #[derive(Debug, Clone)]
    pub struct Entry {
        pub name: String,
        pub place: String,
        pub keywords: String,
        pub launch: Launch,
    }
    pub fn get_or_start(_cache_dir: &Path) -> Option<Arc<Vec<Entry>>> {
        None
    }
    pub fn open(_l: &Launch) -> anyhow::Result<()> {
        Ok(())
    }
}

pub mod share {
    use std::path::PathBuf;
    pub struct Prepared;
    pub fn prepare(_paths: &[PathBuf]) -> anyhow::Result<Prepared> {
        anyhow::bail!("Windows share sheet is not available on Linux")
    }
    pub fn show(_hwnd: isize, _items: Prepared, _title: &str) -> anyhow::Result<()> {
        Ok(())
    }
}

pub mod shell_switch {
    use std::path::{Path, PathBuf};
    pub fn is_on(_guard: &Path) -> bool {
        false
    }
    pub fn set(_guard: &Path, _on: bool) -> anyhow::Result<()> {
        Ok(())
    }
    pub fn guard_next_to(_exe: &Path) -> Option<PathBuf> {
        None
    }
    pub fn has_shell_app_runtime() -> bool {
        false
    }
}

pub mod shell_window {
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    pub fn wait_for_select(_dir: &Path, _timeout: Duration) -> Option<PathBuf> {
        None
    }
}

pub mod shellfolder {
    use std::path::PathBuf;
    pub const THIS_PC: &str = "::{20D04FE0-3AEA-1069-A2D8-08002B30309D}";
    pub const NETWORK: &str = "::{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}";
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Place {
        pub parsing: String,
        pub name: String,
        pub fs_path: Option<PathBuf>,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ShellChild {
        pub name: String,
        pub parsing: String,
        pub is_folder: bool,
        pub fs_path: Option<PathBuf>,
        pub size: Option<u64>,
        pub modified_ms: Option<i64>,
        pub created_ms: Option<i64>,
    }
    pub fn is_namespace_name(_s: &str) -> bool {
        false
    }
    pub fn browsable(_s: &str) -> Option<Place> {
        None
    }
    pub fn display_name(_parsing: &str) -> Option<String> {
        None
    }
    pub fn parent(_parsing: &str) -> Option<Place> {
        None
    }
    pub fn devices() -> Vec<ShellChild> {
        Vec::new()
    }
    pub fn list(
        _parsing: &str,
        _cancel: &dyn Fn() -> bool,
        _on_batch: &mut dyn FnMut(Vec<ShellChild>),
    ) -> anyhow::Result<usize> {
        Ok(0)
    }
    pub fn to_lines(_children: &[ShellChild]) -> String {
        String::new()
    }
    pub fn from_lines(_s: &str) -> Vec<ShellChild> {
        Vec::new()
    }
    pub fn copy_out(_sources: &[String], _dest: &std::path::Path) -> anyhow::Result<bool> {
        Ok(false)
    }
    pub fn open(_parsing: &str) -> anyhow::Result<()> {
        Ok(())
    }
    pub fn last_segment(parsing: &str) -> &str {
        parsing.rsplit('/').next().unwrap_or(parsing)
    }
}

pub mod shellhost {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ShellMode {
        Explorer,
        Shell,
    }
    pub mod mode {
        use super::ShellMode;
        pub fn detect() -> ShellMode {
            ShellMode::Explorer
        }
    }
    pub mod ready {
        pub const VAR: &str = "RUSTYFILES_SHELL_READY_EVENT";
    }
}

pub mod shortcut {
    use std::path::{Path, PathBuf};
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct ShortcutInfo {
        pub target: PathBuf,
        pub args: String,
        pub working_dir: PathBuf,
        pub icon: String,
        pub icon_index: i32,
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Details {
        pub target: String,
        pub args: String,
        pub working_dir: String,
        pub comment: String,
        pub show: i32,
        pub hotkey: u16,
        pub icon: String,
        pub icon_index: i32,
        pub run_as_admin: bool,
    }
    pub fn resolve(path: &Path) -> anyhow::Result<ShortcutInfo> {
        let target = std::fs::read_link(path)?;
        Ok(ShortcutInfo {
            target,
            ..Default::default()
        })
    }
    pub fn create(link_path: &Path, target: &Path) -> anyhow::Result<()> {
        std::os::unix::fs::symlink(target, link_path)?;
        Ok(())
    }
    pub fn details(_path: &Path) -> anyhow::Result<Details> {
        Ok(Details::default())
    }
    pub fn save(_path: &Path, _d: &Details) -> anyhow::Result<()> {
        Ok(())
    }
    pub fn hotkey_text(_hotkey: u16) -> String {
        String::new()
    }
    pub fn is_access_denied(_err: &anyhow::Error) -> bool {
        false
    }
}

pub mod signature {
    use std::path::Path;
    #[derive(Debug, Clone, Default)]
    pub struct Signature {
        pub signer: String,
        pub issuer: String,
        pub digest: String,
        pub timestamp_ms: Option<i64>,
    }
    #[derive(Debug, Clone)]
    pub struct Signatures {
        pub list: Vec<Signature>,
        pub verdict: Result<(), String>,
    }
    impl Default for Signatures {
        fn default() -> Self {
            Self {
                list: Vec::new(),
                verdict: Ok(()),
            }
        }
    }
    pub fn read(_path: &Path) -> Option<Signatures> {
        None
    }
}

pub mod snip {}

pub mod sound {
    pub fn notify() {}
    pub fn error() {}
}

pub mod startup {}

pub mod statepipe {
    use std::time::Duration;
    pub fn pipe_name() -> String {
        String::new()
    }
    pub fn serve(_answer: impl Fn() -> String + Send + 'static) -> bool {
        false
    }
    pub fn ask(_wait: Duration) -> Option<String> {
        None
    }
}

pub mod stayup {}

pub mod switcher {
    pub mod activate {
        pub trait ActivateOps {}
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Outcome {
            Done,
            Gone,
            Flashed,
        }
        pub struct Win32Ops;
        impl ActivateOps for Win32Ops {}
        pub fn activate(_ops: &mut dyn ActivateOps, _hwnd: isize) -> Outcome {
            Outcome::Gone
        }
    }
    pub mod source {
        use std::path::PathBuf;
        pub fn exe_of(_pid: u32) -> Option<PathBuf> {
            None
        }
        pub fn is_on_current_virtual_desktop(_h: isize) -> bool {
            true
        }
    }
}

pub mod syncroots {
    use std::path::PathBuf;
    #[derive(Debug, Clone)]
    pub struct SyncRoot {
        pub id: String,
        pub name: String,
        pub path: PathBuf,
    }
    impl SyncRoot {
        pub fn shell_item(&self) -> Option<String> {
            None
        }
    }
    pub fn list() -> Vec<SyncRoot> {
        Vec::new()
    }
    pub fn pinned_folders() -> Vec<SyncRoot> {
        Vec::new()
    }
    pub fn without_root_items(pinned: Vec<SyncRoot>, roots: &[SyncRoot]) -> Vec<SyncRoot> {
        pinned
            .into_iter()
            .filter(|p| !roots.iter().any(|r| r.path == p.path))
            .collect()
    }
}

pub mod sysparams {
    pub fn client_area_animation() -> bool {
        true
    }
    pub fn snap_to_default_button() -> bool {
        false
    }
    pub fn put_pointer_in(_hwnd: isize, _x: i32, _y: i32) -> bool {
        false
    }
}

pub mod sysstatus {}
pub mod taskbar_autohide {
    pub const NOTE_FILE: &str = "taskbar-autohide-before";
}
pub mod taskbar_hide {}

pub mod taskbar_progress {
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum State {
        None,
        Busy,
        Normal(f32),
        Paused(f32),
        Error(f32),
    }
    pub fn set(_hwnd: isize, _state: State) {}
}

pub mod tasklist {}
pub mod toasts {}

pub mod tray {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TrayEvent {
        Open,
        NewWindow,
        Settings,
        Quit,
    }
    #[derive(Debug, Clone, Default)]
    pub struct Labels {
        pub tooltip: String,
        pub open: String,
        pub new_window: String,
        pub settings: String,
        pub quit: String,
    }
    pub fn set_handler(_f: impl Fn(TrayEvent) + Send + 'static) {}
    pub fn show(_labels: Labels) {}
    pub fn hide() {}
    pub fn set_icon_file(_file: Option<&str>) {}
    pub fn notify(title: &str, body: &str) {
        let _ = std::process::Command::new("notify-send")
            .args(["--app-name=RustyFiles", title, body])
            .spawn();
    }
}

pub mod tray_wire {}
pub mod trayhost {}

pub mod ui_watch {
    pub fn start(_what: &'static str) {}
}

pub mod usn {
    #[derive(Debug, Clone, Copy)]
    pub struct Gap;
}

pub mod vfiles {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Clash {
        KeepBoth,
        Skip,
        Replace,
    }
    #[derive(Debug, Clone, Default)]
    pub struct Progress<'a> {
        pub bytes: (u64, u64),
        pub files: (usize, usize),
        pub current: Option<&'a str>,
    }
    #[derive(Debug, Clone, Default)]
    pub struct Pasted {
        pub arrived: Vec<PathBuf>,
        pub failed: usize,
        pub first_error: Option<String>,
        pub cancelled: bool,
    }
    pub fn clipboard_has() -> bool {
        false
    }
    pub fn clipboard_clashes(_dest: &Path) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }
    pub fn paste_clipboard_with(
        _dest: &Path,
        _clash: Clash,
        _progress: &mut dyn FnMut(Progress),
        _cancel: &AtomicBool,
    ) -> anyhow::Result<Pasted> {
        Ok(Pasted::default())
    }
    pub fn drag_paths(_data: *mut std::ffi::c_void, _fetch: bool) -> Option<Vec<PathBuf>> {
        None
    }
    pub fn keep_dropped(paths: Vec<PathBuf>) -> Vec<PathBuf> {
        paths
    }
}

pub mod weather {}

pub mod weather_location {
    pub fn windows_permission_cached() -> bool {
        false
    }
}

pub mod winkey {}
pub mod workfit {}

pub mod wsearch {
    use std::path::{Path, PathBuf};
    #[derive(Debug, Clone)]
    pub struct Hit {
        pub path: PathBuf,
        pub entry: rf_core::Entry,
    }
    pub fn is_indexed(_root: &Path) -> bool {
        false
    }
    pub fn search(
        _root: &Path,
        _query: &str,
        _max: usize,
        _cancel: &dyn Fn() -> bool,
        _on_batch: &mut dyn FnMut(Vec<Hit>),
    ) -> anyhow::Result<u64> {
        Ok(0)
    }
}

pub mod package {
    use std::path::{Path, PathBuf};
    pub fn full_name() -> Option<String> {
        None
    }
    pub fn store_update_available() -> anyhow::Result<bool> {
        Ok(false)
    }
    pub fn launch_path(exe: &Path) -> PathBuf {
        exe.to_path_buf()
    }
    pub fn is_packaged() -> bool {
        false
    }
    pub fn sync_uninstall_check(_needed: bool) {}
}

pub mod folder_procs {
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    pub fn lies_in(exe: &Path, dir: &Path) -> bool {
        exe.starts_with(dir)
    }
    pub fn running_in(_dir: &Path) -> Vec<(u32, PathBuf)> {
        Vec::new()
    }
    pub fn end_in(_dir: &Path, _wait: Duration) -> usize {
        0
    }
}

pub mod holders {
    pub fn own_handles_on(_letter: char) -> Vec<String> {
        Vec::new()
    }
    pub fn all_handles_on(_letter: char) -> (Vec<String>, Vec<String>) {
        (Vec::new(), Vec::new())
    }
}

pub mod duplicates {
    use crate::diskusage::DiskTree;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[repr(u8)]
    pub enum Phase {
        Sizes = 0,
        Starts = 1,
        Whole = 2,
        Done = 3,
    }

    #[derive(Default)]
    pub struct Progress {
        phase: AtomicU8,
        pub files_done: AtomicU64,
        pub files_total: AtomicU64,
        pub bytes_done: AtomicU64,
        pub bytes_total: AtomicU64,
    }
    impl Progress {
        pub fn phase(&self) -> Phase {
            match self.phase.load(Ordering::Relaxed) {
                0 => Phase::Sizes,
                1 => Phase::Starts,
                2 => Phase::Whole,
                _ => Phase::Done,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Dup {
        pub path: PathBuf,
        pub modified: u64,
        pub links: Vec<PathBuf>,
        pub protected: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Group {
        pub size: u64,
        pub files: Vec<Dup>,
    }
    impl Group {
        pub fn wasted(&self) -> u64 {
            let plain = self.files.iter().filter(|d| d.links.is_empty()).count() as u64;
            let keep = if plain as usize == self.files.len() {
                1
            } else {
                0
            };
            self.size * plain.saturating_sub(keep)
        }
    }

    #[derive(Debug, Default, Clone)]
    pub struct Outcome {
        pub groups: Vec<Group>,
        pub skipped: u32,
        pub cancelled: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Candidate {
        pub path: PathBuf,
        pub size: u64,
    }

    pub struct DupScan {
        progress: Arc<Progress>,
        outcome: Option<Outcome>,
    }
    impl DupScan {
        pub fn start(_tree: Arc<DiskTree>, _under: u32, _min: u64) -> DupScan {
            let progress = Arc::new(Progress::default());
            progress.phase.store(Phase::Done as u8, Ordering::Relaxed);
            DupScan {
                progress,
                outcome: Some(Outcome::default()),
            }
        }
        pub fn progress(&self) -> &Progress {
            &self.progress
        }
        pub fn take(&self) -> Option<Outcome> {
            self.outcome.clone()
        }
        pub fn cancel(&self) {}
    }

    pub fn unchanged(_path: &Path, _size: u64, _modified: u64) -> bool {
        false
    }
    pub fn readers_for(_root: &Path) -> usize {
        1
    }
}

/// Pictures on Linux: the source is decoded here (the `image` crate covers the formats this
/// app opens) and `rf-convert` writes it in the asked format next to the original, as the
/// Windows layer does. Part of the Linux port (issue 1362).
pub mod convert {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};

    use rf_convert::{Frame, Picture, PictureFormat, PictureOptions};

    pub struct Outcome {
        pub source: PathBuf,
        pub result: anyhow::Result<PathBuf>,
    }

    /// The source's EXIF note as the result is to carry it, when the options ask for it and the format holds one (JPEG, PNG,
    /// WebP): the same rule as the Windows layer's converter.
    fn exif_for(source: &Path, format: PictureFormat, options: &PictureOptions) -> Option<Vec<u8>> {
        if options.metadata == rf_convert::Metadata::Remove
            || !matches!(
                format,
                PictureFormat::Jpeg | PictureFormat::Png | PictureFormat::Webp
            )
        {
            return None;
        }
        rf_convert::read_exif(source)
            .and_then(|raw| rf_convert::prepare_exif(&raw, options.metadata))
    }

    /// The frames of an animated source (GIF, APNG, WebP), each a full canvas of the animation's size, or `None` when the source
    /// holds one frame or its decoder is not here. A frame is drawn at its own place on the canvas (`left`, `top`) over the one
    /// before it, which is what a GIF that does not clear its frames expects.
    fn animation(source: &Path) -> Option<Vec<Frame>> {
        use image::AnimationDecoder as _;
        let reader = image::ImageReader::open(source)
            .ok()?
            .with_guessed_format()
            .ok()?;
        let format = reader.format()?;
        let file = reader.into_inner();
        let frames = match format {
            image::ImageFormat::Gif => image::codecs::gif::GifDecoder::new(file)
                .ok()?
                .into_frames()
                .collect_frames()
                .ok()?,
            image::ImageFormat::Png => image::codecs::png::PngDecoder::new(file)
                .ok()?
                .apng()
                .ok()?
                .into_frames()
                .collect_frames()
                .ok()?,
            image::ImageFormat::WebP => image::codecs::webp::WebPDecoder::new(file)
                .ok()?
                .into_frames()
                .collect_frames()
                .ok()?,
            _ => return None,
        };
        if frames.len() < 2 {
            return None;
        }
        let (w, h) = frames.iter().fold((0u32, 0u32), |(w, h), f| {
            (
                w.max(f.left().saturating_add(f.buffer().width())),
                h.max(f.top().saturating_add(f.buffer().height())),
            )
        });
        if w == 0 || h == 0 {
            return None;
        }
        let mut out = Vec::with_capacity(frames.len());
        let mut canvas = image::RgbaImage::new(w, h);
        for f in frames {
            let (num, den) = f.delay().numer_denom_ms();
            image::imageops::replace(
                &mut canvas,
                f.buffer(),
                i64::from(f.left()),
                i64::from(f.top()),
            );
            out.push(Frame {
                width: w,
                height: h,
                rgba: canvas.clone().into_raw(),
                delay_ms: num / den.max(1),
            });
        }
        Some(out)
    }

    /// One picture: `source` decoded, written as `format` into the folder it is in. Gives the new file, which is never the
    /// original (`rf_convert::write_new` numbers a name that is taken). An animated source keeps its frames for a format that
    /// holds them, unless the options ask for the first frame only.
    pub fn picture(
        source: &Path,
        format: PictureFormat,
        options: &PictureOptions,
    ) -> anyhow::Result<PathBuf> {
        let dir = source
            .parent()
            .ok_or_else(|| anyhow::anyhow!("{} has no folder", source.display()))?;
        let name = rf_convert::target_name(source, format.ext());
        let exif = exif_for(source, format, options);
        if !options.first_frame_only
            && rf_convert::holds_animation(format)
            && let Some(frames) = animation(source)
        {
            let bytes = rf_convert::encode_animation(&frames, format, options)?;
            return Ok(rf_convert::write_new(dir, &name, &bytes)?);
        }
        let decoded = image::ImageReader::open(source)?
            .with_guessed_format()?
            .decode()?;
        let rgba = decoded.to_rgba8();
        let bytes = rf_convert::encode_picture_with(
            Picture {
                width: rgba.width(),
                height: rgba.height(),
                rgba: rgba.as_raw(),
            },
            format,
            options,
            exif.as_deref(),
        )?;
        Ok(rf_convert::write_new(dir, &name, &bytes)?)
    }

    /// Converts a batch, one file after another: `progress(done, total, name)` as each file ends, and `cancel` stops the files not
    /// yet begun (one in work is finished, so no half-written file is left). The outcomes are in the order of `sources`, and a
    /// file that was not begun is not among them.
    pub fn pictures(
        sources: &[PathBuf],
        format: PictureFormat,
        options: &PictureOptions,
        cancel: &AtomicBool,
        progress: &(dyn Fn(u32, u32, &str) + Sync),
    ) -> Vec<Outcome> {
        let total = sources.len() as u32;
        let mut out = Vec::with_capacity(sources.len());
        for (i, source) in sources.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let result = picture(source, format, options);
            let name = source
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            progress(i as u32 + 1, total, &name);
            out.push(Outcome {
                source: source.clone(),
                result,
            });
        }
        out
    }

    pub fn pictures_with(
        sources: &[PathBuf],
        cancel: &AtomicBool,
        progress: &(dyn Fn(u32, u32, &str) + Sync),
        convert: &(dyn Fn(&Path) -> anyhow::Result<PathBuf> + Sync + std::panic::RefUnwindSafe),
    ) -> Vec<Outcome> {
        let total = sources.len() as u32;
        let mut out = Vec::with_capacity(sources.len());
        for (i, source) in sources.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let result = convert(source);
            let name = source
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            progress(i as u32 + 1, total, &name);
            out.push(Outcome {
                source: source.clone(),
                result,
            });
        }
        out
    }

    #[cfg(test)]
    mod tests {
        use std::path::{Path, PathBuf};
        use std::sync::atomic::AtomicBool;

        use rf_convert::{PictureFormat, PictureOptions};

        use super::{picture, pictures};

        fn scratch(name: &str) -> PathBuf {
            let d = std::env::temp_dir()
                .join(format!("rf-linux-convert-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            d
        }

        fn png(path: &Path, w: u32, h: u32) {
            image::RgbaImage::from_pixel(w, h, image::Rgba([200, 30, 40, 255]))
                .save(path)
                .unwrap();
        }

        /// A two-frame animated GIF, 8x8.
        fn gif(path: &Path) {
            use image::codecs::gif::GifEncoder;
            let mut bytes = Vec::new();
            {
                let mut enc = GifEncoder::new(&mut bytes);
                for color in [[255, 0, 0, 255], [0, 0, 255, 255]] {
                    let img = image::RgbaImage::from_pixel(8, 8, image::Rgba(color));
                    enc.encode_frame(image::Frame::from_parts(
                        img,
                        0,
                        0,
                        image::Delay::from_numer_denom_ms(100, 1),
                    ))
                    .unwrap();
                }
            }
            std::fs::write(path, bytes).unwrap();
        }

        #[test]
        fn a_picture_is_converted_next_to_its_original() {
            let d = scratch("one");
            let src = d.join("photo.png");
            png(&src, 40, 20);
            let out = picture(&src, PictureFormat::Jpeg, &PictureOptions::default()).unwrap();
            assert_eq!(out.parent(), Some(d.as_path()));
            assert_eq!(out.file_name().unwrap(), "photo.jpg");
            let back = image::open(&out).unwrap();
            assert_eq!((back.width(), back.height()), (40, 20));
            assert!(src.exists(), "the original stays");
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn the_asked_longest_side_is_kept() {
            let d = scratch("side");
            let src = d.join("big.png");
            png(&src, 400, 200);
            let options = PictureOptions {
                max_side: Some(40),
                ..Default::default()
            };
            let out = picture(&src, PictureFormat::Png, &options).unwrap();
            let back = image::open(&out).unwrap();
            assert_eq!((back.width(), back.height()), (40, 20));
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn an_icon_holds_the_usual_sizes() {
            let d = scratch("ico");
            let src = d.join("logo.png");
            png(&src, 300, 150);
            let out = picture(&src, PictureFormat::Ico, &PictureOptions::default()).unwrap();
            let bytes = std::fs::read(&out).unwrap();
            // ICONDIR: reserved 0, type 1, then the number of pictures inside
            assert_eq!(&bytes[..4], [0, 0, 1, 0]);
            let count = u16::from_le_bytes([bytes[4], bytes[5]]);
            assert!(
                count >= 4,
                "an icon of a 300 px picture holds several sizes, not {count}"
            );
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn an_animated_gif_keeps_its_frames() {
            use image::AnimationDecoder as _;
            let d = scratch("anim");
            let src = d.join("anim.gif");
            gif(&src);
            let out = picture(&src, PictureFormat::Gif, &PictureOptions::default()).unwrap();
            let bytes = std::fs::read(&out).unwrap();
            let frames = image::codecs::gif::GifDecoder::new(std::io::Cursor::new(bytes))
                .unwrap()
                .into_frames()
                .collect_frames()
                .unwrap();
            assert_eq!(frames.len(), 2);
            // and the first frame only, when asked
            let still = picture(
                &src,
                PictureFormat::Gif,
                &PictureOptions {
                    first_frame_only: true,
                    ..Default::default()
                },
            )
            .unwrap();
            let bytes = std::fs::read(&still).unwrap();
            let frames = image::codecs::gif::GifDecoder::new(std::io::Cursor::new(bytes))
                .unwrap()
                .into_frames()
                .collect_frames()
                .unwrap();
            assert_eq!(frames.len(), 1);
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn a_batch_reports_each_file_and_stops_when_cancelled() {
            let d = scratch("batch");
            for n in ["a.png", "b.png", "c.png"] {
                png(&d.join(n), 10, 10);
            }
            let sources = [d.join("a.png"), d.join("b.png"), d.join("c.png")];
            let seen = std::sync::Mutex::new(Vec::new());
            let progress = |done: u32, total: u32, name: &str| {
                seen.lock().unwrap().push((done, total, name.to_string()))
            };
            let out = pictures(
                &sources,
                PictureFormat::Jpeg,
                &PictureOptions::default(),
                &AtomicBool::new(false),
                &progress,
            );
            assert_eq!(out.len(), 3);
            assert!(out.iter().all(|o| o.result.is_ok()));
            assert_eq!(seen.lock().unwrap().len(), 3);
            assert_eq!(
                seen.lock().unwrap().last().unwrap(),
                &(3, 3, "c.png".to_string())
            );
            // cancelled before it starts: nothing is begun, nothing is reported
            let seen = std::sync::Mutex::new(Vec::new());
            let progress = |done: u32, total: u32, name: &str| {
                seen.lock().unwrap().push((done, total, name.to_string()))
            };
            let out = pictures(
                &sources,
                PictureFormat::Jpeg,
                &PictureOptions::default(),
                &AtomicBool::new(true),
                &progress,
            );
            assert!(out.is_empty());
            assert!(seen.lock().unwrap().is_empty());
            let _ = std::fs::remove_dir_all(&d);
        }
    }
}

pub mod convert_audio {
    use rf_convert::{AudioFormat, AudioOptions};
    use std::path::{Path, PathBuf};

    pub fn convert_file(
        _source: &Path,
        _format: AudioFormat,
        _options: &AudioOptions,
        _on_dest: &dyn Fn(&Path),
        _progress: &mut dyn FnMut(f32),
        _cancel: &dyn Fn() -> bool,
    ) -> anyhow::Result<Option<PathBuf>> {
        anyhow::bail!("audio conversion is not implemented on Linux yet")
    }
}

pub mod convert_video {
    pub fn encoders() -> rf_convert::Encoders {
        rf_convert::Encoders::default()
    }
    pub fn encoders_cached() -> rf_convert::Encoders {
        rf_convert::Encoders::default()
    }
    pub fn default_options() -> rf_convert::VideoOptions {
        rf_convert::VideoOptions::default()
    }
}

pub mod thumb_disk {
    use crate::thumbs::Bgra;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct Key;
    pub struct Store;

    pub fn configure(_dir: Option<PathBuf>, _enabled: bool, _limit_mb: u64) {}
    pub fn store() -> Option<Arc<Store>> {
        None
    }
    pub fn usage() -> Option<(u64, u64)> {
        None
    }
    pub fn clear_async(_dir: Option<PathBuf>) {}
    pub fn key_for(_path: &Path, _px: u32, _fit: u32, _kind: u8) -> Option<(Arc<Store>, Key)> {
        None
    }
    pub fn get_safe(_store: &Store, _key: &Key) -> Option<Bgra> {
        None
    }
    pub fn put_safe(_store: &Store, _key: &Key, _b: &Bgra) {}
}

pub mod embedded_thumb {
    use crate::thumbs::Bgra;
    use std::path::Path;
    pub fn set_enabled(_on: bool) {}
    pub fn handles(_path: &Path) -> bool {
        false
    }
    pub fn thumbnail(_path: &Path, _size: u32) -> Option<Bgra> {
        None
    }
}

pub mod wt_profiles {
    use crate::thumbs::Bgra;
    #[derive(Clone)]
    pub struct Profile {
        pub name: String,
        pub id: String,
        pub unique_name: bool,
        pub icon: Option<Bgra>,
    }
    pub fn profiles(_px: u32) -> Vec<Profile> {
        Vec::new()
    }
}

pub mod cursor_blur {
    pub const ARG: &str = "--cursor-blur";
    pub const MIN_LENGTH: u8 = 10;
    pub const MAX_LENGTH: u8 = 150;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Params {
        pub opacity: u8,
        pub length: u8,
        pub min_speed: u8,
        pub hide: bool,
        pub hide_speed: u8,
        pub blur: bool,
        pub shake: bool,
    }

    impl Default for Params {
        fn default() -> Self {
            Self {
                opacity: 50,
                length: 25,
                min_speed: 29,
                hide: true,
                hide_speed: 30,
                blur: true,
                shake: false,
            }
        }
    }
}

pub mod fp_guard {
    pub fn install() {}
    pub fn taken_away() -> u32 {
        0
    }
}

pub mod remote {
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};

    use crate::sftp;

    // (a server's items, as rf-win's remote.rs: SFTP is here, FTP is not yet)
    fn is_sftp(url: &str) -> bool {
        sftp::is_sftp(Path::new(url))
    }
    fn unsupported() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "FTP is not implemented on Linux yet",
        )
    }

    /// Snapshot identity of an open local file handle used to detect mid-read mutation.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct LocalHandleStamp {
        pub dev: u64,
        pub ino: u64,
        pub byte_len: u64,
        pub mtime_sec: i64,
        pub mtime_nsec: i64,
        pub ctime_sec: i64,
        pub ctime_nsec: i64,
    }

    /// Captures `(dev, ino, byte_len, mtime, ctime)` directly from an open POSIX file descriptor
    /// via `fstat`, rejecting non-regular files (symlinks, directories, FIFOs, devices).
    pub fn local_handle_stamp(file: &std::fs::File) -> std::io::Result<LocalHandleStamp> {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to upload non-regular file / symlink",
            ));
        }
        Ok(LocalHandleStamp {
            dev: meta.dev(),
            ino: meta.ino(),
            byte_len: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }

    pub(crate) fn open_local_regular_file(path: &Path) -> std::io::Result<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)?;
        let _ = local_handle_stamp(&f)?;
        Ok(f)
    }

    /// Strips credentials, sensitive query/fragment tokens, and control/bidi characters from
    /// remote URLs or error text using the canonical `rf-core` redactor.
    pub fn redact_remote_url(url: &str) -> String {
        rf_core::history::redact_remote_url(url)
    }

    /// Joins a child name onto an FTP or SFTP directory URL.
    pub fn child_url(dir_url: &str, name: &str) -> String {
        format!(
            "{}/{name}",
            dir_url.replace('\\', "/").trim_end_matches('/')
        )
    }

    pub const MAX_REMOTE_VERIFY_BYTES: u64 = 64 * 1024 * 1024;

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct RemoteBatchReport {
        pub files_verified: usize,
        pub empty_dirs_verified: usize,
        pub unverified_large_files: Vec<String>,
        pub ads_sources_count: usize,
        pub local_deletion_disabled_by_policy: bool,
    }

    impl RemoteBatchReport {
        pub fn user_warning(&self, is_move: bool, is_rtl: bool) -> Option<String> {
            let mut lines = Vec::new();
            if is_move {
                if is_rtl {
                    lines.push("تم تنفيذ النقل إلى الخادم البعيد كنسخة مُتحقق منها فقط، وتم الاحتفاظ بجميع الملفات المحلية الأصلية لحماية بياناتك.".to_string());
                } else {
                    lines.push("Remote Move is executed safely as Copy-only in this release. All original local files were preserved.".to_string());
                }
            }
            if !self.unverified_large_files.is_empty() {
                let n = self.unverified_large_files.len();
                if is_rtl {
                    lines.push(format!("تحذير: {n} ملف(ات) تجاوزت حد التحقق (64 MiB) وتم رفعها دون التحقق الكامل من بصمة SHA-256."));
                } else {
                    lines.push(format!(
                        "Warning: {n} file(s) exceeded the 64 MiB readback verification cap and were NOT fully SHA-256 verified: {}",
                        self.unverified_large_files.join(", ")
                    ));
                }
            }
            if self.ads_sources_count > 0 {
                let n = self.ads_sources_count;
                if is_rtl {
                    lines.push(format!("ملاحظة: {n} ملف(ات) تحتوي على تدفقات NTFS البديلة (مثل Zone.Identifier) ولن تُحفظ على خادم FTP/SFTP."));
                } else {
                    lines.push(format!(
                        "Notice: {n} local source file(s) contained NTFS alternate data streams (e.g., Zone.Identifier) which are not preserved on FTP/SFTP."
                    ));
                }
            }
            (!lines.is_empty()).then(|| lines.join("\n\n"))
        }
    }

    pub fn exists(url: &str) -> std::io::Result<bool> {
        if is_sftp(url) {
            sftp::exists(url)
        } else {
            Err(unsupported())
        }
    }

    pub fn dir_exists(url: &str) -> std::io::Result<bool> {
        if is_sftp(url) {
            sftp::dir_exists(url)
        } else {
            Err(unsupported())
        }
    }

    pub fn find_duplicate_batch_basenames(sources: &[PathBuf]) -> Vec<String> {
        let mut seen_lower = HashSet::new();
        let mut dups = Vec::new();
        for s in sources {
            if let Some(name) = s.file_name().and_then(|n| n.to_str()) {
                let key = name.to_lowercase();
                if !seen_lower.insert(key) {
                    dups.push(name.to_string());
                }
            }
        }
        dups
    }

    pub trait RemoteTransport {
        fn exists(&mut self, url: &str) -> std::io::Result<bool>;
        fn dir_exists(&mut self, url: &str) -> std::io::Result<bool>;
        fn make_dir(&mut self, parent_url: &str, name: &str) -> std::io::Result<()>;
        fn delete(&mut self, url: &str, is_dir: bool) -> std::io::Result<()>;
        fn upload_file_handle_hashed(
            &mut self,
            file: &mut std::fs::File,
            remote_file_url: &str,
        ) -> std::io::Result<([u8; 32], u64)>;
        fn remote_file_sha256(
            &mut self,
            url: &str,
            max_bytes: u64,
        ) -> std::io::Result<Option<[u8; 32]>>;
    }

    struct LiveTransport;

    impl RemoteTransport for LiveTransport {
        fn exists(&mut self, url: &str) -> std::io::Result<bool> {
            exists(url)
        }
        fn dir_exists(&mut self, url: &str) -> std::io::Result<bool> {
            dir_exists(url)
        }
        fn make_dir(&mut self, parent_url: &str, name: &str) -> std::io::Result<()> {
            make_dir(parent_url, name)
        }
        fn delete(&mut self, url: &str, is_dir: bool) -> std::io::Result<()> {
            delete(url, is_dir)
        }
        fn upload_file_handle_hashed(
            &mut self,
            file: &mut std::fs::File,
            remote_file_url: &str,
        ) -> std::io::Result<([u8; 32], u64)> {
            if is_sftp(remote_file_url) {
                sftp::upload_file_handle_hashed(file, remote_file_url)
            } else {
                Err(unsupported())
            }
        }
        fn remote_file_sha256(
            &mut self,
            url: &str,
            max_bytes: u64,
        ) -> std::io::Result<Option<[u8; 32]>> {
            if is_sftp(url) {
                sftp::remote_file_sha256(url, max_bytes)
            } else {
                Err(unsupported())
            }
        }
    }

    fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }

    fn checked_local_basename(local: &Path) -> std::io::Result<&str> {
        let name = local.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid local name: {}", local.display()),
            )
        })?;
        if !sftp::safe_name(name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unsafe remote upload basename: {:?}", redact_remote_url(name)),
            ));
        }
        Ok(name)
    }

    fn cleanup_rejected_upload(
        transport: &mut dyn RemoteTransport,
        remote_url: &str,
        primary: std::io::Error,
    ) -> std::io::Error {
        match transport.delete(remote_url, false) {
            Ok(()) => primary,
            Err(ce) => std::io::Error::new(
                primary.kind(),
                redact_remote_url(&format!(
                    "{primary} (additionally failed deleting unverified remote file '{}': {ce})",
                    redact_remote_url(remote_url)
                )),
            ),
        }
    }

    fn upload_and_verify_item_with(
        transport: &mut dyn RemoteTransport,
        local: &Path,
        dest_dir_url: &str,
        max_verify_bytes: u64,
        report: &mut RemoteBatchReport,
        depth: u32,
    ) -> std::io::Result<()> {
        if depth > 64 {
            return Err(std::io::Error::other(
                "directory nesting too deep for remote upload",
            ));
        }
        let name = checked_local_basename(local)?;
        let meta = std::fs::symlink_metadata(local)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to upload symlink: {}", local.display()),
            ));
        }
        let remote_url = child_url(dest_dir_url, name);
        if meta.is_dir() {
            if let Err(mk_err) = transport.make_dir(dest_dir_url, name)
                && !transport.dir_exists(&remote_url).unwrap_or(false)
            {
                return Err(std::io::Error::new(
                    mk_err.kind(),
                    redact_remote_url(&mk_err.to_string()),
                ));
            }
            let mut child_count = 0usize;
            let mut child_paths = Vec::new();
            for entry in std::fs::read_dir(local)? {
                let e = entry?;
                child_paths.push(e.path());
                child_count += 1;
            }
            let dups = find_duplicate_batch_basenames(&child_paths);
            if !dups.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "duplicate target basename(s) inside '{}': {}",
                        local.display(),
                        dups.join(", ")
                    ),
                ));
            }
            for cp in child_paths {
                upload_and_verify_item_with(
                    transport,
                    &cp,
                    &remote_url,
                    max_verify_bytes,
                    report,
                    depth + 1,
                )?;
            }
            if child_count == 0 {
                if !transport.dir_exists(&remote_url)? {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!(
                            "empty directory missing on remote server after creation: {}",
                            redact_remote_url(&remote_url)
                        ),
                    ));
                }
                report.empty_dirs_verified += 1;
            }
            return Ok(());
        }

        let mut file = open_local_regular_file(local)?;
        let (stream_digest, uploaded_len) =
            transport.upload_file_handle_hashed(&mut file, &remote_url)?;
        if uploaded_len > max_verify_bytes {
            report.unverified_large_files.push(name.to_string());
            return Ok(());
        }
        match transport.remote_file_sha256(&remote_url, max_verify_bytes)? {
            Some(remote_digest) if ct_eq_32(&remote_digest, &stream_digest) => {
                report.files_verified += 1;
                Ok(())
            }
            Some(_) => Err(cleanup_rejected_upload(
                transport,
                &remote_url,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "remote SHA-256 content mismatch for '{}' (equal-size or corrupted upload rejected)",
                        redact_remote_url(name)
                    ),
                ),
            )),
            None => Err(cleanup_rejected_upload(
                transport,
                &remote_url,
                std::io::Error::other(format!(
                    "remote SHA-256 verification unavailable for '{}' (size {uploaded_len} <= cap {max_verify_bytes})",
                    redact_remote_url(name)
                )),
            )),
        }
    }

    pub fn upload_and_verify_batch_with(
        transport: &mut dyn RemoteTransport,
        sources: &[PathBuf],
        dest_dir_url: &str,
        max_verify_bytes: u64,
    ) -> std::io::Result<RemoteBatchReport> {
        let mut names = Vec::with_capacity(sources.len());
        for s in sources {
            names.push(checked_local_basename(s)?);
        }
        let dups = find_duplicate_batch_basenames(sources);
        if !dups.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "duplicate target basename(s) in upload batch: {}",
                    dups.join(", ")
                ),
            ));
        }
        let mut existing = Vec::new();
        for name in names {
            let child = child_url(dest_dir_url, name);
            if transport.exists(&child)? {
                existing.push(name.to_string());
            }
        }
        if !existing.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "remote target(s) already exist; refusing silent overwrite: {}",
                    existing.join(", ")
                ),
            ));
        }
        let mut report = RemoteBatchReport {
            local_deletion_disabled_by_policy: true,
            ..RemoteBatchReport::default()
        };
        for s in sources {
            upload_and_verify_item_with(transport, s, dest_dir_url, max_verify_bytes, &mut report, 0)?;
        }
        Ok(report)
    }

    pub fn upload_and_verify_batch(
        sources: &[PathBuf],
        dest_dir_url: &str,
    ) -> std::io::Result<RemoteBatchReport> {
        let mut transport = LiveTransport;
        upload_and_verify_batch_with(
            &mut transport,
            sources,
            dest_dir_url,
            MAX_REMOTE_VERIFY_BYTES,
        )
    }

    pub fn delete(url: &str, is_dir: bool) -> std::io::Result<()> {
        if is_sftp(url) {
            sftp::delete(url, is_dir)
        } else {
            Err(unsupported())
        }
    }
    pub fn rename(url: &str, new_name: &str) -> std::io::Result<()> {
        if is_sftp(url) {
            sftp::rename(url, new_name)
        } else {
            Err(unsupported())
        }
    }
    pub fn make_dir(dir_url: &str, name: &str) -> std::io::Result<()> {
        if is_sftp(dir_url) {
            sftp::make_dir(dir_url, name)
        } else {
            Err(unsupported())
        }
    }
    pub fn new_file(dir_url: &str, name: &str) -> std::io::Result<()> {
        if is_sftp(dir_url) {
            sftp::new_file(dir_url, name)
        } else {
            Err(unsupported())
        }
    }
    pub fn download(url: &str, dest: &Path) -> std::io::Result<()> {
        if is_sftp(url) {
            sftp::download(url, dest)
        } else {
            Err(unsupported())
        }
    }
    pub fn download_into(url: &str, is_dir: bool, dest_dir: &Path) -> std::io::Result<PathBuf> {
        if is_sftp(url) {
            sftp::download_into(url, is_dir, dest_dir)
        } else {
            Err(unsupported())
        }
    }
    pub fn download_checked(
        url: &str,
        is_dir: bool,
        dest_dir: &Path,
    ) -> std::io::Result<sftp::Fetched> {
        if is_sftp(url) {
            sftp::download_checked(url, is_dir, dest_dir)
        } else {
            Err(unsupported())
        }
    }
    pub fn upload(local: &Path, dir_url: &str) -> std::io::Result<()> {
        if is_sftp(dir_url) {
            sftp::upload(local, dir_url)
        } else {
            Err(unsupported())
        }
    }
    pub fn upload_tree(local: &Path, dir_url: &str) -> std::io::Result<()> {
        if is_sftp(dir_url) {
            sftp::upload_tree(local, dir_url)
        } else {
            Err(unsupported())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use sha2::{Digest, Sha256};
        use std::collections::{HashMap, HashSet};
        use std::io::Read;

        struct MockRemote {
            files: HashMap<String, Vec<u8>>,
            dirs: HashSet<String>,
            corrupt_readback: Option<Vec<u8>>,
            mutate_source_after_open: Option<PathBuf>,
            fail_delete: bool,
            deleted_urls: Vec<String>,
        }

        impl MockRemote {
            fn new() -> Self {
                let mut dirs = HashSet::new();
                dirs.insert("sftp://mock/out".to_string());
                Self {
                    files: HashMap::new(),
                    dirs,
                    corrupt_readback: None,
                    mutate_source_after_open: None,
                    fail_delete: false,
                    deleted_urls: Vec::new(),
                }
            }
        }

        impl RemoteTransport for MockRemote {
            fn exists(&mut self, url: &str) -> std::io::Result<bool> {
                Ok(self.files.contains_key(url) || self.dirs.contains(url))
            }
            fn dir_exists(&mut self, url: &str) -> std::io::Result<bool> {
                Ok(self.dirs.contains(url))
            }
            fn make_dir(&mut self, parent_url: &str, name: &str) -> std::io::Result<()> {
                self.dirs.insert(child_url(parent_url, name));
                Ok(())
            }
            fn delete(&mut self, url: &str, _is_dir: bool) -> std::io::Result<()> {
                if self.fail_delete {
                    return Err(std::io::Error::other(format!("cannot delete {url}")));
                }
                self.deleted_urls.push(url.to_string());
                self.files.remove(url);
                Ok(())
            }
            fn upload_file_handle_hashed(
                &mut self,
                file: &mut std::fs::File,
                remote_file_url: &str,
            ) -> std::io::Result<([u8; 32], u64)> {
                let pre = local_handle_stamp(file)?;
                let mut data = Vec::new();
                file.read_to_end(&mut data)?;
                if let Some(p) = self.mutate_source_after_open.take() {
                    std::fs::write(&p, b"MUTATED-IN-PLACE-SAME-OR-DIFF")?;
                }
                let post = local_handle_stamp(file)?;
                if post != pre || data.len() as u64 != pre.byte_len {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "local source file changed during upload",
                    ));
                }
                let digest: [u8; 32] = Sha256::digest(&data).into();
                let stored = self.corrupt_readback.clone().unwrap_or(data.clone());
                self.files.insert(remote_file_url.to_string(), stored);
                Ok((digest, data.len() as u64))
            }
            fn remote_file_sha256(
                &mut self,
                url: &str,
                max_bytes: u64,
            ) -> std::io::Result<Option<[u8; 32]>> {
                let Some(bytes) = self.files.get(url) else {
                    return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "missing"));
                };
                if bytes.len() as u64 > max_bytes {
                    return Ok(None);
                }
                Ok(Some(Sha256::digest(bytes).into()))
            }
        }

        fn temp_dir(tag: &str) -> PathBuf {
            let p = std::env::temp_dir().join(format!(
                "rf-linux-remote-{tag}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            p
        }

        #[test]
        fn redteam_posix_local_handle_stamp_tracks_real_fstat_and_rejects_non_regular() {
            let root = temp_dir("stamp");
            let a = root.join("a.bin");
            let b = root.join("b.bin");
            let link = root.join("link.bin");
            let subdir = root.join("sub");
            std::fs::create_dir_all(&subdir).unwrap();
            std::fs::write(&a, b"hello").unwrap();
            std::fs::write(&b, b"hello").unwrap();
            std::os::unix::fs::symlink(&a, &link).unwrap();

            let fa = std::fs::File::open(&a).unwrap();
            let fb = std::fs::File::open(&b).unwrap();
            let sa = local_handle_stamp(&fa).unwrap();
            let sb = local_handle_stamp(&fb).unwrap();
            assert_ne!(sa.ino, 0);
            assert_ne!(sa.ino, sb.ino, "distinct inodes must produce distinct stamps");
            assert_eq!(sa.byte_len, 5);

            // In-place mutation changes stamp even when byte length stays identical.
            std::fs::write(&a, b"HELLO").unwrap();
            let sa_after = local_handle_stamp(&fa).unwrap();
            assert_ne!(sa, sa_after, "in-place mutation must invalidate handle stamp");

            // Symlink rejected by open_local_regular_file (O_NOFOLLOW).
            assert!(
                open_local_regular_file(&link).is_err(),
                "symlink must be refused by O_NOFOLLOW"
            );
            // Directory rejected by local_handle_stamp (!S_ISREG).
            let fdir = std::fs::File::open(&subdir).unwrap();
            assert_eq!(
                local_handle_stamp(&fdir).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
            let _ = std::fs::remove_dir_all(&root);
        }

        #[test]
        fn redteam_sha256_mismatch_deletes_corrupted_remote_file_and_redacts_cleanup_errors() {
            let root = temp_dir("mismatch-cleanup");
            let f = root.join("data.bin");
            std::fs::write(&f, b"ABCDEFGH").unwrap();

            // 1. Corrupted readback deletes the published corrupted file from remote.
            let mut mock = MockRemote::new();
            mock.corrupt_readback = Some(b"ABCDEXYZ".to_vec());
            let err = upload_and_verify_batch_with(
                &mut mock,
                &[f.clone()],
                "sftp://alice:SECRET_99@mock/out",
                MAX_REMOTE_VERIFY_BYTES,
            )
            .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
            assert!(
                !mock
                    .files
                    .contains_key("sftp://alice:SECRET_99@mock/out/data.bin"),
                "corrupted remote file must be removed on SHA-256 mismatch"
            );
            assert_eq!(mock.deleted_urls.len(), 1);
            assert!(!err.to_string().contains("SECRET_99"));

            // 2. If remote delete fails during mismatch cleanup, error stays redacted.
            let mut mock_fail_del = MockRemote::new();
            mock_fail_del.corrupt_readback = Some(b"ABCDEXYZ".to_vec());
            mock_fail_del.fail_delete = true;
            let err2 = upload_and_verify_batch_with(
                &mut mock_fail_del,
                &[f.clone()],
                "sftp://alice:SECRET_99@mock/out",
                MAX_REMOTE_VERIFY_BYTES,
            )
            .unwrap_err();
            let msg2 = err2.to_string();
            assert!(msg2.contains("mismatch"), "{msg2}");
            assert!(msg2.contains("failed deleting unverified remote file"), "{msg2}");
            assert!(!msg2.contains("SECRET_99"), "cleanup error leaked secret: {msg2}");
            assert!(!msg2.contains("alice"), "cleanup error leaked user: {msg2}");

            // 3. Mid-upload local mutation detected via real fstat stamp.
            let mut mock_mut = MockRemote::new();
            mock_mut.mutate_source_after_open = Some(f.clone());
            let err3 = upload_and_verify_batch_with(
                &mut mock_mut,
                &[f],
                "sftp://mock/out",
                MAX_REMOTE_VERIFY_BYTES,
            )
            .unwrap_err();
            assert_eq!(err3.kind(), std::io::ErrorKind::InvalidData);
            assert!(err3.to_string().contains("changed"), "{err3}");
            let _ = std::fs::remove_dir_all(&root);
        }

        #[test]
        fn redteam_unsafe_local_basename_rejected_before_upload() {
            let root = temp_dir("unsafe-name");
            let bad = root.join("evil:ads");
            std::fs::write(&bad, b"x").unwrap();
            let mut mock = MockRemote::new();
            let err = upload_and_verify_batch_with(
                &mut mock,
                &[bad],
                "sftp://mock/out",
                MAX_REMOTE_VERIFY_BYTES,
            )
            .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(mock.files.is_empty());
            let _ = std::fs::remove_dir_all(&root);
        }

        #[test]
        fn redact_remote_url_strips_special_char_credentials() {
            assert_eq!(
                redact_remote_url("sftp://user:p@ss?#123@host.example:2222/dir/a@b.txt"),
                "sftp://host.example:2222/dir/a@b.txt"
            );
            assert_eq!(
                redact_remote_url("sftp://host.example/pub/file.bin"),
                "sftp://host.example/pub/file.bin"
            );
        }

        #[test]
        fn local_handle_stamp_detects_content_growth() {
            let p = std::env::temp_dir().join(format!("rf-linux-stamp-{}.bin", std::process::id()));
            std::fs::write(&p, b"abc").unwrap();
            let f = std::fs::File::open(&p).unwrap();
            let pre = local_handle_stamp(&f).unwrap();
            assert_eq!(pre.byte_len, 3);
            std::fs::write(&p, b"abcdef").unwrap();
            let post = local_handle_stamp(&f).unwrap();
            assert_ne!(pre, post);
            assert_eq!(post.byte_len, 6);
            drop(f);
            let _ = std::fs::remove_file(&p);
        }
    }
}
