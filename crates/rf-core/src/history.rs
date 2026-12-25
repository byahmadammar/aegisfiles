use std::path::{Path, PathBuf};

/// Where a tab is pointing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Location {
    Home,
    Path(PathBuf),
    RecycleBin,
    Search {
        root: PathBuf,
        query: String,
    },
    Settings,
    /// All files carrying a tag (see `tags::TagStore`).
    Tag(u32),
    /// A Windows library (`.library-ms`), shown as the merged contents of its folders.
    Library {
        file: PathBuf,
        name: String,
    },
    /// A folder of the shell namespace without a file-system path (an MTP phone under This PC,
    /// Phone Link's mobile devices, Network…). `parsing` is the desktop-absolute parsing name
    /// the shell takes back; `name` is what it shows (may be empty: then the last part of
    /// `parsing` stands in until the shell has been asked).
    Shell {
        parsing: String,
        name: String,
    },
    /// Where the space goes under a folder or drive (the disk usage view).
    DiskUsage(PathBuf),
    /// HyperDownload's page: what is downloading and what was downloaded.
    Downloads,
}

impl Location {
    pub fn this_pc() -> Self {
        Self::Shell {
            parsing: THIS_PC_PARSING.into(),
            name: String::new(),
        }
    }

    /// Is this the shell's This PC folder itself (not a phone or another folder under it)?
    pub fn is_this_pc(&self) -> bool {
        matches!(self, Self::Shell { parsing, .. } if parsing.trim_end_matches('\\').eq_ignore_ascii_case(THIS_PC_PARSING))
    }

    pub fn from_shell_name(s: &str) -> Option<Location> {
        if let Some(search) = Location::from_search_ms(s) {
            return Some(search);
        }
        let s = s
            .trim()
            .trim_matches('"')
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        match s.as_str() {
            THIS_PC_PARSING
            | "shell:mycomputerfolder"
            | "shell:::{20d04fe0-3aea-1069-a2d8-08002b30309d}" => Some(Self::this_pc()),
            HOME_SHELL_PARSING | "::{679f85cb-0220-4080-b29b-5540cc05aab6}" => Some(Self::Home),
            "::{645ff040-5081-101b-9f08-00aa002f954e}"
            | "shell:recyclebinfolder"
            | "shell:::{645ff040-5081-101b-9f08-00aa002f954e}" => Some(Location::RecycleBin),
            // (HyperDownload's page, as a saved session names it)
            "rustyfiles:downloads" => Some(Location::Downloads),
            _ => None,
        }
    }

    /// A Windows search link, as Explorer, the Start menu and other apps hand one to the file
    /// manager: `search-ms:query=rapor&crumb=location:C%3A%5CUsers` (percent-encoded, `crumb`
    /// may repeat; the first `location:` is the folder searched). `None` without a query or a
    /// location.
    pub fn from_search_ms(s: &str) -> Option<Location> {
        let s = s.trim().trim_matches('"');
        let rest = s
            .get(..10)
            .filter(|p| p.eq_ignore_ascii_case("search-ms:"))
            .map(|_| &s[10..])?;
        let (mut query, mut root) = (None, None);
        for part in rest.split('&') {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            let v = percent_decode(v);
            match k.to_ascii_lowercase().as_str() {
                "query" => query = Some(v),
                "crumb" if root.is_none() => {
                    if let Some(loc) = v
                        .get(..9)
                        .filter(|p| p.eq_ignore_ascii_case("location:"))
                        .map(|_| &v[9..])
                    {
                        root = Some(PathBuf::from(loc));
                    }
                }
                _ => {}
            }
        }
        let query = query.filter(|q| !q.trim().is_empty())?;
        Some(Location::Search {
            root: root?,
            query: query.trim().to_string(),
        })
    }

    /// The same place with its path tidied (see [`clean_path`]).
    pub fn cleaned(self) -> Location {
        match self {
            Location::Path(p) => Location::Path(clean_path(&p)),
            Location::Search { root, query } => Location::Search {
                root: clean_path(&root),
                query,
            },
            Location::DiskUsage(p) => Location::DiskUsage(clean_path(&p)),
            other => other,
        }
    }

    pub fn path(&self) -> Option<&Path> {
        match self {
            Location::Path(p) => Some(p),
            // (a search with no folder, started on Home, has no folder for commands: issue 377)
            Location::Search { root, .. } if !root.as_os_str().is_empty() => Some(root),
            _ => None,
        }
    }

    /// Parent for the "Up" button.
    pub fn parent(&self) -> Option<Location> {
        match self {
            // `\\server\share` → `\\server` (lists the server's shares)
            Location::Path(p) if unc_share_root(p).is_some() => {
                unc_share_root(p).map(Location::Path)
            }
            // the host of an FTP site is its top, however the site is opened (ftp, ftps, sftp)
            Location::Path(p) if is_site_root(p) => Some(Location::Home),
            Location::Path(p) => match p.parent() {
                Some(par) if !par.as_os_str().is_empty() => Some(Location::Path(par.to_path_buf())),
                _ if p.has_root()
                    && matches!(p.components().next(), Some(std::path::Component::Prefix(prefix)) if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_))) =>
                {
                    Some(Self::this_pc())
                }
                _ => Some(Location::Home),
            },
            Location::Search { root, .. } => Some(Location::Path(root.clone())),
            Location::DiskUsage(p) => Some(Location::Path(p.clone())),
            Location::RecycleBin
            | Location::Settings
            | Location::Tag(_)
            | Location::Library { .. }
            | Location::Downloads => Some(Location::Home),
            Location::Shell { parsing, .. } => Some(shell_parent(parsing)),
            Location::Home => None,
        }
    }

    pub fn title(&self) -> String {
        match self {
            Location::Home => "Ana Sayfa".into(),
            Location::RecycleBin => "Geri Dönüşüm Kutusu".into(),
            Location::Settings => "Ayarlar".into(),
            Location::Tag(_) => "Etiket".into(),
            Location::Search { query, .. } => {
                crate::tr::tr("Arama: {query}").replace("{query}", query)
            }
            Location::Library { name, .. } => name.clone(),
            Location::Shell { parsing, name }
                if name.is_empty() && parsing.eq_ignore_ascii_case(THIS_PC_PARSING) =>
            {
                "Bu bilgisayar".into()
            }
            Location::Shell { parsing, name } if name.is_empty() => {
                shell_last_segment(parsing).to_string()
            }
            Location::Shell { name, .. } => name.clone(),
            Location::DiskUsage(p) => {
                crate::tr::tr("Disk kullanımı — {name}").replace("{name}", &display_name(p))
            }
            Location::Downloads => "HyperDownload".into(),
            Location::Path(p) => display_name(p),
        }
    }
}

/// Last part of a shell parsing name (`::{GUID}\Foo` → `Foo`).
pub fn shell_last_segment(parsing: &str) -> &str {
    let t = parsing.trim_end_matches('\\');
    t.rsplit('\\').next().unwrap_or(t)
}

pub const HOME_SHELL_PARSING: &str = "::{f874310e-b6b7-47dc-bc84-b9e6b38f5903}";
const THIS_PC_PARSING: &str = "::{20d04fe0-3aea-1069-a2d8-08002b30309d}";

/// The folder above a shell parsing name, by its text: `…\Internal storage\DCIM` →
/// `…\Internal storage`. A device's own name starts with `\\?\` (`::{This PC}\\?\usb#…`), so a
/// cut that would land inside that prefix goes to what precedes it. This PC and the roots of
/// the namespace go to Home.
pub fn shell_parent(parsing: &str) -> Location {
    let t = parsing.trim_end_matches('\\');
    let up = match t.rfind('\\') {
        None => "",
        Some(cut) => {
            let head = &t[..cut];
            if head.ends_with(r"\\?") || head.ends_with('\\') {
                head.trim_end_matches(['?', '\\'])
            } else {
                head
            }
        }
    };
    if up.is_empty() {
        return Location::Home;
    }
    if up.eq_ignore_ascii_case(THIS_PC_PARSING) {
        return Location::this_pc();
    }
    Location::Shell {
        parsing: up.to_string(),
        name: String::new(),
    }
}

/// Whether `p` is the host at the top of a file-transfer site: `ftp://host`, `ftps://host/`,
/// `sftp://user@host:22`. All three schemes open a site, and none of them has anything above the
/// host: `ftp:` is not a folder.
fn is_site_root(p: &Path) -> bool {
    let Some(s) = p.to_str() else { return false };
    let s = s.replace('\\', "/");
    let Some((scheme, rest)) = s.split_once("://") else {
        return false;
    };
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "ftp" | "ftps" | "ftpes" | "sftp"
    ) {
        return false;
    }
    !rest.is_empty() && !rest.trim_end_matches('/').contains('/')
}

/// For exactly `\\server\share` (optionally with a trailing separator) returns `\\server`.
/// WSL (`\\wsl$`, `\\wsl.localhost`) has no share list: going up from a distro goes Home.
fn unc_share_root(p: &Path) -> Option<PathBuf> {
    let s = p.to_str()?.trim_end_matches('\\');
    let rest = s.strip_prefix(r"\\")?;
    if rest.starts_with(['?', '.']) {
        return None;
    }
    let (server, share) = rest.split_once('\\')?;
    if server.eq_ignore_ascii_case("wsl$") || server.eq_ignore_ascii_case("wsl.localhost") {
        return None;
    }
    (!server.is_empty() && !share.is_empty() && !share.contains('\\'))
        .then(|| PathBuf::from(format!(r"\\{server}")))
}

/// A pinned folder's label: [`display_name`], except that a share root (`\\server\docker`) is called by its share's name, the
/// way Explorer's Quick access does. `Path::file_name` has nothing for a share root, so the label used to be the whole path (discussion 1581).
pub fn pin_name(p: &Path) -> String {
    let share = p.to_str().and_then(|s| {
        let rest = s.trim_end_matches('\\').strip_prefix(r"\\")?;
        if rest.starts_with(['?', '.']) {
            return None;
        }
        let (server, share) = rest.split_once('\\')?;
        (!server.is_empty() && !share.is_empty() && !share.contains('\\'))
            .then(|| share.to_string())
    });
    share.unwrap_or_else(|| display_name(p))
}

/// Unicode directional override / embedding / isolate characters that can visually spoof
/// filenames, hostnames, or UI text (e.g., RLO extension spoofing).
pub fn is_bidi_override_or_isolate(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// All Unicode bidirectional control characters (overrides, embeddings, isolates, and marks)
/// disallowed in untrusted URLs, hostnames, and security prompts.
pub fn is_bidi_control(c: char) -> bool {
    is_bidi_override_or_isolate(c) || matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}')
}

/// "C:\" → "C:", "C:\Users\x" → "x"; on Unix "/" stays "/".
pub fn display_name(p: &Path) -> String {
    let raw = p.to_string_lossy();
    // Redact full URLs BEFORE extracting the leaf segment so passwords containing `/` or `\`
    // (or query/fragment tokens) can never be sliced in half and leaked into tab titles or UI.
    if raw.contains("://") {
        let safe = redact_credentials(&raw);
        let norm = safe.replace('\\', "/");
        let after_scheme = match norm.find("://") {
            Some(i) => &norm[i + 3..],
            None => norm.as_str(),
        };
        let trimmed = after_scheme.trim_end_matches('/');
        if let Some(leaf) = trimmed.rsplit('/').next().filter(|s| !s.is_empty()) {
            return leaf.to_string();
        }
        return safe;
    }
    match p.file_name() {
        Some(n) => redact_credentials(&n.to_string_lossy()),
        None => {
            let trimmed = raw.trim_end_matches(['\\', '/']);
            // the Unix root has no name and nothing left once its "/" is trimmed (Windows
            // keeps its own answers: "C:\" → "C:")
            #[cfg(unix)]
            if trimmed.is_empty() && !p.as_os_str().is_empty() {
                return "/".to_string();
            }
            redact_credentials(trimmed)
        }
    }
}

/// Drops a password from URL-style text while keeping the username when present:
/// `ftp://user:pw@host/x` → `ftp://user@host/x`, `ftp://:pw@host/x` → `ftp://host/x`,
/// and a bare `user:pw@host` (a path component) → `user@host`.
/// Also handles multiple embedded URLs, passwords containing `@`, `:`, `/`, `\`, `?`, `#`,
/// `%40`, `%3A`, whitespace, or Unicode, IPv6 literals, sensitive query/fragment tokens,
/// and strips dangerous control / bidi-override characters. Local paths without `://`
/// (e.g. `C:\a@b:c`) are returned unchanged.
pub fn redact_credentials(s: &str) -> String {
    redact_text_impl(s, true, false, false)
}

/// Canonical diagnostic/error URL redactor: strips ALL `user[:pass]@` credentials (both
/// username and password), normalizes slashes inside URLs, redacts sensitive query parameters
/// (`?password=...`, `?token=...`, etc.) and `#fragments`, redacts multiple URLs or bare
/// `user:pass@host` tokens embedded in a single message, and neutralizes control characters
/// (CRLF, NUL, `\u{1}`) and bidi controls.
pub fn redact_remote_url(s: &str) -> String {
    redact_text_impl(s, false, true, true)
}

fn find_encoded_colon(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.len() < 3 {
        return None;
    }
    for i in 0..=b.len() - 3 {
        if b[i] == b'%' && b[i + 1] == b'3' && matches!(b[i + 2], b'a' | b'A') {
            return Some(i);
        }
    }
    None
}

fn find_userinfo_colon(userinfo: &str) -> Option<usize> {
    match (userinfo.find(':'), find_encoded_colon(userinfo)) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn is_valid_hostport_only(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let core = match s.find(['?', '#']) {
        Some(i) => &s[..i],
        None => s,
    };
    if core.is_empty() {
        return false;
    }
    if let Some(rest) = core.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return false;
        };
        if ipv6.is_empty()
            || !ipv6.contains(':')
            || !ipv6
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.' | '%' | '_' | '-'))
        {
            return false;
        }
        return after.is_empty()
            || after.strip_prefix(':').is_some_and(|p| {
                !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok()
            });
    }
    if core.contains('[') || core.contains(']') || find_encoded_colon(core).is_some() {
        return false;
    }
    match core.split_once(':') {
        None => true,
        Some((host, port)) => {
            !host.is_empty()
                && !host.chars().any(|c| c.is_whitespace() || c.is_control())
                && !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit())
                && port.parse::<u16>().is_ok()
        }
    }
}

fn is_sensitive_query_key(raw_key: &str) -> bool {
    let k = raw_key.trim().to_ascii_lowercase();
    if k.is_empty() {
        return false;
    }
    k == "pw"
        || [
            "pass", "pwd", "secret", "token", "auth", "key", "cred", "sig", "session", "jwt",
            "bearer", "cookie", "private",
        ]
        .iter()
        .any(|needle| k.contains(needle))
}

fn find_url_prose_end(s: &str, stop_on_space: bool) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b':' && i + 1 < bytes.len() && bytes[i + 1] == b' ' {
            return i;
        }
        if matches!(
            b,
            b'\r' | b'\n' | b')' | b']' | b'"' | b'\'' | b'>'
        ) {
            return i;
        }
        if stop_on_space && matches!(b, b' ' | b'\t') {
            return i;
        }
        i += 1;
    }
    s.len()
}

fn redact_query_and_fragment(s: &str, has_next_url: bool) -> String {
    // Split off fragment (`#...`) first if present.
    let (before_hash, hash_part) = match s.find('#') {
        Some(idx) => {
            let after = &s[idx + 1..];
            let end = find_url_prose_end(after, has_next_url);
            let frag = &after[..end];
            let trailing = &after[end..];
            let replacement = if frag.is_empty() {
                format!("#{trailing}")
            } else {
                format!("#[redacted]{trailing}")
            };
            (&s[..idx], Some(replacement))
        }
        None => (s, None),
    };

    let mut out = match before_hash.find('?') {
        Some(q_idx) => {
            let prefix = &before_hash[..q_idx];
            let after_q = &before_hash[q_idx + 1..];
            let q_end = find_url_prose_end(after_q, has_next_url);
            let query = &after_q[..q_end];
            let trailing = &after_q[q_end..];

            let mut rebuilt = String::with_capacity(before_hash.len() + 16);
            rebuilt.push_str(prefix);
            rebuilt.push('?');
            let mut rest = query;
            let mut first = true;
            while !rest.is_empty() || first {
                first = false;
                let (part, sep, next) = match rest.find(['&', ';']) {
                    Some(i) => (&rest[..i], Some(&rest[i..i + 1]), &rest[i + 1..]),
                    None => (rest, None, ""),
                };
                if let Some((k, _v)) = part.split_once('=') {
                    if is_sensitive_query_key(k) {
                        rebuilt.push_str(k);
                        rebuilt.push_str("=[redacted]");
                    } else {
                        rebuilt.push_str(part);
                    }
                } else {
                    rebuilt.push_str(part);
                }
                if let Some(ch) = sep {
                    rebuilt.push_str(ch);
                    rest = next;
                } else {
                    break;
                }
            }
            rebuilt.push_str(trailing);
            rebuilt
        }
        None => before_hash.to_string(),
    };

    if let Some(h) = hash_part {
        out.push_str(&h);
    }
    out
}

fn find_credential_tail_end(s: &str, _has_next_url: bool) -> usize {
    // Only stop scanning spilled credential tails at error prose separator `": "` or line breaks,
    // NOT at `)` / `]` / `"` / `'` / `>` which can legitimately appear inside passwords containing `/`.
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' && i + 1 < bytes.len() && bytes[i + 1] == b' ' {
            return i;
        }
        if matches!(bytes[i], b'\r' | b'\n') {
            return i;
        }
        i += 1;
    }
    s.len()
}

fn find_scheme_starts(s: &str) -> Vec<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut out: Vec<(usize, usize)> = Vec::new();
    let mut search_from = 0;
    while let Some(rel) = s[search_from..].find("://") {
        let sep = search_from + rel;
        let mut start = sep;
        while start > search_from {
            let b = bytes[start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                start -= 1;
            } else {
                break;
            }
        }
        if start < sep && bytes[start].is_ascii_alphabetic() {
            // Avoid mistaking `://` inside a password for a separate embedded URL:
            // covers `user:sec://ret@h`, `user:p1/TOPSECRET://foo@h`, `user:sec://ret/more@h`,
            // `user:p@1/TOPSECRET://foo@h`, and `user:my sec://ret@h`.
            let inside_prev_password = out.last().is_some_and(|&(_, prev_after)| {
                let between = &s[prev_after..start];
                let after = &s[sep + 3..];
                let after_end = find_credential_tail_end(after, false);
                if !after[..after_end].contains('@')
                    || find_userinfo_colon(between).is_none()
                    || between.contains(": ")
                {
                    return false;
                }
                if !between.contains('@') {
                    // Previous URL has not closed its userinfo with `@` yet: if still in the same
                    // contiguous token (no whitespace) or before any path separator, `://` is inside
                    // the password rather than a separate URL after prose.
                    return !between.chars().any(char::is_whitespace)
                        || !between.contains(['/', '\\']);
                }
                let prev_byte = bytes[start - 1];
                !between.chars().any(char::is_whitespace)
                    && (matches!(prev_byte, b'/' | b'\\')
                        || (prev_byte == b':' && !between.contains(['/', '\\', ',', ';'])))
            });
            if !inside_prev_password {
                out.push((start, sep + 3));
            }
        }
        search_from = sep + 3;
    }
    out
}

fn is_local_fs_path_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    s.starts_with("\\\\")
        || s.starts_with('/')
        || (b.len() >= 2
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b.len() == 2 || matches!(b[2], b'\\' | b'/')))
}

fn normalize_url_part_slashes(seg: &str) -> String {
    // Only normalize backslashes inside the URL portion (before prose error suffix `": "`),
    // leaving trailing error prose untouched.
    let end = match seg.find(": ") {
        Some(i) => i,
        None => seg.len(),
    };
    let mut out = String::with_capacity(seg.len());
    out.push_str(&seg[..end].replace('\\', "/"));
    out.push_str(&seg[end..]);
    out
}

fn redact_after_host(after_host: &str, has_next_url: bool, keep_user: bool) -> String {
    let qf = redact_query_and_fragment(after_host, has_next_url);
    // Redact any bare `user:pass@host` tokens in trailing prose *after* this URL's host/path
    // (skipping token 0 so legitimate `host.example:21/dir/a@b.txt` is never altered).
    let colon_space = qf.find(": ");
    let first_ws = qf.find(char::is_whitespace);
    let prose_start = match (colon_space, first_ws) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    match prose_start {
        Some(idx) => format!(
            "{}{}",
            &qf[..idx],
            redact_bare_credentials_in_prose(&qf[idx..], keep_user)
        ),
        None => qf,
    }
}

fn redact_one_scheme_segment(
    scheme: &str,
    raw_seg: &str,
    has_next_url: bool,
    keep_user: bool,
    normalize_slashes: bool,
) -> String {
    let owned_seg;
    let seg = if normalize_slashes {
        owned_seg = normalize_url_part_slashes(raw_seg);
        owned_seg.as_str()
    } else {
        raw_seg
    };

    let first_sep = seg.find(['/', '\\']).unwrap_or(seg.len());
    let head = &seg[..first_sep];
    let tail = &seg[first_sep..];

    if let Some(mut at) = head.rfind('@') {
        // Handle hostile passwords containing BOTH `@` and `/` or `\` across ANY number of
        // slashes (with or without a trailing `/dir` or `:port`), e.g.:
        // - `sftp://user:p@ss/word@host.example`
        // - `sftp://user:p@1/SECRET/p@2@host:22/dir`
        // while still preserving legitimate `@` filenames like `ftp://u:p@host.example:21/dir/a@b.txt`.
        if find_userinfo_colon(&head[..at]).is_some() && !tail.is_empty() {
            let tail_end = find_credential_tail_end(tail, has_next_url);
            let url_tail = &tail[..tail_end];
            let head_host = &head[at + 1..];
            let head_looks_qualified = head_host.contains('.') || head_host.contains(':');
            for (rel_at, _) in url_tail.match_indices('@').rev() {
                let seg_start = url_tail[..rel_at]
                    .rfind(['/', '\\'])
                    .map_or(0, |i| i + 1);
                let seg_end = url_tail[rel_at + 1..]
                    .find(['/', '\\'])
                    .map_or(url_tail.len(), |i| rel_at + 1 + i);
                let after_rel_at_raw = &url_tail[rel_at + 1..seg_end];
                let after_rel_at_end = find_url_prose_end(after_rel_at_raw, true);
                let after_rel_at = &after_rel_at_raw[..after_rel_at_end];
                let has_more_path = seg_end < url_tail.len();
                let looks_like_hostport =
                    after_rel_at.contains(':') && is_valid_hostport_only(after_rel_at);
                let multi_at_in_seg = url_tail[seg_start..rel_at].contains('@');
                if has_more_path || looks_like_hostport || multi_at_in_seg || !head_looks_qualified
                {
                    at = first_sep + rel_at;
                    break;
                }
            }
        }

        let userinfo = &seg[..at];
        let after_at = redact_after_host(&seg[at + 1..], has_next_url, keep_user);
        if keep_user {
            return match find_userinfo_colon(userinfo) {
                Some(0) => format!("{scheme}{after_at}"),
                Some(colon) => format!("{scheme}{}@{after_at}", &userinfo[..colon]),
                None => format!("{scheme}{userinfo}@{after_at}"),
            };
        }
        return format!("{scheme}{after_at}");
    }

    // No `@` before the first separator. Check whether `head` is a valid `host[:port]` (or
    // IPv6 literal) vs credentials whose password spilled across `/` or `\` (or truncated URL
    // like `sftp://user:secret/dir` with no `@` at all).
    let head_check = if tail.is_empty() {
        let end = find_url_prose_end(head, true);
        &head[..end]
    } else {
        head
    };
    if is_valid_hostport_only(head_check) {
        return format!("{scheme}{}", redact_after_host(seg, has_next_url, keep_user));
    }

    // `head` contains a non-port colon (`:` or `%3A`): credentials leaked across `/` or missing `@`.
    let tail_cred_end = find_credential_tail_end(tail, has_next_url);
    let url_tail = &tail[..tail_cred_end];
    if let Some(rel_at) = url_tail.rfind('@') {
        let after_at = redact_after_host(&tail[rel_at + 1..], has_next_url, keep_user);
        if keep_user {
            return match find_userinfo_colon(head) {
                Some(0) | None => format!("{scheme}{after_at}"),
                Some(colon) => format!("{scheme}{}@{after_at}", &head[..colon]),
            };
        }
        return format!("{scheme}{after_at}");
    }

    // Truncated / malformed credential URL with no `@` anywhere (e.g. `sftp://user:secret/dir`).
    let safe_tail = redact_after_host(tail, has_next_url, keep_user);
    if keep_user {
        match find_userinfo_colon(head) {
            Some(colon) if colon > 0 => format!("{scheme}{}{safe_tail}", &head[..colon]),
            _ => format!("{scheme}[redacted]{safe_tail}"),
        }
    } else {
        format!("{scheme}[redacted]{safe_tail}")
    }
}

fn redact_bare_credentials_in_prose(s: &str, keep_user: bool) -> String {
    // Redact any bare `user:pass@host` tokens inside plain prose error messages that do not have
    // a `scheme://` prefix, without altering emails (`admin@host`) or local drive paths (`C:\...`).
    if !s.contains('@') || (!s.contains(':') && find_encoded_colon(s).is_none()) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        if ch.is_whitespace() {
            out.push_str(&redact_bare_token(&s[start..idx], keep_user));
            out.push(ch);
            start = idx + ch.len_utf8();
        }
    }
    out.push_str(&redact_bare_token(&s[start..], keep_user));
    out
}

fn redact_bare_token(tok: &str, keep_user: bool) -> String {
    if is_local_fs_path_prefix(tok) {
        return tok.to_string();
    }
    // Preserve surrounding wrappers like `(user:pass@host)` or `'user:pass@host'`.
    let trimmed_start = tok
        .find(|c: char| !matches!(c, '(' | '[' | '{' | '<' | '"' | '\''))
        .unwrap_or(tok.len());
    let prefix = &tok[..trimmed_start];
    let body = &tok[trimmed_start..];
    if is_local_fs_path_prefix(body) {
        return tok.to_string();
    }
    let Some(at) = body.rfind('@') else {
        return tok.to_string();
    };
    let userinfo = &body[..at];
    let Some(colon) = find_userinfo_colon(userinfo) else {
        return tok.to_string();
    };
    let host_part = &body[at + 1..];
    if host_part.is_empty() {
        return tok.to_string();
    }
    let safe_host = redact_query_and_fragment(host_part, false);
    if keep_user {
        if colon == 0 {
            format!("{prefix}{safe_host}")
        } else {
            format!("{prefix}{}@{safe_host}", &userinfo[..colon])
        }
    } else {
        format!("{prefix}{safe_host}")
    }
}

fn sanitize_control_and_bidi(s: &str, flatten_newlines: bool) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_was_cr = false;
    for c in s.chars() {
        if is_bidi_control(c) {
            prev_was_cr = false;
            continue;
        }
        if c == '\r' {
            if flatten_newlines {
                out.push(' ');
            }
            prev_was_cr = true;
            continue;
        }
        if c == '\n' {
            if flatten_newlines && !prev_was_cr {
                out.push(' ');
            }
            prev_was_cr = false;
            continue;
        }
        prev_was_cr = false;
        if c == '\t' {
            if flatten_newlines {
                out.push(' ');
            } else {
                out.push(c);
            }
            continue;
        }
        if c.is_control() {
            continue;
        }
        out.push(c);
    }
    out
}

fn redact_text_impl(
    s: &str,
    keep_user: bool,
    normalize_url_slashes: bool,
    sanitize_controls: bool,
) -> String {
    let schemes = find_scheme_starts(s);
    let redacted = if !schemes.is_empty() {
        let mut out = String::with_capacity(s.len());
        out.push_str(&redact_bare_credentials_in_prose(&s[..schemes[0].0], keep_user));
        for (idx, &(start, after)) in schemes.iter().enumerate() {
            let end = schemes.get(idx + 1).map_or(s.len(), |&(next, _)| next);
            let has_next_url = idx + 1 < schemes.len();
            let scheme = &s[start..after];
            let seg = &s[after..end];
            out.push_str(&redact_one_scheme_segment(
                scheme,
                seg,
                has_next_url,
                keep_user,
                normalize_url_slashes,
            ));
        }
        out
    } else if is_local_fs_path_prefix(s) {
        if sanitize_controls {
            redact_bare_credentials_in_prose(s, keep_user)
        } else {
            s.to_string()
        }
    } else {
        // Standalone bare authority (`user:p@ss:123@host:21/path`, `u:pw@h`, `:secret@h`,
        // `u:pa/ss@h`) or prose containing bare `user:pass@host` tokens.
        let first_sep = s.find(['/', '\\']).unwrap_or(s.len());
        let head = &s[..first_sep];
        let tail = &s[first_sep..];
        let bare_authority = if head.contains('@') && !head.contains(": ") {
            let at = head.rfind('@').unwrap();
            let userinfo = &head[..at];
            let after_at_no_space = !head[at + 1..].chars().any(char::is_whitespace);
            let before_colon_no_space = match find_userinfo_colon(userinfo) {
                Some(colon) => !userinfo[..colon].chars().any(char::is_whitespace),
                None => !userinfo.chars().any(char::is_whitespace),
            };
            after_at_no_space
                && before_colon_no_space
                && (!keep_user || find_userinfo_colon(userinfo).is_some())
        } else {
            !head.contains(": ")
                && !head.chars().any(char::is_whitespace)
                && !is_valid_hostport_only(head)
                && tail.contains('@')
        };

        if bare_authority {
            let owned;
            let work = if normalize_url_slashes {
                owned = s.replace('\\', "/");
                owned.as_str()
            } else {
                s
            };
            let w_sep = work.find(['/', '\\']).unwrap_or(work.len());
            let w_head = &work[..w_sep];
            let at = w_head.rfind('@').or_else(|| work.rfind('@')).unwrap();
            let userinfo = &work[..at];
            let after_at = redact_query_and_fragment(&work[at + 1..], false);
            if keep_user {
                match find_userinfo_colon(userinfo) {
                    Some(0) => after_at,
                    Some(colon) => format!("{}@{after_at}", &userinfo[..colon]),
                    None => work.to_string(),
                }
            } else {
                after_at
            }
        } else {
            redact_bare_credentials_in_prose(s, keep_user)
        }
    };

    if sanitize_controls {
        sanitize_control_and_bidi(&redacted, true)
    } else if redacted
        .chars()
        .any(|c| c.is_control() || is_bidi_override_or_isolate(c))
    {
        // Even in `redact_credentials`, strip control chars and bidi overrides so CRLF / RLO
        // spoofing cannot leak into tab titles, session records, or folder_history.json.
        redacted
            .chars()
            .filter(|c| !c.is_control() && !is_bidi_override_or_isolate(*c))
            .collect()
    } else {
        redacted
    }
}

/// The name to select in `to` after leaving `from`: the folder one came out of, when `to` is the folder it is in. That is going
/// up, and going BACK to the folder one came down from (issue 40: "Back navigation does not restore selection of the previously
/// opened subfolder"). `None` when `to` is another place, or `from` has no name in it (a drive's root, a place that is no path).
pub fn came_from(from: &Location, to: &Location) -> Option<String> {
    let (child, parent) = (from.path()?, to.path()?);
    let spelled = |p: &std::path::Path| {
        p.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase()
    };
    if spelled(child.parent()?) != spelled(parent) {
        return None;
    }
    Some(child.file_name()?.to_string_lossy().into_owned())
}

/// The name of the folder of `from`'s path that is right inside `to`, when `to` is a folder above `from` (any number of levels): the
/// one to select after going up to `to` in one step, as a click on a folder of the address bar does (issue 1003). `None` when `to`
/// is not above `from`.
pub fn child_toward(from: &Location, to: &Location) -> Option<String> {
    let (from, to) = (from.path()?, to.path()?);
    let spelled = |p: &std::path::Path| {
        p.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase()
    };
    let target = spelled(to);
    from.ancestors()
        .find(|a| a.parent().is_some_and(|p| spelled(p) == target))
        .and_then(|a| Some(a.file_name()?.to_string_lossy().into_owned()))
}

/// Browser-style back/forward history.
#[derive(Debug, Clone)]
pub struct History {
    back: Vec<Location>,
    current: Location,
    forward: Vec<Location>,
}

impl History {
    pub fn new(start: Location) -> Self {
        Self {
            back: Vec::new(),
            current: start.cleaned(),
            forward: Vec::new(),
        }
    }
    pub fn current(&self) -> &Location {
        &self.current
    }
    pub fn navigate(&mut self, to: Location) {
        let to = to.cleaned();
        if to == self.current {
            return;
        }
        let prev = std::mem::replace(&mut self.current, to);
        self.back.push(prev);
        if self.back.len() > 200 {
            self.back.remove(0);
        }
        self.forward.clear();
    }
    /// Puts `to` in the place of the current entry (nothing is cut off): a place the program never stays on, as This PC with
    /// "This PC opens Home", is not left in the history for Back or Forward to land on. When the entry before is `to` already the
    /// two are one (else Back would "go" nowhere).
    pub fn replace_current(&mut self, to: Location) {
        self.current = to.cleaned();
        if self.back.last() == Some(&self.current) {
            self.back.pop();
        }
    }
    pub fn can_back(&self) -> bool {
        !self.back.is_empty()
    }
    pub fn can_forward(&self) -> bool {
        !self.forward.is_empty()
    }
    pub fn back(&mut self) -> Option<&Location> {
        let prev = self.back.pop()?;
        let cur = std::mem::replace(&mut self.current, prev);
        self.forward.push(cur);
        Some(&self.current)
    }
    /// Back entries, most recent first.
    pub fn back_entries(&self) -> impl Iterator<Item = &Location> {
        self.back.iter().rev()
    }
    /// Forward entries, nearest first.
    pub fn forward_entries(&self) -> impl Iterator<Item = &Location> {
        self.forward.iter().rev()
    }
    /// Goes `n` steps back (1 = like `back`).
    pub fn back_n(&mut self, n: usize) -> bool {
        let mut moved = false;
        for _ in 0..n {
            moved |= self.back().is_some();
        }
        moved
    }
    pub fn forward_n(&mut self, n: usize) -> bool {
        let mut moved = false;
        for _ in 0..n {
            moved |= self.forward().is_some();
        }
        moved
    }
    pub fn forward(&mut self) -> Option<&Location> {
        let next = self.forward.pop()?;
        let cur = std::mem::replace(&mut self.current, next);
        self.back.push(cur);
        Some(&self.current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_pc_is_only_the_folder_itself() {
        assert!(Location::this_pc().is_this_pc());
        assert!(
            Location::Shell {
                parsing: r"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}\".into(),
                name: "Bu bilgisayar".into()
            }
            .is_this_pc()
        );
        assert!(
            !Location::Shell {
                parsing: r"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}\\?\usb#phone".into(),
                name: String::new()
            }
            .is_this_pc()
        );
        assert!(!Location::Home.is_this_pc());
        assert!(!Location::Path(PathBuf::from(r"C:\")).is_this_pc());
    }

    #[test]
    fn a_replaced_entry_leaves_no_trace_for_back() {
        let c = Location::Path(PathBuf::from(r"C:\"));
        let mut h = History::new(Location::Home);
        h.navigate(c.clone());
        h.navigate(Location::this_pc());
        h.replace_current(Location::Home);
        assert_eq!(h.current(), &Location::Home);
        assert!(h.back().is_some());
        assert_eq!(
            h.current(),
            &c,
            "Back from Home goes to the drive, not into This PC again"
        );
        // Home, This PC: the replaced entry is the Home before it
        let mut h = History::new(Location::Home);
        h.navigate(Location::this_pc());
        h.replace_current(Location::Home);
        assert!(!h.can_back(), "no Home -> Home step");
    }

    #[test]
    fn desktop_icons_open_here() {
        assert_eq!(
            Location::from_shell_name("::{20D04FE0-3AEA-1069-A2D8-08002B30309D}"),
            Some(Location::this_pc())
        );
        assert_eq!(
            Location::from_shell_name("\"::{645FF040-5081-101B-9F08-00AA002F954E}\""),
            Some(Location::RecycleBin)
        );
        assert_eq!(
            Location::from_shell_name("shell:RecycleBinFolder"),
            Some(Location::RecycleBin)
        );
        assert_eq!(
            Location::from_shell_name("shell:MyComputerFolder"),
            Some(Location::this_pc())
        );
        assert_eq!(
            Location::from_shell_name("::{679F85CB-0220-4080-B29B-5540CC05AAB6}"),
            Some(Location::Home)
        );
        // Control Panel etc. stay with Explorer
        assert_eq!(
            Location::from_shell_name("::{26EE0668-A00A-44D7-9371-BEB064C98683}"),
            None
        );
        assert_eq!(Location::from_shell_name(r"C:\Windows"), None);
    }

    #[test]
    fn shell_locations_go_up_the_namespace() {
        let sh = |p: &str| Location::Shell {
            parsing: p.into(),
            name: String::new(),
        };
        let pc = "::{20D04FE0-3AEA-1069-A2D8-08002B30309D}";
        // a root of the namespace → Home
        assert_eq!(
            sh("::{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}").parent(),
            Some(Location::Home)
        );
        let dev =
            format!(r"{pc}\\?\usb#vid_04e8&pid_6860#abc#{{6ac27878-a6fa-4155-ba85-f98f491d4f33}}");
        assert_eq!(sh(&dev).parent(), Some(Location::this_pc()));
        // storage and folders on it go up one level at a time
        let storage = format!(r"{dev}\SID-{{10001,,128}}");
        let dcim = format!(r"{storage}\{{0001}}");
        assert_eq!(sh(&dcim).parent(), Some(sh(&storage)));
        assert_eq!(sh(&storage).parent(), Some(sh(&dev)));
        assert_eq!(sh(&format!(r"{storage}\")).parent(), Some(sh(&dev)));
        assert_eq!(sh(r"::{A}\Docs").parent(), Some(sh("::{A}")));
    }

    #[test]
    fn shell_titles() {
        let l = |name: &str| Location::Shell {
            parsing: r"::{A}\Foo".into(),
            name: name.into(),
        };
        assert_eq!(l("Internal storage").title(), "Internal storage");
        assert_eq!(l("").title(), "Foo");
        assert_eq!(l("x").path(), None);
        assert_eq!(l("x").cleaned(), l("x"));
    }

    #[test]
    #[cfg_attr(
        not(windows),
        ignore = "Windows paths and APIs; a Unix test comes when the Mac port uses this"
    )]
    fn non_ascii_paths_do_not_panic() {
        let up = |s: &str| Location::Path(PathBuf::from(s)).parent();
        assert_eq!(
            up(r"C:\Öğrenci\x"),
            Some(Location::Path(PathBuf::from(r"C:\Öğrenci")))
        );
        assert_eq!(up(r"C:\aaç"), Some(Location::Path(PathBuf::from(r"C:\"))));
        assert_eq!(up(r"\\wsl.localhost\Ubuntu"), Some(Location::Home));
        assert_eq!(up("ftp://host"), Some(Location::Home));
    }

    #[test]
    fn url_site_roots_go_home() {
        let up = |s: &str| Location::Path(PathBuf::from(s)).parent();
        // FTP sites are opened by more than one scheme: FTP, its TLS form, and SFTP.
        for root in [
            "ftp://host",
            "ftps://host/",
            "sftp://user@host:22",
            "SFTP://HOST",
        ] {
            assert_eq!(
                up(root),
                Some(Location::Home),
                "{root} is the top of a site"
            );
        }
        assert_eq!(
            up("ftps://host/dir"),
            Some(Location::Path(PathBuf::from("ftps://host")))
        );
        assert_eq!(
            up("sftp://host/a/b"),
            Some(Location::Path(PathBuf::from("sftp://host/a")))
        );
    }

    #[test]
    fn redacts() {
        assert_eq!(redact_credentials("ftp://u:pw@h/x"), "ftp://u@h/x");
        assert_eq!(redact_credentials("ftp://u@h/x"), "ftp://u@h/x");
        assert_eq!(redact_credentials("u:pw@h"), "u@h");
        assert_eq!(redact_credentials(r"C:\a@b:c"), r"C:\a@b:c");
    }

    #[test]
    fn redteam_redact_special_passwords_empty_user_pass_ipv6_and_mixed_schemes() {
        // Empty username and empty password
        assert_eq!(redact_credentials("sftp://:SECRET99@host:22/x"), "sftp://host:22/x");
        assert_eq!(redact_remote_url("sftp://:SECRET99@host:22/x"), "sftp://host:22/x");
        assert_eq!(redact_credentials("sftp://alice:@host:22/x"), "sftp://alice@host:22/x");
        assert_eq!(redact_remote_url("sftp://alice:@host:22/x"), "sftp://host:22/x");
        assert_eq!(redact_credentials(":SECRET99@host"), "host");
        assert_eq!(redact_remote_url(":SECRET99@host/dir"), "host/dir");

        // Hostile password characters: @, :, /, \, ?, #, %40, %3A, ://, whitespace, Unicode
        let hostile_passwords = [
            "p@ss:123",
            "pa/ss",
            r"pa\ss",
            "p@1/p@2",
            "first?last",
            "first#last",
            "first@mid?#last",
            "p%40ss%3A123",
            "sec://ret",
            "my secret pass",
            "my secret/part2",
            "пароль🔑秘密",
        ];
        for scheme in ["sftp", "SFTP", "ftp", "FTPS", "FtP"] {
            for pw in hostile_passwords {
                let url = format!("{scheme}://alice:{pw}@host.example:2222/pub/file.bin");
                let rc = redact_credentials(&url);
                let rr = redact_remote_url(&url);
                assert!(!rc.contains(pw), "redact_credentials leaked {pw:?} in {rc:?}");
                assert!(!rr.contains(pw), "redact_remote_url leaked {pw:?} in {rr:?}");
                assert!(!rr.contains("alice"), "redact_remote_url leaked user in {rr:?}");
                assert!(
                    rr.contains("host.example:2222/pub/file.bin"),
                    "host/path lost for {pw:?}: {rr:?}"
                );
            }
        }

        // Percent-encoded colon (%3A / %3a) in userinfo
        assert_eq!(
            redact_credentials("sftp://alice%3ASECRET99@host:22/dir"),
            "sftp://alice@host:22/dir"
        );
        assert_eq!(
            redact_credentials("sftp://%3aSECRET99@host:22/dir"),
            "sftp://host:22/dir"
        );
        assert_eq!(
            redact_remote_url("SFTP://alice%3ASECRET99@host:22/dir"),
            "SFTP://host:22/dir"
        );

        // IPv6 literals with and without credentials / ports
        assert_eq!(
            redact_credentials("sftp://user:p@ss@[::1]:22/path"),
            "sftp://user@[::1]:22/path"
        );
        assert_eq!(
            redact_remote_url("sftp://user:p@ss@[::1]:22/path"),
            "sftp://[::1]:22/path"
        );
        assert_eq!(
            redact_remote_url("sftp://[::1]:22/path"),
            "sftp://[::1]:22/path"
        );
        assert_eq!(redact_remote_url("sftp://[::1]/path"), "sftp://[::1]/path");
        assert_eq!(
            redact_credentials("sftp://[::1]:22/path"),
            "sftp://[::1]:22/path"
        );
    }

    #[test]
    fn redteam_redact_query_fragment_multi_url_malformed_and_controls() {
        // Query and fragment tokens while keeping benign query params like `?x=1`
        assert_eq!(
            redact_remote_url("ftp://user:p@ss@host.example?x=1"),
            "ftp://host.example?x=1"
        );
        let qf = "sftp://user:TOP1@host.example:22/dir?password=TOP2&token=TOP3&x=1#TOP4";
        let rr = redact_remote_url(qf);
        assert_eq!(
            rr,
            "sftp://host.example:22/dir?password=[redacted]&token=[redacted]&x=1#[redacted]"
        );
        let rc = redact_credentials(qf);
        assert_eq!(
            rc,
            "sftp://user@host.example:22/dir?password=[redacted]&token=[redacted]&x=1#[redacted]"
        );
        for tok in ["TOP1", "TOP2", "TOP3", "TOP4"] {
            assert!(!rr.contains(tok), "leaked {tok} in {rr:?}");
            assert!(!rc.contains(tok), "leaked {tok} in {rc:?}");
        }

        // Multiple URLs embedded in a single error message
        let multi = "copy failed from sftp://u1:SECRET_ONE@h1:22/a?token=TOK_ONE#F1 to FTPS://:SECRET_TWO@[::1]:990/b?password=PASS_TWO#F2: Permission denied";
        let r_multi = redact_remote_url(multi);
        for secret in [
            "u1",
            "SECRET_ONE",
            "TOK_ONE",
            "F1",
            "SECRET_TWO",
            "PASS_TWO",
            "F2",
        ] {
            assert!(!r_multi.contains(secret), "multi leaked {secret:?}: {r_multi:?}");
        }
        assert!(r_multi.contains("sftp://h1:22/a?token=[redacted]#[redacted]"), "{r_multi}");
        assert!(
            r_multi.contains("FTPS://[::1]:990/b?password=[redacted]#[redacted]: Permission denied"),
            "{r_multi}"
        );

        // Malformed / truncated URLs missing `@`
        let trunc = "sftp://alice:TRUNCATED_SECRET/dir/file.txt";
        let r_trunc = redact_remote_url(trunc);
        assert!(!r_trunc.contains("TRUNCATED_SECRET"), "{r_trunc}");
        assert!(!r_trunc.contains("alice"), "{r_trunc}");
        assert_eq!(r_trunc, "sftp://[redacted]/dir/file.txt");

        let rc_trunc = redact_credentials(trunc);
        assert!(!rc_trunc.contains("TRUNCATED_SECRET"), "{rc_trunc}");

        // Bare credential embedded in prose vs benign email and local path
        let prose = "auth failed for alice:PROSE_SECRET@host.example:22 (contact admin@example.com)";
        let r_prose = redact_remote_url(prose);
        assert!(!r_prose.contains("PROSE_SECRET"), "{r_prose}");
        assert!(r_prose.contains("auth failed for host.example:22"), "{r_prose}");
        assert!(r_prose.contains("admin@example.com"), "{r_prose}");
        assert_eq!(redact_credentials(r"C:\folder#1\a@b:c"), r"C:\folder#1\a@b:c");
        assert_eq!(redact_credentials("/home/user/C# notes"), "/home/user/C# notes");

        // CRLF, NUL, MARK (\u{1}), and BiDi override sanitization
        let injected = "\u{1}sftp:key\r\nsftp://u:PASS@h\u{202E}evil.com/x\0\nFAKE_LINE";
        let r_inj = redact_remote_url(injected);
        assert!(!r_inj.contains("PASS"), "{r_inj:?}");
        assert!(!r_inj.contains('\u{1}'), "{r_inj:?}");
        assert!(!r_inj.contains('\r'), "{r_inj:?}");
        assert!(!r_inj.contains('\n'), "{r_inj:?}");
        assert!(!r_inj.contains('\0'), "{r_inj:?}");
        assert!(!r_inj.contains('\u{202E}'), "{r_inj:?}");
    }

    #[test]
    fn redteam_display_name_never_leaks_credentials_across_slashes_or_queries() {
        for (raw, forbidden) in [
            ("ftp://user:pa/ss@host", vec!["pa", "ss"]),
            (r"ftp://user:pa\ss@host", vec!["pa", "ss"]),
            ("sftp://:TOPSECRET@host:22/", vec!["TOPSECRET"]),
            ("sftp://user:p@1/p@2@host:22/pub", vec!["p@1", "p@2"]),
            (
                "sftp://user:PW1@host/sub?password=PW2&token=PW3#FRAG",
                vec!["PW1", "PW2", "PW3", "FRAG"],
            ),
            ("FTPS://user%3APW4@host/", vec!["PW4"]),
        ] {
            let name = display_name(Path::new(raw));
            for secret in forbidden {
                assert!(
                    !name.contains(secret),
                    "display_name({raw:?}) leaked {secret:?} in {name:?}"
                );
            }
        }
        assert_eq!(display_name(Path::new("ftp://user:pa/ss@host")), "user@host");
        assert_eq!(display_name(Path::new("sftp://:TOPSECRET@host:22/")), "host:22");
        assert_eq!(display_name(Path::new("sftp://user:pw@[::1]:22/")), "user@[::1]:22");
        assert_eq!(display_name(Path::new("ftp://user:pw@host/enpub/sub")), "sub");
    }

    #[test]
    fn redteam_wave4_all_four_redaction_bypasses_closed() {
        // Bypass 1a: password with `@` + `/` without trailing path or `:port`
        let b1a = "sftp://user:p@ss/word@host.example";
        assert_eq!(redact_remote_url(b1a), "sftp://host.example");
        assert_eq!(redact_credentials(b1a), "sftp://user@host.example");
        assert_eq!(display_name(Path::new(b1a)), "user@host.example");

        // Bypass 1b: multi-slash password with `@` where middle segment has no `@`
        let b1b = "sftp://user:p@1/SECRET/p@2@host:22/dir";
        assert_eq!(redact_remote_url(b1b), "sftp://host:22/dir");
        assert_eq!(redact_credentials(b1b), "sftp://user@host:22/dir");
        assert_eq!(display_name(Path::new(b1b)), "dir");

        // Bypass 2: password with `/` + `://` in either order
        let b2a = "sftp://user:p1/TOPSECRET://foo@host/dir";
        assert_eq!(redact_remote_url(b2a), "sftp://host/dir");
        assert_eq!(redact_credentials(b2a), "sftp://user@host/dir");

        let b2b = "sftp://user:sec://ret/more@host/dir";
        assert_eq!(redact_remote_url(b2b), "sftp://host/dir");
        assert_eq!(redact_credentials(b2b), "sftp://user@host/dir");

        let b2c = "sftp://user:p@1/TOPSECRET://foo@host/dir";
        assert_eq!(redact_remote_url(b2c), "sftp://host/dir");
        assert_eq!(redact_credentials(b2c), "sftp://user@host/dir");

        // Bypass 3: password with `/` + prose delimiters ) ] " ' >
        for delim in [")", "]", "\"", "'", ">"] {
            let b3 = format!("sftp://alice:pa/s{delim}s@host/dir");
            let rr = redact_remote_url(&b3);
            let rc = redact_credentials(&b3);
            assert_eq!(rr, "sftp://host/dir", "redact_remote_url failed for {b3:?}");
            assert_eq!(rc, "sftp://alice@host/dir", "redact_credentials failed for {b3:?}");
        }

        // Bypass 4: bare `user:pass@host` in prose AFTER a `scheme://` URL
        let b4 = "upload to sftp://u1:P1@h1/dir failed: u2:SECRET@h2";
        let rr4 = redact_remote_url(b4);
        let rc4 = redact_credentials(b4);
        assert_eq!(rr4, "upload to sftp://h1/dir failed: h2");
        assert_eq!(rc4, "upload to sftp://u1@h1/dir failed: u2@h2");
        assert!(!rr4.contains("P1") && !rr4.contains("SECRET") && !rr4.contains("u2:"));
        assert!(!rc4.contains("P1") && !rc4.contains("SECRET"));

        // Non-regression: legitimate `@` filenames and multi-URL truncated prose stay intact.
        assert_eq!(
            redact_remote_url("ftp://user:first@mid?#last@host.example:2121/dir/a@b.txt"),
            "ftp://host.example:2121/dir/a@b.txt"
        );
        assert_eq!(
            redact_remote_url("ftp://host.example:21/dir/a@b.txt"),
            "ftp://host.example:21/dir/a@b.txt"
        );
        assert_eq!(
            Location::Path(PathBuf::from("ftpes://host")).parent(),
            Some(Location::Home)
        );
    }


    #[test]
    #[cfg_attr(
        not(windows),
        ignore = "Windows paths and APIs; a Unix test comes when the Mac port uses this"
    )]
    fn unc_up() {
        let up = |s: &str| Location::Path(PathBuf::from(s)).parent();
        assert_eq!(
            up(r"\\nas\share"),
            Some(Location::Path(PathBuf::from(r"\\nas")))
        );
        assert_eq!(
            up(r"\\nas\share\"),
            Some(Location::Path(PathBuf::from(r"\\nas")))
        );
        assert_eq!(
            up(r"\\nas\share\dir"),
            Some(Location::Path(PathBuf::from(r"\\nas\share\")))
        );
        assert_eq!(up(r"C:\x"), Some(Location::Path(PathBuf::from(r"C:\"))));
    }

    #[test]
    fn back_forward() {
        let mut h = History::new(Location::Home);
        h.navigate(Location::Path("C:\\".into()));
        h.navigate(Location::Path("C:\\Users".into()));
        assert_eq!(h.back(), Some(&Location::Path("C:\\".into())));
        assert!(h.can_forward());
        h.navigate(Location::Path("D:\\".into()));
        assert!(!h.can_forward());
        assert_eq!(h.back(), Some(&Location::Path("C:\\".into())));
        assert_eq!(h.back(), Some(&Location::Home));
        assert_eq!(h.back(), None);
    }

    #[test]
    #[cfg_attr(
        not(windows),
        ignore = "Windows paths and APIs; a Unix test comes when the Mac port uses this"
    )]
    fn parent_of_drive_root_is_this_pc() {
        assert_eq!(
            Location::Path("C:\\".into()).parent(),
            Some(Location::this_pc())
        );
        assert_eq!(
            Location::Path("C:\\Users".into()).parent(),
            Some(Location::Path("C:\\".into()))
        );
        assert_eq!(display_name(Path::new("C:\\")), "C:");
    }

    #[test]
    fn a_pinned_share_root_is_called_by_its_share() {
        // (discussion 1581: the pin read "\\DXP6800PRO-314B\docker")
        assert_eq!(pin_name(Path::new(r"\\DXP6800PRO-314B\docker")), "docker");
        assert_eq!(pin_name(Path::new(r"\\nas\media\")), "media");
        // deeper folders, drives and device paths keep display_name's answer
        assert_eq!(
            pin_name(Path::new(r"\\nas\media\Films")),
            display_name(Path::new(r"\\nas\media\Films"))
        );
        assert_eq!(
            pin_name(Path::new(r"\\?\C:\x")),
            display_name(Path::new(r"\\?\C:\x"))
        );
        assert_eq!(
            pin_name(Path::new(r"\\nas")),
            display_name(Path::new(r"\\nas"))
        );
    }
}

/// Tidies a path typed, pasted or passed in, the way Explorer reads it: `/` becomes a
/// backslash, doubled separators collapse, `.` and `..` resolve lexically, the drive letter
/// is upper case, and there's no trailing separator except on a root. URLs (`ftp://…`),
/// shell names (`shell:…`, `::{…}`), device / verbatim paths and relative paths are left
/// as they are.
pub fn clean_path(p: &Path) -> PathBuf {
    const B: char = '\\';
    let Some(s) = p.to_str() else {
        return p.to_path_buf();
    };
    let lower = s.to_ascii_lowercase();
    let verbatim = s.starts_with("\\\\?\\") || s.starts_with("\\\\.\\");
    if s.contains("://") || lower.starts_with("shell:") || s.starts_with("::") || verbatim {
        return p.to_path_buf();
    }
    // On Linux and macOS `/` is the separator and `\` may be part of a name: turning `/home/me`
    // into `\home\me` made it a relative path, and every folder opened as "not found" (#2)
    #[cfg(unix)]
    if s.starts_with('/') {
        return clean_unix_path(s);
    } else if !s.starts_with("\\\\") && !(s.len() >= 2 && s.as_bytes()[1] == b':') {
        return p.to_path_buf(); // relative: nothing to anchor `..` to
    }
    let s = s.replace('/', "\\");
    // the prefix: `C:` or a UNC `\\server\share`
    let (prefix, rest) = if let Some(body) = s.strip_prefix("\\\\") {
        let mut it = body.split(B).filter(|x| !x.is_empty());
        match (it.next(), it.next()) {
            (Some(server), Some(share)) => {
                // look for the share after the server: a share whose name is part of the server's
                // (`\\wsl.localhost\wsl`, `\\nas\a`) would otherwise be found inside the server name
                let after_server = body.find(server).map_or(body.len(), |i| i + server.len());
                let after_share = body[after_server..]
                    .find(share)
                    .map_or(body.len(), |i| after_server + i + share.len());
                (
                    format!("{B}{B}{server}{B}{share}"),
                    body[after_share..].to_string(),
                )
            }
            (Some(server), None) => return PathBuf::from(format!("{B}{B}{server}")),
            _ => return p.to_path_buf(),
        }
    } else if s.len() >= 2 && s.as_bytes()[1] == b':' && s.as_bytes()[0].is_ascii_alphabetic() {
        (s[..2].to_ascii_uppercase(), s[2..].to_string())
    } else {
        return PathBuf::from(s); // relative: nothing to anchor `..` to
    };
    let mut parts: Vec<&str> = Vec::new();
    for c in rest.split(B) {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    let mut out = prefix;
    let unc = out.starts_with(B);
    if parts.is_empty() && !unc {
        out.push(B);
    }
    for c in parts {
        out.push(B);
        out.push_str(c);
    }
    PathBuf::from(out)
}

/// [`clean_path`] for an absolute Unix path: doubled `/` collapse, `.` and `..` resolve
/// lexically (`..` stops at `/`), and there's no trailing `/` except on the root.
#[cfg(unix)]
fn clean_unix_path(s: &str) -> PathBuf {
    let mut parts: Vec<&str> = Vec::new();
    for c in s.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    if parts.is_empty() {
        return PathBuf::from("/");
    }
    let mut out = String::with_capacity(s.len());
    for c in parts {
        out.push('/');
        out.push_str(c);
    }
    PathBuf::from(out)
}

#[cfg(test)]
mod clean_tests {
    use super::*;

    #[test]
    fn clean_paths() {
        let c = |s: &str| {
            clean_path(Path::new(s))
                .to_string_lossy()
                .replace('\\', "|")
        };
        assert_eq!(c("C:/Users/x/./y/../z/"), "C:|Users|x|z");
        assert_eq!(c("c:||a||b".replace('|', "\\").as_str()), "C:|a|b");
        assert_eq!(c("d:"), "D:|");
        assert_eq!(c("D:/"), "D:|");
        assert_eq!(c("C:|..|..".replace('|', "\\").as_str()), "C:|");
        assert_eq!(
            c("||server|share".replace('|', "\\").as_str()),
            "||server|share"
        );
        assert_eq!(c("||server".replace('|', "\\").as_str()), "||server");
        // a share named like a part of the server: a WSL distro called "wsl", a share "a" on "nas"
        assert_eq!(
            c("||wsl.localhost|wsl".replace('|', "\\").as_str()),
            "||wsl.localhost|wsl"
        );
        assert_eq!(
            c("||wsl.localhost|wsl|home|dev".replace('|', "\\").as_str()),
            "||wsl.localhost|wsl|home|dev"
        );
        assert_eq!(
            c("||wsl$|wsl|home".replace('|', "\\").as_str()),
            "||wsl$|wsl|home"
        );
        assert_eq!(c("||nas|a|b".replace('|', "\\").as_str()), "||nas|a|b");
        assert_eq!(c("ftp://host/a/b"), "ftp://host/a/b");
        assert_eq!(c("shell:Downloads"), "shell:Downloads");
        assert_eq!(
            c("::{20D04FE0-3AEA-1069-A2D8-08002B30309D}"),
            "::{20D04FE0-3AEA-1069-A2D8-08002B30309D}"
        );
        assert_eq!(c("||?|C:|a/b".replace('|', "\\").as_str()), "||?|C:|a/b");
        assert_eq!(c("C:/Fotoğraflar/Tatil"), "C:|Fotoğraflar|Tatil");
    }

    // `//server/share` and a relative `a/b` are Windows forms on Windows only: elsewhere `/` is
    // the separator (#2)
    #[test]
    #[cfg(windows)]
    fn clean_paths_windows_slashes() {
        let c = |s: &str| {
            clean_path(Path::new(s))
                .to_string_lossy()
                .replace('\\', "|")
        };
        assert_eq!(c("//server/share/a/b/"), "||server|share|a|b");
        assert_eq!(c("klasör/alt"), "klasör|alt");
    }

    #[test]
    #[cfg(unix)]
    fn clean_paths_unix() {
        let c = |s: &str| clean_path(Path::new(s)).to_string_lossy().into_owned();
        assert_eq!(c("/home/me/projects"), "/home/me/projects");
        assert_eq!(c("/home//me/./a/../b/"), "/home/me/b");
        assert_eq!(c("/"), "/");
        assert_eq!(c("//"), "/");
        assert_eq!(c("/.."), "/");
        assert_eq!(c("/home/../../etc"), "/etc");
        assert_eq!(c("//server/share/a"), "/server/share/a");
        // a backslash is an ordinary character in a Unix name
        assert_eq!(c("/tmp/a\\b"), "/tmp/a\\b");
        assert_eq!(
            c("/home/me/Fotoğraflar/Tatil"),
            "/home/me/Fotoğraflar/Tatil"
        );
        // relative paths stay as they are
        assert_eq!(c("klasör/alt"), "klasör/alt");
        assert_eq!(c("a/../b"), "a/../b");
    }
}

/// `%XX` escapes (and `+` for a space, as search links write queries) to text; invalid escapes
/// stay as they are.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                match hex {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod search_ms_tests {
    use super::Location;
    use std::path::PathBuf;

    #[test]
    fn search_links_open_a_search() {
        let l =
            Location::from_search_ms("search-ms:query=rapor&crumb=location:C%3A%5CUsers%5Calex");
        assert_eq!(
            l,
            Some(Location::Search {
                root: PathBuf::from(r"C:\Users\alex"),
                query: "rapor".into()
            })
        );
        // plain path, other parameters, a spaced query, the first location wins
        let l = Location::from_search_ms(
            r#""search-ms:displayname=Ara&crumb=location:D:\İş Klasörü&query=yıl+sonu%20raporu&crumb=location:E:\""#,
        );
        assert_eq!(
            l,
            Some(Location::Search {
                root: PathBuf::from(r"D:\İş Klasörü"),
                query: "yıl sonu raporu".into()
            })
        );
        // the folder is decoded once: a name holding %20 or + keeps them
        let l =
            Location::from_search_ms("search-ms:query=rapor&crumb=location:C%3A%5Cmy%2520folder");
        assert_eq!(
            l,
            Some(Location::Search {
                root: PathBuf::from(r"C:\my%20folder"),
                query: "rapor".into()
            })
        );
        let l = Location::from_search_ms("search-ms:query=rapor&crumb=location:C%3A%5Ca%2Bb");
        assert_eq!(
            l,
            Some(Location::Search {
                root: PathBuf::from(r"C:\a+b"),
                query: "rapor".into()
            })
        );
        // through the launch parser too
        assert!(matches!(
            Location::from_shell_name("SEARCH-MS:query=x&crumb=location:C:%5C"),
            Some(Location::Search { .. })
        ));
        // no query or no location: not a search we can show
        assert_eq!(
            Location::from_search_ms("search-ms:crumb=location:C:%5C"),
            None
        );
        assert_eq!(Location::from_search_ms("search-ms:query=x"), None);
        assert_eq!(Location::from_search_ms(r"C:\Users"), None);
    }
}

#[cfg(test)]
mod came_from_tests {
    use super::{came_from, child_toward};
    use crate::Location;
    use std::path::PathBuf;

    fn at(p: &str) -> Location {
        Location::Path(PathBuf::from(p))
    }

    #[test]
    #[cfg_attr(
        not(windows),
        ignore = "Windows paths and APIs; a Unix test comes when the Mac port uses this"
    )]
    fn the_folder_one_came_out_of_is_named_in_the_folder_it_is_in() {
        assert_eq!(
            came_from(&at(r"C:\A\B"), &at(r"C:\A")),
            Some("B".to_string())
        );
        assert_eq!(
            came_from(&at(r"C:\A\B\"), &at(r"c:\a\")),
            Some("B".to_string()),
            "however the two are spelled"
        );
        assert_eq!(
            came_from(&at(r"C:\A"), &at(r"C:\")),
            Some("A".to_string()),
            "out of a folder in a drive's root"
        );
        // back to another place: nothing to select
        assert_eq!(came_from(&at(r"C:\A\B"), &at(r"C:\X")), None);
        assert_eq!(
            came_from(&at(r"C:\A\B\C"), &at(r"C:\A")),
            None,
            "two levels up is not the folder it is in"
        );
        assert_eq!(
            came_from(&at(r"C:\A"), &at(r"C:\A\B")),
            None,
            "forward into a folder"
        );
        assert_eq!(came_from(&at(r"C:\A\B"), &Location::Home), None);
        assert_eq!(came_from(&Location::Home, &at(r"C:\A")), None);
        assert_eq!(
            came_from(&at(r"C:\"), &at(r"C:\")),
            None,
            "a drive's root has no name"
        );
    }

    #[test]
    #[cfg_attr(
        not(windows),
        ignore = "Windows paths and APIs; a Unix test comes when the Mac port uses this"
    )]
    fn a_folder_above_names_the_one_inside_it_on_the_way() {
        assert_eq!(
            child_toward(&at(r"C:\A\B"), &at(r"C:\A")),
            Some("B".to_string()),
            "one level up"
        );
        assert_eq!(
            child_toward(&at(r"C:\A\B\C\D"), &at(r"C:\A")),
            Some("B".to_string()),
            "several levels up"
        );
        assert_eq!(
            child_toward(&at(r"C:\A\B\C"), &at(r"C:\")),
            Some("A".to_string()),
            "up to the drive's root"
        );
        assert_eq!(
            child_toward(&at(r"C:\A\B\"), &at(r"c:\a")),
            Some("B".to_string()),
            "however the two are spelled"
        );
        // not above: an ordinary visit
        assert_eq!(
            child_toward(&at(r"C:\A\B"), &at(r"C:\A\B")),
            None,
            "the folder itself"
        );
        assert_eq!(child_toward(&at(r"C:\A"), &at(r"C:\A\B")), None, "down");
        assert_eq!(
            child_toward(&at(r"C:\AB\C"), &at(r"C:\A")),
            None,
            "a name that only starts the same"
        );
        assert_eq!(
            child_toward(&at(r"D:\A\B"), &at(r"C:\A")),
            None,
            "another drive"
        );
        assert_eq!(child_toward(&at(r"C:\A\B"), &Location::Home), None);
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;

    #[test]
    fn going_up_on_unix() {
        assert_eq!(Location::Path("/".into()).parent(), Some(Location::Home));
        assert_eq!(
            Location::Path("/Users".into()).parent(),
            Some(Location::Path("/".into()))
        );
        assert_eq!(
            Location::Path("/Users/ali/Belgeler".into()).parent(),
            Some(Location::Path("/Users/ali".into()))
        );
    }

    #[test]
    fn names_on_unix() {
        assert_eq!(display_name(Path::new("/")), "/");
        assert_eq!(display_name(Path::new("/Users/ali/Öğrenci")), "Öğrenci");
        assert_eq!(display_name(Path::new("/Volumes/Yedek/")), "Yedek");
    }
}
