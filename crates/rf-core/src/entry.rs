use std::sync::Arc;

/// Windows file attribute bits we care about (same values as FILE_ATTRIBUTE_*).
pub mod attrs {
    pub const READONLY: u32 = 0x1;
    pub const HIDDEN: u32 = 0x2;
    pub const SYSTEM: u32 = 0x4;
    pub const DIRECTORY: u32 = 0x10;
    pub const ARCHIVE: u32 = 0x20;
    pub const REPARSE_POINT: u32 = 0x400;
    pub const COMPRESSED: u32 = 0x800;
    pub const OFFLINE: u32 = 0x1000;
    pub const ENCRYPTED: u32 = 0x4000;
    pub const RECALL_ON_OPEN: u32 = 0x40000;
    pub const RECALL_ON_DATA_ACCESS: u32 = 0x400000;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    Dir,
    File,
}

/// One item inside a directory listing. The parent path is stored once on the listing,
/// so an entry only carries its own name (keeps 100k-item folders compact).
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: Arc<str>,
    /// Lower-case extension without the dot ("" for none / directories).
    pub ext: Arc<str>,
    pub kind: EntryKind,
    pub size: u64,
    /// Unix time in milliseconds (0 = unknown).
    pub modified_ms: i64,
    pub created_ms: i64,
    pub attrs: u32,
    /// The name Explorer shows for a folder with a localized name (desktop.ini
    /// `LocalizedResourceName`: Downloads → "İndirilenler"). The real name stays in `name`.
    pub label: Option<Arc<str>>,
    /// A symbolic link or a junction: the item stands for another place (issue 50: "it does not highlight them like regular Windows
    /// File Explorer, this misleads the user into thinking the folders/files are not in place"). The list marks it with Explorer's
    /// arrow. Other reparse points (cloud placeholders, deduplicated files) are not links. Set by the folder listing.
    pub link: bool,
    /// An item of a cloud sync folder (a Cloud Files placeholder tag), whether or not it is on this device: some providers mark
    /// their folders only with the tag, without the "online only" attributes (issue 1719: Huawei Family Storage). Set by the folder
    /// listing.
    pub cloud: bool,
}

impl Entry {
    pub fn new(
        name: &str,
        kind: EntryKind,
        size: u64,
        modified_ms: i64,
        created_ms: i64,
        attrs: u32,
    ) -> Self {
        let ext = match name.rfind('.') {
            Some(i) if kind == EntryKind::File && i > 0 && i + 1 < name.len() => {
                shared_ext(&name[i + 1..])
            }
            _ => shared_ext(""),
        };
        Self {
            name: name.into(),
            ext,
            kind,
            size,
            modified_ms,
            created_ms,
            attrs,
            label: None,
            link: false,
            cloud: false,
        }
    }

    /// The name to show (and sort and type-select by): the localized one when there is one.
    pub fn shown(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.name)
    }

    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Dir
    }
    pub fn is_hidden(&self) -> bool {
        self.attrs & attrs::HIDDEN != 0
    }
    pub fn is_system(&self) -> bool {
        self.attrs & attrs::SYSTEM != 0
    }
    pub fn is_symlink(&self) -> bool {
        self.attrs & attrs::REPARSE_POINT != 0
    }
    /// Cloud placeholder not present locally (OneDrive "online-only").
    pub fn is_cloud_placeholder(&self) -> bool {
        self.attrs & (attrs::OFFLINE | attrs::RECALL_ON_OPEN | attrs::RECALL_ON_DATA_ACCESS) != 0
    }
    /// Name without the extension (for rename selection).
    pub fn stem_len(&self) -> usize {
        // From the original name: `ext` is lower-cased and may differ in byte length
        // (e.g. "İ" → "i̇"), so never derive offsets from it.
        if self.ext.is_empty() {
            return self.name.len();
        }
        match self.name.rfind('.') {
            Some(i) if i > 0 => i,
            _ => self.name.len(),
        }
    }
}

/// Visibility filter applied on top of a listing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub show_hidden: bool,
    pub show_system: bool,
    /// Names starting with "." count as hidden (Settings: "show dot files" off).
    pub dot_hidden: bool,
    /// Case-insensitive substring on the name; empty = no filter.
    pub query: String,
    /// Open/Save dialog: files are shown only when they match these patterns ("*.txt;*.md");
    /// empty = all. Folders always show.
    pub patterns: String,
    /// Open/Save dialog picking a folder: files are hidden.
    pub folders_only: bool,
}

impl Filter {
    pub fn accepts(&self, e: &Entry) -> bool {
        if !self.show_hidden && (e.is_hidden() || (self.dot_hidden && e.name.starts_with('.'))) {
            return false;
        }
        if !self.show_system && e.is_system() && e.is_hidden() {
            return false;
        }
        // (a shortcut is kept whatever the type filter: it may lead to a folder, and Windows' own dialog shows it; issue 1298)
        let shortcut = &*e.ext == "lnk";
        if !e.is_dir()
            && (self.folders_only
                || (!self.patterns.is_empty()
                    && !shortcut
                    && !matches_patterns(&self.patterns, &e.name)))
        {
            return false;
        }
        // the shown (localized) name or the real one: "İndir" and "Down" both find Downloads
        // (a query with * or ? is a pattern, as it is once Enter sends it to the subfolder search: "*.pdf" typed in the search box
        // emptied the list until Enter)
        // ("ext:pdf" words ask for the extension, the words beside them for the name: see `namefilter`)
        if !self.query.is_empty() {
            let kept = with_query(&self.query, |q| {
                let found = |name: &str| q.finds(name);
                !(q.by_ext.as_ref().is_some_and(|f| !f.ext_ok(&e.name))
                    || (!found(&e.name) && !e.label.as_deref().is_some_and(found)))
            });
            if !kept {
                return false;
            }
        }
        true
    }
}

/// A filter text taken apart once for all the names of a folder, not once per name.
struct Query {
    query: String,
    by_ext: Option<crate::namefilter::NameFilter>,
    /// Any of them finds a name; none finds every name.
    conds: Vec<Cond>,
}

enum Cond {
    Regex(regex::Regex),
    /// `*` / `?` patterns, pre-folded once (ASCII byte fast-path + pre-collected Unicode chars).
    Patterns {
        raw: Vec<String>,
        chars: Vec<Vec<char>>,
        all_ascii: bool,
        match_all: bool,
    },
    /// Folded: see [`contains_folded`].
    Text(String),
}

impl Query {
    /// `;` separates conditions once a regular expression is among them (`re:`), so a regex can be combined with the `*` / `?`
    /// patterns and plain words (issue 1788). Without one the text is a single condition: a `;` in a name is still found.
    fn new(query: &str) -> Self {
        let by_ext =
            crate::namefilter::has_ext_word(query).then(|| crate::namefilter::parse(query));
        let text = by_ext.as_ref().map_or(query, |f| f.name.as_str());
        let has_regex = text.split(';').any(|p| {
            p.trim_start()
                .get(..3)
                .is_some_and(|q| q.eq_ignore_ascii_case("re:"))
        });
        let cond = |p: &str| match regex_query(p) {
            Some(re) => Cond::Regex(re),
            None if p.contains(['*', '?']) => {
                let raw: Vec<String> = p
                    .split(';')
                    .map(|p| fold_case(p.trim()))
                    .filter(|p| !p.is_empty())
                    .collect();
                let match_all = raw.iter().any(|p| p == "*" || p == "*.*");
                let all_ascii = raw.iter().all(|p| p.is_ascii());
                let chars = raw.iter().map(|p| p.chars().collect()).collect();
                Cond::Patterns {
                    raw,
                    chars,
                    all_ascii,
                    match_all,
                }
            }
            // (folded once here, not once per name)
            None => Cond::Text(fold_case(p)),
        };
        let conds = if text.is_empty() {
            Vec::new()
        } else if has_regex {
            text.split(';')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(cond)
                .collect()
        } else {
            vec![cond(text)]
        };
        Query {
            query: query.to_string(),
            by_ext,
            conds,
        }
    }

    fn finds(&self, name: &str) -> bool {
        self.conds.is_empty()
            || self.conds.iter().any(|c| match c {
                Cond::Regex(re) => re.is_match(name),
                Cond::Patterns {
                    raw,
                    chars,
                    all_ascii,
                    match_all,
                } => matches_folded_compiled(raw, chars, *all_ascii, *match_all, name),
                Cond::Text(t) => contains_folded(name, t),
            })
    }
}

/// Runs `f` with the [`Query`] of `query`, kept per thread until the text changes.
fn with_query<R>(query: &str, f: impl FnOnce(&Query) -> R) -> R {
    thread_local! {
        static LAST: std::cell::RefCell<Option<Query>> = const { std::cell::RefCell::new(None) };
    }
    LAST.with(|last| {
        let mut last = last.borrow_mut();
        if last.as_ref().is_none_or(|q| q.query != query) {
            *last = Some(Query::new(query));
        }
        f(last.as_ref().unwrap())
    })
}

/// [`matches_patterns`] with the patterns folded and char-collected beforehand, reusing thread-local
/// scratch buffers so glob filtering over 100,000+ non-ASCII names allocates zero heap memory.
fn matches_folded_compiled(
    raw: &[String],
    patterns_chars: &[Vec<char>],
    all_ascii: bool,
    match_all: bool,
    name: &str,
) -> bool {
    if match_all {
        return true;
    }
    if name.is_ascii() && all_ascii {
        return raw
            .iter()
            .any(|p| glob_ascii(p.as_bytes(), name.as_bytes()));
    }
    thread_local! {
        static FOLD_BUF: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
        static CHAR_BUF: std::cell::RefCell<Vec<char>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    FOLD_BUF.with(|fbuf| {
        CHAR_BUF.with(|cbuf| {
            let mut folded = fbuf.borrow_mut();
            fold_case_into(name, &mut folded);
            let mut chars = cbuf.borrow_mut();
            chars.clear();
            chars.extend(folded.chars());
            patterns_chars.iter().any(|p| glob(p, &chars))
        })
    })
}

/// [`glob`] on an ASCII name against a lowercase ASCII pattern, without case.
fn glob_ascii(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            while pi < p.len() && p[pi] == b'*' {
                pi += 1;
            }
            star = Some(pi - 1);
            mark = si;
        } else if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si].to_ascii_lowercase()) {
            pi += 1;
            si += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Does `name` match one of the patterns of `spec` ("*.txt;*.md", "*.*", "rapor-??.pdf")?
/// Case-insensitive, like Windows.
pub fn matches_patterns(spec: &str, name: &str) -> bool {
    let name: Vec<char> = fold_case(name).chars().collect();
    spec.split(';')
        .map(|p| fold_case(p.trim()))
        .filter(|p| !p.is_empty())
        .any(|p| p == "*" || p == "*.*" || glob(&p.chars().collect::<Vec<_>>(), &name))
}

/// '*' any run, '?' one character.
fn glob(p: &[char], s: &[char]) -> bool {
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && p[pi] == '*' {
            while pi < p.len() && p[pi] == '*' {
                pi += 1;
            }
            star = Some(pi - 1);
            mark = si;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.is_ascii() && haystack.is_ascii() {
        let n = needle.as_bytes();
        haystack
            .as_bytes()
            .windows(n.len())
            .any(|w| w.eq_ignore_ascii_case(n))
    } else {
        fold_case(haystack).contains(&fold_case(needle))
    }
}

/// [`contains_ignore_case`] for a needle that is folded already (`fold_case`), which a filter does once for all the names of a
/// folder. A name that is not plain ASCII is folded in a buffer kept per thread: typing in the filter box of a 100,000-file folder
/// with a Turkish letter in the text or in the names no longer allocates two strings per name per keystroke.
pub fn contains_folded(haystack: &str, folded_needle: &str) -> bool {
    if folded_needle.is_empty() {
        return true;
    }
    if folded_needle.is_ascii() && haystack.is_ascii() {
        let n = folded_needle.as_bytes();
        return haystack
            .as_bytes()
            .windows(n.len())
            .any(|w| w.eq_ignore_ascii_case(n));
    }
    thread_local! {
        static NAME: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    }
    NAME.with(|buf| {
        let mut buf = buf.borrow_mut();
        fold_case_into(haystack, &mut buf);
        buf.contains(folded_needle)
    })
}

/// Invisible BiDi format controls and zero-width characters stripped during folding so they
/// cannot hide filenames from search or break NFD composition.
#[inline]
fn is_bidi_or_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Arabic tatweel, harakat/Quranic combining marks (excluding `\u{0653}..=\u{0655}` maddah/hamza
/// which must compose in NFC first), and pure-diacritic presentation forms (stripped before
/// compatibility decomposition so NFKC cannot inject a leading U+0020 space).
#[inline]
fn is_arabic_mark_pre_nfc(c: char) -> bool {
    matches!(
        c,
        '\u{0610}'..='\u{061A}'
            | '\u{0640}'
            | '\u{064B}'..='\u{0652}'
            | '\u{0656}'..='\u{065F}'
            | '\u{0670}'
            | '\u{06D6}'..='\u{06ED}'
            | '\u{08CA}'..='\u{08E1}'
            | '\u{08E3}'..='\u{08FF}'
            | '\u{FC5E}'..='\u{FC63}'
            | '\u{FCF2}'..='\u{FCF4}'
            | '\u{FE70}'..='\u{FE72}'
            | '\u{FE74}'..='\u{FE7F}'
    )
}

/// Contextual Arabic Presentation Forms-A/B (including Lam-Alef ligatures `ﻻ ﻷ ﻹ ﻵ` and
/// isolated/initial/medial/final glyphs) decomposed to canonical Arabic letters.
#[inline]
fn is_arabic_presentation_form(c: char) -> bool {
    matches!(c, '\u{FB50}'..='\u{FDFF}' | '\u{FE80}'..='\u{FEFC}')
}

/// Lenient case and normalization folding for matching typed text against names: strip invisible
/// BiDi/zero-width controls, Tatweel, and Arabic combining marks, decompose Arabic Presentation
/// Forms (such as Lam-Alef ligatures and contextual glyphs), compose NFD to NFC (macOS
/// APFS/Finder hands out NFD for accented Latin and Arabic Hamza forms while keyboards send NFC),
/// lowercase, drop the combining dot `"İ".to_lowercase()` produces (so "işlem" finds "İşlem"),
/// map Alef Wasla (`ٱ`) to bare Alef (`ا`), and treat dotless `ı` as `i`.
pub fn fold_case(s: &str) -> String {
    let mut out = String::new();
    fold_case_into(s, &mut out);
    out
}

/// Composes NFD text to NFC on demand, borrowing unchanged ASCII or already-NFC strings without allocation.
pub fn nfc_cow(s: &str) -> std::borrow::Cow<'_, str> {
    use unicode_normalization::{IsNormalized, UnicodeNormalization as _, is_nfc_quick};
    if s.is_ascii() || is_nfc_quick(s.chars()) == IsNormalized::Yes {
        std::borrow::Cow::Borrowed(s)
    } else {
        std::borrow::Cow::Owned(s.nfc().collect())
    }
}

/// Strips invisible BiDi/zero-width controls and pre-NFC Arabic marks and decomposes Arabic
/// Presentation Forms before NFC composition so intervening marks or contextual ligatures cannot
/// block NFD->NFC composition (e.g. `ا` + fatha/tatweel/ZWSP + `\u{0654}` still composes to `أ`,
/// and `ﻷ` composes to `لأ`). Borrows `s` with zero allocation when none are present.
fn preclean_for_nfc(s: &str) -> std::borrow::Cow<'_, str> {
    if s.chars().any(|c| {
        is_bidi_or_zero_width(c) || is_arabic_mark_pre_nfc(c) || is_arabic_presentation_form(c)
    }) {
        let mut buf = String::with_capacity(s.len());
        for c in s.chars() {
            if is_bidi_or_zero_width(c) || is_arabic_mark_pre_nfc(c) {
                continue;
            }
            if is_arabic_presentation_form(c) {
                unicode_normalization::char::decompose_compatible(c, |dc| {
                    if !is_bidi_or_zero_width(dc) && !is_arabic_mark_pre_nfc(dc) {
                        buf.push(dc);
                    }
                });
            } else {
                buf.push(c);
            }
        }
        buf.into()
    } else {
        s.into()
    }
}

/// [`fold_case`] into `out` (its old text goes), for a caller that folds many names with one buffer.
pub fn fold_case_into(s: &str, out: &mut String) {
    out.clear();
    // (plain ASCII, and a name already composed, which nearly every name made on Windows is, skip the composing: this runs for
    // every name a filter or a pattern looks at)
    if s.is_ascii() {
        out.push_str(s);
        out.make_ascii_lowercase();
        return;
    }
    let precleaned = preclean_for_nfc(s);
    let composed = nfc_cow(&precleaned);
    out.extend(
        composed
            .chars()
            .flat_map(char::to_lowercase)
            .filter(|&c| {
                c != '\u{307}'
                    && !matches!(c, '\u{0653}'..='\u{0655}')
                    && !is_bidi_or_zero_width(c)
                    && !is_arabic_mark_pre_nfc(c)
            })
            .map(|c| match c {
                'ı' => 'i',
                '\u{0671}' => 'ا',
                _ => c,
            }),
    );
}

/// [`fold_search`] into a reusable `String` buffer without intermediate allocations.
pub fn fold_search_into(s: &str, out: &mut String) {
    out.clear();
    if s.is_ascii() {
        out.push_str(s);
        out.make_ascii_lowercase();
        return;
    }
    let precleaned = preclean_for_nfc(s);
    let composed = nfc_cow(&precleaned);
    out.extend(
        composed
            .chars()
            .flat_map(char::to_lowercase)
            .filter(|&c| {
                c != '\u{307}'
                    && !matches!(c, '\u{0653}'..='\u{0655}')
                    && !is_bidi_or_zero_width(c)
                    && !is_arabic_mark_pre_nfc(c)
            })
            .map(|c| {
                plain_letter(match c {
                    'ı' => 'i',
                    '\u{0671}' => 'ا',
                    _ => c,
                })
            }),
    );
}

/// [`fold_case`] plus the plain-letter spellings a search box accepts: the Turkish letters count
/// as their plain ones too (ş = s, ğ = g, ü = u, ö = o, ç = c, and the circumflexed â î û), as do
/// the accented a/e forms, so "sarki" finds "Şarkı" and "cafe" finds "café" as people type on a
/// keyboard without them. The folder filter keeps the stricter [`fold_case`] ("sek" does not find
/// "Şeker" there); every search surface folds through here so a name found in one search is found
/// in the others, Arabic vocalization and NFD names included.
pub fn fold_search(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    fold_search_into(s, &mut out);
    out
}

/// [`fold_search`] as the characters a matcher compares, with no text made in between: this runs for every name a search
/// walks past (measured on 200,000 names, plain ASCII: 205 ns a name before the searches shared one folding, 255 ns through a
/// text first, 28 ns this way; names with Turkish letters: 335, 590 and 470 ns).
pub fn fold_search_chars(s: &str) -> Vec<char> {
    if s.is_ascii() {
        return s.bytes().map(|b| b.to_ascii_lowercase() as char).collect();
    }
    fold_search(s).chars().collect()
}

/// Smart Arabic search normalization (hamza/alef variants, teh marbuta, alef maksura, waw/yeh with
/// hamza, Persian yeh/kaf, Arabic-Indic/Persian digits, presentation forms, tatweel, and Arabic
/// combining marks) for search surfaces. Delegates to [`fold_search`].
pub fn normalize_arabic_search(s: &str) -> String {
    fold_search(s)
}

/// A folded letter as the plain one a search accepts for it.
fn plain_letter(c: char) -> char {
    match c {
        'ş' => 's',
        'ğ' => 'g',
        'ü' | 'û' => 'u',
        'ö' => 'o',
        'ç' => 'c',
        'î' => 'i',
        'â' | 'á' | 'à' | 'ä' => 'a',
        'é' | 'è' | 'ê' | 'ë' => 'e',
        'أ' | 'إ' | 'آ' | '\u{0671}' | '\u{0672}' | '\u{0673}' => 'ا',
        'ة' | '\u{06C0}' | '\u{06C3}' => 'ه',
        'ى' | '\u{06CC}' | 'ئ' => 'ي',
        'ؤ' => 'و',
        '\u{06A9}' | '\u{06AA}' => 'ك',
        '\u{0660}'..='\u{0669}' => (b'0' + (c as u32 - '\u{0660}' as u32) as u8) as char,
        '\u{06F0}'..='\u{06F9}' => (b'0' + (c as u32 - '\u{06F0}' as u32) as u8) as char,
        c => c,
    }
}

/// The row type-ahead ("find as you type") lands on: the next name, from `from`, whose folded
/// form starts with the folded `typed` text, wrapping at the end — the Windows list's rule
/// (`folder_view.rs` `on_typeahead`, issue 2347). `from` is where the search starts (the row
/// after the cursor for a fresh text, the cursor itself while one is being extended); the caller
/// knows its own buffer and decides. A name's leading dot is part of the name, on both sides,
/// so "o" finds `OrbStack` and ".o" finds `.orbstack`. `None` for an empty text or no match.
pub fn typeahead_row(names: &[impl AsRef<str>], typed: &str, from: usize) -> Option<usize> {
    let needle = fold_case(typed);
    let n = names.len();
    if needle.is_empty() || n == 0 {
        return None;
    }
    let start = from % n;
    let mut buf = String::new();
    (0..n).map(|k| (start + k) % n).find(|&i| {
        fold_case_into(names[i].as_ref(), &mut buf);
        buf.starts_with(&needle)
    })
}

/// The regular expression of a filter text written as `re:<pattern>` (the prefix in any case),
/// for the filter of an open folder (issue 1788: it knew only a substring and the `*` / `?`
/// patterns). `None` for any other text, for an empty pattern and for one that does not compile:
/// the text is then read as it always was, so a half-typed expression still filters something
/// instead of hiding every name.
///
/// The expression is matched against the shown name without case, like the rest of the filter
/// (and Windows' own search box).
fn regex_query(text: &str) -> Option<regex::Regex> {
    let pattern = text
        .get(..3)
        .filter(|p| p.eq_ignore_ascii_case("re:"))
        .map(|_| text[3..].trim_start())?;
    if pattern.is_empty() {
        return None;
    }
    regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .ok()
}

#[cfg(test)]
mod fold_tests {
    use super::*;

    #[test]
    fn turkish_matching() {
        assert!(contains_ignore_case("İşlem raporu.txt", "işlem"));
        assert!(contains_ignore_case("ılık.txt", "ilik"));
        assert!(contains_ignore_case("IMG_001.jpg", "ımg"));
        assert!(contains_ignore_case("Şeker.txt", "şek"));
        assert!(!contains_ignore_case("Şeker.txt", "sek"));
    }

    #[test]
    fn nfd_and_arabic_tashkeel_matching() {
        // NFD names from macOS Finder/Safari matched against NFC keyboard input
        assert!(contains_ignore_case("cafe\u{0301}.pdf", "café"));
        assert!(contains_ignore_case(
            "go\u{0308}ru\u{0308}ntu\u{0308}.jpg",
            "görüntü"
        ));
        assert!(contains_ignore_case(
            "ت\u{0627}\u{0654}مين_المشروع.pdf",
            "تأمين"
        ));
        // Vocalized (Tashkeel) and Kashida (Tatweel) Arabic filenames matched by plain query
        assert!(contains_ignore_case(
            "بِسْمِ_اللَّهِ.pdf",
            "بسم الله".split_whitespace().next().unwrap()
        ));
        assert!(contains_ignore_case("مُشْرُوعـنا.docx", "مشروعنا"));
        assert!(contains_ignore_case("ٱلْكِتَاب.pdf", "الكتاب"));
    }

    #[test]
    fn search_folding_matches_the_filter_and_plain_spellings() {
        // the Arabic name the folder filter finds by its plain spelling is found by search too
        assert!(fold_search("ٱلْكِتَاب.pdf").contains(&fold_search("الكتاب")));
        assert!(fold_search("مُشْرُوعـنا.docx").contains(&fold_search("مشروعنا")));
        // a decomposed name and a plain-spelling query meet in the middle
        assert!(fold_search("cafe\u{0301}.pdf").contains(&fold_search("cafe")));
        // the plain Turkish spellings search has always accepted stay accepted
        assert!(fold_search("Şarkı.mp3").contains(&fold_search("sarki")));
        assert!(fold_search("IŞIK.txt").contains(&fold_search("isik")));
        // while the folder filter itself stays strict
        assert!(!contains_ignore_case("Şeker.txt", "sek"));
        // the matcher's form is the same folding, letter for letter
        for name in [
            "Report (copy).DOCX",
            "Şarkı.mp3",
            "IŞIK.txt",
            "ٱلْكِتَاب.pdf",
            "cafe\u{0301}.pdf",
            "",
        ] {
            assert_eq!(
                fold_search_chars(name).into_iter().collect::<String>(),
                fold_search(name),
                "{name:?}"
            );
        }
    }

    #[test]
    fn typeahead_finds_the_next_match() {
        // the reporter's folder (issue 2347): "o" from the top lands on OrbStack, not on the
        // lowercase dotfolder, whose leading dot is part of its name
        let names = [".orbstack", "OrbStack", "ote.txt", "Pictures"];
        assert_eq!(typeahead_row(&names, "o", 0), Some(1));
        assert_eq!(typeahead_row(&names, "O", 0), Some(1));
        // a fresh text starts after the cursor; an extending one at the cursor (the caller picks)
        assert_eq!(typeahead_row(&names, "o", 2), Some(2));
        assert_eq!(typeahead_row(&names, "o", 3), Some(1)); // wraps
        assert_eq!(typeahead_row(&names, "orb", 1), Some(1)); // stays on the match being extended
        assert_eq!(typeahead_row(&names, "orbsta", 1), Some(1)); // still a prefix of OrbStack
        assert_eq!(typeahead_row(&names, "orbsz", 1), None); // no name starts with this
        assert_eq!(typeahead_row(&names, ".o", 0), Some(0));
        assert_eq!(typeahead_row(&names, "z", 0), None);
        assert_eq!(typeahead_row(&names, "", 0), None);
        assert_eq!(typeahead_row(&[] as &[&str], "o", 0), None);
    }

    #[test]
    fn typeahead_folds_case_and_script() {
        let names = ["İşlem.txt", "ilik.txt", "cafe\u{0301}.pdf"];
        assert_eq!(typeahead_row(&names, "iş", 0), Some(0)); // Turkish dotted capital
        assert_eq!(typeahead_row(&names, "ıl", 0), Some(1)); // dotless ı matches the i of ilik
        assert_eq!(typeahead_row(&names, "café", 0), Some(2)); // composed needle, decomposed name
    }

    #[test]
    fn arabic_smart_search_normalization_variants_and_diacritics() {
        // Hamza & Alef forms (أ / إ / آ / ٱ <-> ا)
        for variant in ["أحمد", "إحمد", "آحمد", "ٱحمد", "احمد"] {
            assert_eq!(
                normalize_arabic_search(variant),
                normalize_arabic_search("احمد"),
                "{variant}"
            );
            assert_eq!(
                fold_search_chars(variant).into_iter().collect::<String>(),
                normalize_arabic_search("احمد")
            );
        }
        assert!(normalize_arabic_search("تقرير_الأمان_2026.pdf").contains(
            &normalize_arabic_search("تقرير الامان".split_whitespace().nth(1).unwrap())
        ));

        // Teh Marbuta (ة <-> ه), Alef Maksura / Persian Yeh (ى / ی <-> ي), Persian Kaf (ک <-> ك)
        assert_eq!(
            normalize_arabic_search("دراسة"),
            normalize_arabic_search("دراسه")
        );
        assert_eq!(
            normalize_arabic_search("جدوى"),
            normalize_arabic_search("جدوي")
        );
        assert_eq!(
            normalize_arabic_search("نسخة_احتياطية"),
            normalize_arabic_search("نسخه_احتياطيه")
        );
        assert_eq!(
            normalize_arabic_search("کتاب_\u{06CC}د"),
            normalize_arabic_search("كتاب_يد")
        );

        // Tatweel (ـ), Harakat (\u{064B}..=\u{065F}, \u{0670}), and extended combining marks (\u{0610}..=\u{061A}, \u{06D6}..=\u{06ED})
        assert_eq!(
            normalize_arabic_search("تـقـريـر"),
            normalize_arabic_search("تقرير")
        );
        assert_eq!(
            normalize_arabic_search("مُشْرُوعٌ"),
            normalize_arabic_search("مشروع")
        );
        assert_eq!(
            normalize_arabic_search("ق\u{0610}\u{061A}ر\u{06D6}\u{06E5}\u{06ED}آن"),
            normalize_arabic_search("قران")
        );

        // Mixed BiDi / numeric filenames and strict Turkish fold_case unaffected
        assert!(
            normalize_arabic_search("2026_تَقْرِيرُ_الإِنْتَاجِ_v2.pdf")
                .contains(&normalize_arabic_search("الانتاج"))
        );
        assert!(contains_ignore_case("Şeker.txt", "şek"));
        assert!(!contains_ignore_case("Şeker.txt", "sek"));
        assert!(
            !contains_ignore_case("دراسة.txt", "دراسه"),
            "strict fold_case must not collapse ة->ه"
        );
        assert!(
            !contains_ignore_case("احمد.txt", "أحمد"),
            "strict fold_case must not collapse أ->ا"
        );
    }

    #[test]
    fn contains_ignore_case_empty_needle_never_panics() {
        assert!(contains_ignore_case("report.pdf", ""));
        assert!(contains_ignore_case("", ""));
        assert!(contains_ignore_case("تقرير.pdf", ""));
        assert_eq!(
            contains_folded("report.pdf", &fold_case("")),
            contains_ignore_case("report.pdf", "")
        );
    }

    #[test]
    fn nfd_arabic_hamza_and_intervening_marks_match_nfc() {
        // NFD decomposed forms vs NFC precomposed forms (strict fold_case AND smart fold_search)
        for (nfd, nfc, plain) in [
            ("ت\u{0627}\u{0654}مين", "تأمين", "تامين"),
            ("\u{0627}\u{0655}سلام", "إسلام", "اسلام"),
            ("\u{0627}\u{0653}خر", "آخر", "اخر"),
            ("س\u{0648}\u{0654}ال", "سؤال", "سوال"),
            ("وثا\u{064A}\u{0654}ق", "وثائق", "وثايق"),
            // Intervening harakat, tatweel, Quranic marks, or ZWSP must not break NFD->NFC
            ("ت\u{0627}\u{064E}\u{0654}مين", "تأمين", "تامين"),
            ("ت\u{0627}\u{0640}\u{0654}مين", "تأمين", "تامين"),
            ("ت\u{0627}\u{06D6}\u{0654}مين", "تأمين", "تامين"),
            ("ت\u{0627}\u{200B}\u{0654}مين", "تأمين", "تامين"),
            ("\u{0627}\u{0650}\u{0655}سلام", "إسلام", "اسلام"),
        ] {
            assert_eq!(fold_case(nfd), fold_case(nfc), "fold_case: {nfd:?} vs {nfc:?}");
            assert!(contains_ignore_case(nfd, nfc), "{nfd:?} vs {nfc:?}");
            assert!(contains_folded(nfd, &fold_case(nfc)));
            assert_eq!(
                normalize_arabic_search(nfd),
                normalize_arabic_search(plain),
                "fold_search: {nfd:?} vs {plain:?}"
            );
            assert_eq!(
                fold_search_chars(nfd).into_iter().collect::<String>(),
                normalize_arabic_search(plain)
            );
        }
        // Standalone hamza letter (ء) remains distinct from empty
        assert_ne!(normalize_arabic_search("ماء"), normalize_arabic_search("ما"));
        // Strict fold_case keeps ؤ != و and ئ != ي
        assert!(!contains_ignore_case("سوال.pdf", "سؤال"));
        assert!(!contains_ignore_case("وثايق.pdf", "وثائق"));
    }

    #[test]
    fn arabic_presentation_forms_ligatures_and_digits_normalize() {
        // Lam-Alef ligatures (isolated & final, with/without hamza/madda)
        for (pf, expected_strict, expected_search) in [
            ("\u{FEFB}", "لا", "لا"),       // ﻻ
            ("\u{FEFC}", "لا", "لا"),       // ﻼ
            ("\u{FEF7}", "لأ", "لا"),       // ﻷ
            ("\u{FEF8}", "لأ", "لا"),       // ﻸ
            ("\u{FEF9}", "لإ", "لا"),       // ﻹ
            ("\u{FEFA}", "لإ", "لا"),       // ﻺ
            ("\u{FEF5}", "لآ", "لا"),       // ﻵ
            ("\u{FEF6}", "لآ", "لا"),       // ﻶ
            ("إس\u{FEFB}م", "إسلام", "اسلام"),
            ("ا\u{FEF7}مان", "الأمان", "الامان"),
            // Contextual letter presentation forms (كتاب)
            ("\u{FEDB}\u{FE98}\u{FE8E}\u{FE90}", "كتاب", "كتاب"),
            // Presentation Forms-A: Alef Wasla, Keheh, Farsi Yeh, Allah ligature
            ("\u{FB50}لكتاب", "الكتاب", "الكتاب"),
            ("\u{FB8E}تاب", "کتاب", "كتاب"),
            ("\u{FBFC}د", "ید", "يد"),
            ("\u{FDF2}", "الله", "الله"),
            // Pure-diacritic presentation forms must strip cleanly without injecting spaces
            ("\u{FE70}مُشْرُوع\u{FC60}\u{FCF2}", "مشروع", "مشروع"),
        ] {
            assert_eq!(fold_case(pf), expected_strict, "strict PF: {pf:?}");
            assert_eq!(normalize_arabic_search(pf), expected_search, "search PF: {pf:?}");
        }

        // Arabic-Indic (٠-٩) & Extended Arabic-Indic (۰-۹) digits fold to ASCII digits in search
        assert_eq!(
            normalize_arabic_search("تقرير_٢٠٢٦_٠١٢٣٤٥٦٧٨٩.pdf"),
            normalize_arabic_search("تقرير_2026_0123456789.pdf")
        );
        assert_eq!(
            normalize_arabic_search("گزارش_۱۴۰۵_۰۱۲۳۴۵۶۷۸۹.pdf"),
            normalize_arabic_search("گزارش_1405_0123456789.pdf")
        );
        // Extended-A combining marks stripped
        assert_eq!(
            normalize_arabic_search("ق\u{08E4}ر\u{08F0}آن"),
            normalize_arabic_search("قران")
        );
    }

    #[test]
    fn bidi_controls_and_zero_width_invisibles_cannot_hide_filenames_from_search() {
        let spoofed = "invoice_\u{202E}fdp.exe";
        assert!(contains_ignore_case(spoofed, "invoice_fdp.exe"));
        assert!(contains_folded(spoofed, &fold_case("fdp.exe")));
        assert!(normalize_arabic_search(spoofed).contains("invoice_fdp.exe"));

        let hidden_arabic = "\u{FEFF}\u{200F}\u{061C}ت\u{200B}ق\u{200C}ر\u{200D}ي\u{2067}ر\u{2069}_\u{202A}الأمان\u{202C}.pdf";
        assert!(contains_ignore_case(hidden_arabic, "تقرير_الأمان"));
        assert!(contains_folded(hidden_arabic, &fold_case("تقرير_الأمان")));
        assert!(normalize_arabic_search(hidden_arabic).contains(&normalize_arabic_search("تقرير_الامان")));
        let mut reuse = String::from("stale");
        fold_search_into(hidden_arabic, &mut reuse);
        assert_eq!(reuse, normalize_arabic_search(hidden_arabic));
        fold_search_into("ا\u{FEF7}مان", &mut reuse);
        assert_eq!(reuse, normalize_arabic_search("الامان"));
        assert_eq!(
            typeahead_row(&[hidden_arabic, "other.txt"], "تقرير", 0),
            Some(0)
        );
        assert_eq!(typeahead_row(&[spoofed], "\u{202E}", 0), None);
    }

    #[test]
    fn glob_matches_filenames_containing_literal_asterisks_and_avoids_redos() {
        assert!(matches_patterns("*.pdf", "*report.pdf"));
        assert!(matches_patterns("*foo", "*bar_foo"));
        assert!(matches_patterns("a*b", "a*xb"));
        assert!(matches_patterns("*.pdf", "*تقرير.pdf"));
        let f = Filter {
            query: "*.pdf".into(),
            ..Default::default()
        };
        assert!(f.accepts(&Entry::new("*report.pdf", EntryKind::File, 0, 0, 0, 0)));
        assert!(f.accepts(&Entry::new("*تقرير.pdf", EntryKind::File, 0, 0, 0, 0)));

        // Adversarial repeated-star ReDoS input must finish near-instantly
        let pat = format!("{}b", "*a".repeat(150));
        let name = "a".repeat(1500);
        let t0 = std::time::Instant::now();
        assert!(!matches_patterns(&pat, &name));
        assert!(t0.elapsed() < std::time::Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext_parsing() {
        assert_eq!(
            &*Entry::new("a.TXT", EntryKind::File, 0, 0, 0, 0).ext,
            "txt"
        );
        assert_eq!(
            &*Entry::new(".gitignore", EntryKind::File, 0, 0, 0, 0).ext,
            ""
        );
        assert_eq!(&*Entry::new("noext", EntryKind::File, 0, 0, 0, 0).ext, "");
        assert_eq!(
            &*Entry::new("trailing.", EntryKind::File, 0, 0, 0, 0).ext,
            ""
        );
        assert_eq!(&*Entry::new("dir.d", EntryKind::Dir, 0, 0, 0, 0).ext, "");
        assert_eq!(
            Entry::new("photo.jpeg", EntryKind::File, 0, 0, 0, 0).stem_len(),
            5
        );
        // lower-casing changes byte length: must not underflow or split a char
        let e = Entry::new("x.İİİ", EntryKind::File, 0, 0, 0, 0);
        assert_eq!(&e.name[..e.stem_len()], "x");
        let k = Entry::new("a.\u{212A}", EntryKind::File, 0, 0, 0, 0);
        assert_eq!(&k.name[..k.stem_len()], "a");
    }

    /// Issue 1298: an Open/Save dialog's type filter keeps shortcuts, which may lead to a folder (Windows' own dialog shows them);
    /// a folder picker still lists folders only.
    #[test]
    fn a_dialog_type_filter_keeps_shortcuts() {
        let link = Entry::new("Projeler.lnk", EntryKind::File, 0, 0, 0, 0);
        let other = Entry::new("a.rs", EntryKind::File, 0, 0, 0, 0);
        let f = Filter {
            patterns: "*.txt".into(),
            ..Default::default()
        };
        assert!(f.accepts(&link));
        assert!(!f.accepts(&other));
        let folders = Filter {
            folders_only: true,
            ..Default::default()
        };
        assert!(!folders.accepts(&link));
    }

    #[test]
    fn filter_hidden_and_query() {
        let hidden = Entry::new("h", EntryKind::File, 0, 0, 0, attrs::HIDDEN);
        let normal = Entry::new("Rapor.pdf", EntryKind::File, 0, 0, 0, 0);
        let f = Filter::default();
        assert!(!f.accepts(&hidden));
        assert!(f.accepts(&normal));
        assert!(
            matches_patterns("*.txt;*.MD", "Notlar.md")
                && !matches_patterns("*.txt", "a.rs")
                && matches_patterns("*.*", "README")
        );
        assert!(
            matches_patterns("rapor-??.pdf", "RAPOR-01.pdf")
                && !matches_patterns("rapor-??.pdf", "rapor-1.pdf")
        );
        let f = Filter {
            query: "rap".into(),
            show_hidden: true,
            ..Default::default()
        };
        assert!(f.accepts(&normal));
        assert!(!f.accepts(&hidden));
        assert!(contains_ignore_case("Çalışma", "çalış"));
        // the folded needle finds what contains_ignore_case finds, for every mix of ASCII and other letters
        for (h, n) in [
            ("İşlem raporu.txt", "işlem"),
            ("ılık.txt", "ilik"),
            ("IMG_001.jpg", "ımg"),
            ("Şeker.txt", "şek"),
            ("Şeker.txt", "sek"),
            ("cafe\u{0301}.pdf", "café"),
            ("مُشْرُوعـنا.docx", "مشروعنا"),
            ("Report.PDF", "port"),
            ("Report.PDF", "PORT"),
            ("Çalışma", "A"),
            ("ılık", "I"),
            ("abc", "\u{307}"),
            ("abc", "x"),
            ("", "a"),
            ("Rapor Şubat.PDF", "ş"),
            ("Rapor Şubat.PDF", "S"),
        ] {
            assert_eq!(
                contains_folded(h, &fold_case(n)),
                contains_ignore_case(h, n),
                "{h:?} / {n:?}"
            );
        }
        assert!(
            contains_folded("abc", ""),
            "an empty needle finds everything"
        );
        let mut buf = String::from("old");
        fold_case_into("ÇALIŞ", &mut buf);
        assert_eq!(buf, fold_case("ÇALIŞ"));
    }

    #[test]
    fn a_query_with_a_star_is_a_pattern() {
        let pdf = Entry::new("Rapor.PDF", EntryKind::File, 0, 0, 0, 0);
        let txt = Entry::new("pdf notes.txt", EntryKind::File, 0, 0, 0, 0);
        let f = Filter {
            query: "*.pdf".into(),
            ..Default::default()
        };
        assert!(f.accepts(&pdf) && !f.accepts(&txt));
        let f = Filter {
            query: "rap?r*".into(),
            ..Default::default()
        };
        assert!(f.accepts(&pdf) && !f.accepts(&txt));
        // without one it stays "contains"
        let f = Filter {
            query: "pdf".into(),
            ..Default::default()
        };
        assert!(f.accepts(&pdf) && f.accepts(&txt));
        // an extension asked for, alone and beside a part of the name
        let f = Filter {
            query: "ext:pdf".into(),
            ..Default::default()
        };
        assert!(f.accepts(&pdf) && !f.accepts(&txt));
        let f = Filter {
            query: "notes ext:txt,md".into(),
            ..Default::default()
        };
        assert!(f.accepts(&txt) && !f.accepts(&pdf));
        let f = Filter {
            query: "rapor ext:txt".into(),
            ..Default::default()
        };
        assert!(!f.accepts(&txt) && !f.accepts(&pdf));
    }
}

#[cfg(test)]
mod regex_filter_tests {
    use super::*;

    fn file(name: &str) -> Entry {
        Entry::new(name, EntryKind::File, 0, 0, 0, 0)
    }

    /// Issue 1788: `re:` in the filter is a regular expression, not text to find in the name.
    #[test]
    fn a_regex_after_re_is_matched_as_one() {
        let f = Filter {
            query: r"re:^rapor-\d+\.pdf$".into(),
            ..Default::default()
        };
        assert!(f.accepts(&file("rapor-12.pdf")));
        assert!(
            !f.accepts(&file("xrapor-12.pdf")),
            "the ^ is an anchor, not a character to find"
        );
        assert!(!f.accepts(&file("rapor-x.pdf")));
        // the prefix is read in any case, and the expression ignores case like the rest of the filter
        assert!(
            Filter {
                query: "RE:^readme".into(),
                ..Default::default()
            }
            .accepts(&file("README.md"))
        );
        // the words beside it still work: an extension asked for, with a regex for the name
        let g = Filter {
            query: "re:^a ext:pdf".into(),
            ..Default::default()
        };
        assert!(
            g.accepts(&file("a.pdf")) && !g.accepts(&file("a.txt")) && !g.accepts(&file("b.pdf"))
        );
    }

    #[test]
    fn a_regex_and_a_pattern_can_be_asked_for_together() {
        let f = Filter {
            query: r"re:^rapor-\d+\.pdf$;*.md".into(),
            ..Default::default()
        };
        assert!(f.accepts(&file("rapor-12.pdf")), "the regex condition");
        assert!(f.accepts(&file("notes.md")), "the pattern beside it");
        assert!(!f.accepts(&file("notes.txt")));
    }

    #[test]
    fn an_empty_or_broken_expression_stays_plain_text() {
        // it does not compile: the text is looked for as it is, so what was typed is still seen
        assert!(
            Filter {
                query: "re:[".into(),
                ..Default::default()
            }
            .accepts(&file("re:[ notes.txt"))
        );
        // an empty pattern is no regex either: "re:" is text like any other
        assert!(
            Filter {
                query: "re:".into(),
                ..Default::default()
            }
            .accepts(&file("re: notes.txt"))
        );
        // a query without the prefix is filtered as it always was
        assert!(
            Filter {
                query: "notes".into(),
                ..Default::default()
            }
            .accepts(&file("my notes.txt"))
        );
    }

    #[test]
    fn each_new_filter_text_is_matched_as_itself() {
        // a session types many expressions: every key of one makes a new one
        for i in 0..100 {
            let f = Filter {
                query: format!("re:^n{i}$"),
                ..Default::default()
            };
            assert!(
                f.accepts(&file(&format!("N{i}"))) && !f.accepts(&file(&format!("n{i}x"))),
                "{i}"
            );
        }
        let names = ["Rapor-12.PDF", "notes.md", "işlem.txt", "a;b.txt"];
        let kept = |q: &str| {
            names
                .iter()
                .map(|n| {
                    Filter {
                        query: q.into(),
                        ..Default::default()
                    }
                    .accepts(&file(n))
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(kept("*.pdf"), [true, false, false, false]);
        assert_eq!(kept("r?por*"), [true, false, false, false]);
        assert_eq!(kept("İŞ*.TXT"), [false, false, true, false]);
        assert_eq!(kept("*.md;*.txt"), [false, true, true, true]);
        assert_eq!(kept("a;b"), [false, false, false, true]);
        assert_eq!(kept("re:^n;*.pdf"), [true, true, false, false]);
        assert_eq!(kept("*.pdf"), [true, false, false, false]);
        assert_eq!(kept("ext:txt"), [false, false, true, true]);
        assert_eq!(kept("*"), [true, true, true, true]);
    }
}

/// One `Arc` per extension and listing thread instead of one per entry: a folder of 100,000
/// photos holds a handful of different extensions, each then counted, not copied.
fn shared_ext(raw: &str) -> Arc<str> {
    use std::cell::RefCell;
    use std::collections::HashMap;
    thread_local! {
        static EXTS: RefCell<HashMap<Box<str>, Arc<str>>> = RefCell::new(HashMap::new());
    }
    // most extensions are lower-case already: no allocation to look them up
    let lower;
    let key: &str = if raw.bytes().any(|b| b.is_ascii_uppercase()) || !raw.is_ascii() {
        lower = raw.to_lowercase();
        &lower
    } else {
        raw
    };
    EXTS.with(|m| {
        let mut m = m.borrow_mut();
        if let Some(a) = m.get(key) {
            return a.clone();
        }
        let a: Arc<str> = key.into();
        // long-tail extensions (hashes, numbered parts) must not grow it without bound
        if m.len() < 4096 {
            m.insert(key.into(), a.clone());
        }
        a
    })
}
