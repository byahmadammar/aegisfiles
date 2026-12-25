//! Name matching for the searches: case-folded substrings, `*`/`?` globs and `ext:` words. Plain Rust, so the Linux build
//! uses this very file for its own walk (crates/rf-linux/src/search.rs) and both find the same names.

/// Case-folded for matching, through the shared search folding: dotless ı counts as i, the other
/// Turkish letters as their plain ones ("sarki" finds "Şarkı"), and Arabic vocalization, Tatweel
/// and decomposed names fold the way the folder filter folds them, so a name found there is found
/// here too.
#[cfg(test)]
pub(crate) fn fold(s: &str) -> Vec<char> {
    rf_core::entry::fold_search_chars(s)
}

pub(crate) enum Matcher {
    All,
    Substr {
        needle: String,
        has_non_ascii: bool,
    },
    Glob {
        pattern: Vec<char>,
        has_non_ascii: bool,
    },
    /// `ext:pdf` words in the text: the extension is one of those, and the name matches what the other words ask.
    Ext(Box<Matcher>, rf_core::namefilter::NameFilter),
}

impl Matcher {
    pub(crate) fn new(pattern: &str) -> Self {
        if rf_core::namefilter::has_ext_word(pattern) {
            let f = rf_core::namefilter::parse(pattern);
            return Matcher::Ext(Box::new(Matcher::new(&f.name)), f);
        }
        let needle = rf_core::entry::fold_search(pattern.trim());
        if needle.is_empty() {
            Matcher::All
        } else if needle.contains(['*', '?']) {
            let has_non_ascii = !needle.is_ascii();
            Matcher::Glob {
                pattern: needle.chars().collect(),
                has_non_ascii,
            }
        } else {
            let has_non_ascii = !needle.is_ascii();
            Matcher::Substr {
                needle,
                has_non_ascii,
            }
        }
    }

    pub(crate) fn is_match(&self, name: &str) -> bool {
        thread_local! {
            static FOLD_BUF: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
            static CHAR_BUF: std::cell::RefCell<Vec<char>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        match self {
            Matcher::All => true,
            Matcher::Substr {
                needle,
                has_non_ascii,
            } => {
                if name.is_ascii() {
                    if *has_non_ascii {
                        // Folded search never maps ASCII input to non-ASCII characters.
                        return false;
                    }
                    let nb = needle.as_bytes();
                    return name
                        .as_bytes()
                        .windows(nb.len())
                        .any(|w| w.eq_ignore_ascii_case(nb));
                }
                FOLD_BUF.with(|buf| {
                    let mut buf = buf.borrow_mut();
                    rf_core::entry::fold_search_into(name, &mut buf);
                    buf.contains(needle.as_str())
                })
            }
            Matcher::Glob {
                pattern,
                has_non_ascii,
            } => {
                if *has_non_ascii && name.is_ascii() {
                    return false;
                }
                FOLD_BUF.with(|fbuf| {
                    CHAR_BUF.with(|cbuf| {
                        let mut folded = fbuf.borrow_mut();
                        rf_core::entry::fold_search_into(name, &mut folded);
                        let mut chars = cbuf.borrow_mut();
                        chars.clear();
                        chars.extend(folded.chars());
                        glob_match(pattern, &chars)
                    })
                })
            }
            Matcher::Ext(m, f) => f.ext_ok(name) && m.is_match(name),
        }
    }
}

/// `*` = any run (including empty), `?` = exactly one char. Iterative with backtracking.
pub(crate) fn glob_match(p: &[char], n: &[char]) -> bool {
    let (mut pi, mut ni) = (0, 0);
    let (mut star, mut mark) = (usize::MAX, 0);
    while ni < n.len() {
        if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ni;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
