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
            let mut pattern: Vec<char> = needle.chars().collect();
            pattern.dedup_by(|a, b| *a == '*' && *b == '*');
            if pattern.as_slice() == ['*'] {
                Matcher::All
            } else {
                let has_non_ascii = !needle.is_ascii();
                Matcher::Glob {
                    pattern,
                    has_non_ascii,
                }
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

/// `*` = any run (including empty), `?` = exactly one char.
/// Single-checkpoint two-pointer matching: strictly O(n * m) worst-case (never exponential
/// backtracking) and O(n + m) on repeated `*a*a*...*b` patterns.
pub(crate) fn glob_match(p: &[char], n: &[char]) -> bool {
    let (mut pi, mut ni) = (0, 0);
    let (mut star, mut mark) = (usize::MAX, 0);
    while ni < n.len() {
        if pi < p.len() && p[pi] == '*' {
            while pi < p.len() && p[pi] == '*' {
                pi += 1;
            }
            star = pi - 1;
            mark = ni;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn arabic_nfd_presentation_forms_digits_and_variants_match() {
        // NFD decomposed Arabic + intervening harakat/tatweel
        assert!(Matcher::new("تأمين").is_match("ت\u{0627}\u{0654}مين_المشروع.pdf"));
        assert!(Matcher::new("تامين").is_match("ت\u{0627}\u{064E}\u{0654}مين.pdf"));
        assert!(Matcher::new("سوال").is_match("س\u{0648}\u{0654}ال_مهم.docx"));
        assert!(Matcher::new("الوثايق").is_match("الوثا\u{064A}\u{0654}ق_الرسمية.docx"));
        assert!(Matcher::new("الوثائق").is_match("الوثايق.docx"));
        assert!(Matcher::new("مؤتمر").is_match("موتمر_٢٠٢٦.pdf"));

        // Arabic Presentation Forms-A/B & Lam-Alef ligatures
        assert!(Matcher::new("اسلام").is_match("إس\u{FEFB}م.pdf"));
        assert!(Matcher::new("الامان").is_match("ا\u{FEF7}مان.pdf"));
        assert!(Matcher::new("كتاب").is_match("\u{FEDB}\u{FE98}\u{FE8E}\u{FE90}.txt"));
        assert!(Matcher::new("مشروع").is_match("\u{FE70}مُشْرُوع\u{FC60}.docx"));

        // Arabic-Indic & Extended Arabic-Indic digits
        assert!(Matcher::new("2026").is_match("تقرير_٢٠٢٦.pdf"));
        assert!(Matcher::new("٢٠٢٦").is_match("تقرير_2026.pdf"));
        assert!(Matcher::new("1405").is_match("گزارش_۱۴۰۵.pdf"));
        assert!(Matcher::new("*2026*.pdf").is_match("تقرير_الأمان_٢٠٢٦.pdf"));
    }

    #[test]
    fn bidi_and_zero_width_invisibles_cannot_evade_matcher() {
        assert!(Matcher::new("invoice_fdp").is_match("invoice_\u{202E}fdp.exe"));
        assert!(Matcher::new("*.exe").is_match("invoice_\u{202E}fdp.exe"));
        assert!(Matcher::new("تقرير الامان").is_match("\u{FEFF}ت\u{200B}ق\u{200F}رير \u{061C}الأ\u{2067}مان\u{2069}.pdf"));
        assert!(Matcher::new("ext:exe invoice").is_match("invoice_\u{202E}fdp.exe"));
        assert!(!Matcher::new("ext:pdf invoice").is_match("invoice_\u{202E}fdp.exe"));
        assert!(Matcher::new("*.pdf").is_match("*report.pdf"));
        assert!(Matcher::new("****").is_match("anything.txt"));
    }

    #[test]
    fn glob_match_resists_catastrophic_backtracking_redos() {
        // Classic exponential backtracking trigger with ASCII and Arabic
        let ascii_pat = format!("{}b", "*a".repeat(250));
        let ascii_name = "a".repeat(2500);
        let m_ascii = Matcher::new(&ascii_pat);
        let t0 = Instant::now();
        assert!(!m_ascii.is_match(&ascii_name));
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "ASCII ReDoS regression: {:?}",
            t0.elapsed()
        );

        let ar_pat = format!("{}ب", "*أ".repeat(250));
        let ar_name = "ا".repeat(2500);
        let m_ar = Matcher::new(&ar_pat);
        let t1 = Instant::now();
        assert!(!m_ar.is_match(&ar_name));
        assert!(
            t1.elapsed() < Duration::from_millis(50),
            "Arabic ReDoS regression: {:?}",
            t1.elapsed()
        );

        // Consecutive stars + worst-case O(n*m) mismatch stays fast
        let star_flood = format!("{}z", "*".repeat(5000));
        let m_stars = Matcher::new(&star_flood);
        let t2 = Instant::now();
        assert!(!m_stars.is_match(&"a".repeat(5000)));
        assert!(
            t2.elapsed() < Duration::from_millis(50),
            "Star flood regression: {:?}",
            t2.elapsed()
        );
        assert!(!glob_match(
            &fold(&format!("{}z", "*".repeat(2000))),
            &fold(&"a".repeat(2000))
        ));
    }
}
