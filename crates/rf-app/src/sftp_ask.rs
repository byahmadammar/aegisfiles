//! What an SFTP server's listing waits on (issue 1379), asked in the app's own dialogs: the server's key the first time it is met,
//! and a password when none of the user's keys was taken. Answered, the folder is listed again.

use gpui_kit::*;
use rf_win::sftp::Question;

use crate::folder_view::FolderView;
use crate::t;

/// Sanitizes an SFTP prompt field (`target`, `algorithm`, `fingerprint`) for UI display:
/// drops any embedded passwords/query/fragment tokens and strips ASCII control chars and
/// Unicode bidi controls that could spoof a hostname or fingerprint in the trust dialog.
fn sanitize_prompt_field(raw: &str) -> String {
    rf_core::history::redact_credentials(raw)
        .chars()
        .filter(|c| !c.is_control() && !rf_core::history::is_bidi_control(*c))
        .collect()
}

/// Sanitizes an error string before showing it in the folder view UI.
fn sanitize_error_text(raw: &str) -> String {
    rf_core::history::redact_remote_url(raw)
}

pub fn ask(q: Question, view: WeakEntity<FolderView>, window: &mut Window, cx: &mut App) {
    match q {
        Question::UnknownKey {
            target,
            algorithm,
            fingerprint,
        } => {
            let shown_target = sanitize_prompt_field(&target);
            let shown_alg = sanitize_prompt_field(&algorithm);
            let shown_fp = sanitize_prompt_field(&fingerprint);
            // (OpenSSH's own question, in the app's words: the fingerprint is what the user can check with the server's owner)
            let msg = format!(
                "{}\n\n{shown_alg}\n{shown_fp}\n\n{}",
                t!("rustyfiles has not connected to {server} before and cannot tell that it is the server it claims to be. Its key:")
                    .replace("{server}", &shown_target),
                t!("Trust it only if this is the server's fingerprint. Trusted, it is added to known_hosts, as ssh does."),
            );
            let answer = crate::prompt::ask(t!("Trust this server?"), msg, window, cx);
            cx.spawn(async move |cx| {
                if !answer.await.unwrap_or(false) {
                    cancelled(&view, cx);
                    return;
                }
                // (with the fingerprint shown: a key met meanwhile by another listing of the same server is not the one answered for)
                let trusted = cx
                    .background_spawn(async move { rf_win::sftp::trust(&target, &fingerprint) })
                    .await;
                let _ = view.update(cx, |v, cx| match trusted {
                    Ok(()) => v.refresh(cx),
                    Err(e) => v.show_error(
                        format!("known_hosts: {}", sanitize_error_text(&e.to_string())),
                        cx,
                    ),
                });
            })
            .detach();
        }
        Question::Password {
            target,
            wrong,
            keys,
        } => {
            use crate::prompt::{Button, Kind};
            let shown_target = sanitize_prompt_field(&target);
            // (with no key at all the user is not told that a key was refused, PR 1490)
            let msg = if wrong {
                t!("The password was not accepted. Try again.")
            } else if keys {
                t!(
                    "None of your SSH keys was accepted. The password is used for this connection only and is not saved."
                )
            } else {
                t!(
                    "No SSH key was found in the SSH agent or in .ssh. The password is used for this connection only and is not saved."
                )
            };
            // (the dialog put away without a password, by Cancel or Escape, drops `tx` with its buttons: the folder then says the
            // sign-in was cancelled, not that the server is still waiting, PR 1490)
            let (tx, rx) = futures::channel::oneshot::channel::<()>();
            let tx = std::rc::Rc::new(std::cell::Cell::new(Some(tx)));
            let on_ok = view.clone();
            crate::prompt::show_secret(
                format!("{} — {shown_target}", t!("Parola")),
                Some(msg.to_string()),
                t!("Parola").to_string(),
                vec![
                    Button::new(t!("Tamam"), Kind::Primary, move |text, _, cx| {
                        let pw = text.unwrap_or_default();
                        if pw.is_empty() {
                            return Err(t!("Parola boş olamaz").to_string());
                        }
                        if let Some(tx) = tx.take() {
                            let _ = tx.send(());
                        }
                        rf_win::sftp::set_password(&target, pw);
                        let _ = on_ok.update(cx, |v, cx| v.refresh(cx));
                        Ok(())
                    }),
                    Button::cancel(),
                ],
                window,
                cx,
            );
            cx.spawn(async move |cx| {
                if rx.await.is_err() {
                    cancelled(&view, cx);
                }
            })
            .detach();
        }
    }
}

/// The folder of a question answered "no" or put away: it says so, in place of "waiting for an answer".
fn cancelled(view: &WeakEntity<FolderView>, cx: &mut AsyncApp) {
    let _ = view.update(cx, |v, cx| {
        v.show_error(
            t!("Sign-in cancelled. Refresh to try again.").to_string(),
            cx,
        )
    });
}

#[cfg(test)]
mod tests {
    use super::{sanitize_error_text, sanitize_prompt_field};

    #[test]
    fn redteam_sftp_ask_sanitizes_credentials_controls_and_bidi_overrides() {
        let dirty_target = "alice:TOP_SECRET@host\u{202E}trusted.com:22\r\nFAKE";
        let clean = sanitize_prompt_field(dirty_target);
        assert!(!clean.contains("TOP_SECRET"), "{clean:?}");
        assert!(!clean.contains('\u{202E}'), "{clean:?}");
        assert!(!clean.contains('\r'), "{clean:?}");
        assert!(!clean.contains('\n'), "{clean:?}");
        assert!(clean.contains("alice@hosttrusted.com:22"), "{clean:?}");

        let clean_url = sanitize_prompt_field("sftp://alice:p@ss/1?a#b@[::1]:22/dir?token=TOK#FRG");
        for tok in ["p@ss", "TOK", "FRG"] {
            assert!(!clean_url.contains(tok), "leaked {tok:?} in {clean_url:?}");
        }

        let err = sanitize_error_text(
            "failed sftp://u1:SEC1@h1/a to ftp://u2:SEC2@h2/b\r\n\u{202E}spoof",
        );
        for tok in ["u1", "SEC1", "u2", "SEC2"] {
            assert!(!err.contains(tok), "leaked {tok:?} in {err:?}");
        }
        assert!(!err.contains('\r') && !err.contains('\n') && !err.contains('\u{202E}'));
    }
}
