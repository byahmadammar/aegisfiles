//! SFTP browsing (issue 1379): a server's folders opened in a tab, as `ftp://` ones are (ftp.rs). Locations are
//! `sftp://[user@]host[:port]/path` strings, and inside the app they travel as `PathBuf`s like FTP's, so the backslashes `Path::join`
//! adds are normalized here. `/~` at the start of the path is the user's home folder on the server.
//!
//! Signing in, in this order: the keys of the OpenSSH agent (Windows' own `ssh-agent` service), the keys in `~/.ssh` that have no
//! passphrase, then a password the user typed for this one connection ([`set_password`]). A password is never written anywhere, and
//! one in the address is ignored. The server's key is checked against `~/.ssh/known_hosts`: an unknown key stops the connection and
//! asks the user ([`Question::UnknownKey`], then [`trust`]); a changed one is refused.
//!
//! A connection stays open for the next listing of the same server, so a password is asked once per connection. Blocking: call off
//! the interface thread. Every wait has a limit, so a server that stops answering fails its own listing only.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rf_core::{Entry, EntryKind};
use russh::MethodKind;
use russh::client::{self, AuthResult};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKey};
use russh_sftp::client::SftpSession;

/// How long connecting and signing in may take.
const CONNECT_FOR: Duration = Duration::from_secs(15);
/// How long one request to the server may take once connected.
const ASK_FOR_SECS: u64 = 20;
/// The key files tried from `~/.ssh`, in OpenSSH's order.
const KEY_FILES: [&str; 3] = ["id_ed25519", "id_ecdsa", "id_rsa"];
/// Windows' OpenSSH agent.
#[cfg(windows)]
const AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpUrl {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    /// Always starts with '/', no trailing '/' except for the root.
    pub path: String,
}

pub fn is_sftp(p: &Path) -> bool {
    // byte-safe: never slice inside a multi-byte character (C:\Öğrenci)
    p.to_str()
        .is_some_and(|s| s.len() > 7 && s.as_bytes()[..7].eq_ignore_ascii_case(b"sftp://"))
}

fn find_userinfo_colon(userinfo: &str) -> Option<usize> {
    let raw = userinfo.find(':');
    let enc = {
        let b = userinfo.as_bytes();
        let mut found = None;
        if b.len() >= 3 {
            for i in 0..=b.len() - 3 {
                if b[i] == b'%' && b[i + 1] == b'3' && matches!(b[i + 2], b'a' | b'A') {
                    found = Some(i);
                    break;
                }
            }
        }
        found
    };
    match (raw, enc) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn parse_host_port(hostport: &str, default_port: u16) -> Option<(String, u16)> {
    if hostport.is_empty() {
        return None;
    }
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        if addr.is_empty()
            || !addr.contains(':')
            || !addr
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.' | '%' | '_' | '-'))
        {
            return None;
        }
        let port = if after.is_empty() {
            default_port
        } else {
            let p = after.strip_prefix(':')?;
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let port: u16 = p.parse().ok()?;
            if port == 0 {
                return None;
            }
            port
        };
        (addr, port)
    } else {
        if hostport.contains('[') || hostport.contains(']') {
            return None;
        }
        match hostport.split_once(':') {
            Some((h, p)) => {
                if h.is_empty() || p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                    return None;
                }
                let port: u16 = p.parse().ok()?;
                if port == 0 {
                    return None;
                }
                (h, port)
            }
            None => (hostport, default_port),
        }
    };
    if host.is_empty()
        || host.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || rf_core::history::is_bidi_control(c)
                || matches!(c, '?' | '#' | '@' | '/' | '\\')
        })
    {
        return None;
    }
    Some((host.to_string(), port))
}

impl SftpUrl {
    pub fn parse(s: &str) -> Option<SftpUrl> {
        if s.chars()
            .any(|c| c.is_control() || rf_core::history::is_bidi_control(c))
        {
            return None;
        }
        let s = s.replace('\\', "/");
        let rest = s
            .get(..7)
            .filter(|p| p.eq_ignore_ascii_case("sftp://"))
            .map(|_| &s[7..])?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (user, hostport) = match authority.rfind('@') {
            // (a password in the address is left out: it would sit in the history and the tab's title)
            Some(i) => {
                let userinfo = &authority[..i];
                let raw_user = match find_userinfo_colon(userinfo) {
                    Some(colon) => &userinfo[..colon],
                    None => userinfo,
                };
                (
                    (!raw_user.is_empty()).then(|| raw_user.to_string()),
                    &authority[i + 1..],
                )
            }
            None => (None, authority),
        };
        let (host, port) = parse_host_port(hostport, 22)?;
        let mut path = path.to_string();
        while path.contains("//") {
            path = path.replace("//", "/");
        }
        while path.len() > 1 && path.ends_with('/') {
            path.pop();
        }
        // Reject lexical traversal segments in remote paths before any server command is issued.
        if path.split('/').any(|seg| seg == "." || seg == "..") {
            return None;
        }
        Some(SftpUrl {
            host,
            port,
            user,
            path,
        })
    }

    /// The user signed in as: the address's, or the login's name as OpenSSH takes it.
    pub fn user_name(&self) -> String {
        self.user
            .clone()
            .or_else(|| std::env::var(if cfg!(windows) { "USERNAME" } else { "USER" }).ok())
            .unwrap_or_default()
    }

    /// What one connection is kept and asked about under: `user@host:port` (or `user@[ipv6]:port`).
    pub fn target(&self) -> String {
        if self.host.contains(':') {
            format!("{}@[{}]:{}", self.user_name(), self.host, self.port)
        } else {
            format!("{}@{}:{}", self.user_name(), self.host, self.port)
        }
    }
}

/// What the user has to answer before a server can be listed. Carried in a listing's error text ([`Question::encode`]), the way an
/// archive's password question is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    /// The server's key is not in known_hosts: trust it ([`trust`]) or not. `fingerprint` is SHA-256, as `ssh` prints it.
    UnknownKey {
        target: String,
        algorithm: String,
        fingerprint: String,
    },
    /// No key was taken: a password for `target`, `wrong` when the one typed was refused. `keys`: one of the user's keys was
    /// offered and refused (without, the user has none the app could offer: what the question says is not the same).
    Password {
        target: String,
        wrong: bool,
        keys: bool,
    },
}

const MARK: &str = "\u{1}sftp:";

fn sanitize_question_field(s: &str) -> String {
    rf_core::history::redact_credentials(s)
        .chars()
        .filter(|c| !c.is_control() && !rf_core::history::is_bidi_control(*c))
        .collect()
}

fn valid_question_field(s: &str) -> bool {
    !s.is_empty()
        && !s
            .chars()
            .any(|c| c.is_control() || rf_core::history::is_bidi_control(c))
}

impl Question {
    pub fn encode(&self) -> String {
        match self {
            Question::UnknownKey {
                target,
                algorithm,
                fingerprint,
            } => format!(
                "{MARK}key\n{}\n{}\n{}",
                sanitize_question_field(target),
                sanitize_question_field(algorithm),
                sanitize_question_field(fingerprint),
            ),
            Question::Password {
                target,
                wrong,
                keys,
            } => format!(
                "{MARK}pw{}{}\n{}",
                u8::from(*wrong),
                u8::from(*keys),
                sanitize_question_field(target),
            ),
        }
    }

    /// The question a listing's error text carries, if it carries one.
    pub fn decode(error: &str) -> Option<Question> {
        let rest = error.strip_prefix(MARK)?;
        let mut lines = rest.split('\n');
        match lines.next()? {
            "key" => {
                let target = lines.next()?;
                let algorithm = lines.next()?;
                let fingerprint = lines.next()?;
                if lines.next().is_some()
                    || !valid_question_field(target)
                    || !valid_question_field(algorithm)
                    || !valid_question_field(fingerprint)
                {
                    return None;
                }
                Some(Question::UnknownKey {
                    target: target.to_string(),
                    algorithm: algorithm.to_string(),
                    fingerprint: fingerprint.to_string(),
                })
            }
            kind @ ("pw00" | "pw01" | "pw10" | "pw11") => {
                let target = lines.next()?;
                if lines.next().is_some() || !valid_question_field(target) {
                    return None;
                }
                Some(Question::Password {
                    target: target.to_string(),
                    wrong: kind.as_bytes()[2] == b'1',
                    keys: kind.as_bytes()[3] == b'1',
                })
            }
            _ => None,
        }
    }
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("rf-sftp")
            .enable_all()
            .build()
            .expect("SFTP runtime")
    })
}

struct Conn {
    // (kept for as long as the session: dropping it closes the connection)
    _handle: client::Handle<Client>,
    sftp: SftpSession,
}

fn pool() -> &'static Mutex<HashMap<String, Arc<Conn>>> {
    static POOL: OnceLock<Mutex<HashMap<String, Arc<Conn>>>> = OnceLock::new();
    POOL.get_or_init(Default::default)
}

/// Passwords typed for one connection each, taken out by it ([`set_password`]).
fn passwords() -> &'static Mutex<HashMap<String, String>> {
    static PW: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    PW.get_or_init(Default::default)
}

/// A server's key the user was asked about: its host and port, as known_hosts names them, and the key.
type Pending = (String, u16, PublicKey);

/// Server keys the user was asked about, kept until they answer ([`trust`]).
fn unknown_keys() -> &'static Mutex<HashMap<String, Pending>> {
    static KEYS: OnceLock<Mutex<HashMap<String, Pending>>> = OnceLock::new();
    KEYS.get_or_init(Default::default)
}

/// The password the user typed for `target`, used by its next connection and then forgotten.
pub fn set_password(target: &str, password: String) {
    passwords()
        .lock()
        .unwrap()
        .insert(target.to_string(), password);
}

/// The user trusts the key `target` showed ([`Question::UnknownKey`]): it is added to known_hosts, as `ssh` does when answered yes.
/// `fingerprint` is the one the user was shown: another connection may have met a different key meanwhile, and only the key the
/// user saw is written.
pub fn trust(target: &str, fingerprint: &str) -> std::io::Result<()> {
    let gone = || std::io::Error::other(crate::tr::tr("the server's key is no longer known"));
    let (host, port, key) = {
        let mut pending = unknown_keys().lock().unwrap();
        if pending
            .get(target)
            .ok_or_else(gone)?
            .2
            .fingerprint(HashAlg::Sha256)
            .to_string()
            != fingerprint
        {
            return Err(gone());
        }
        pending.remove(target).ok_or_else(gone)?
    };
    let kh = known_hosts()?;
    if let Some(parent) = kh.parent() {
        if let Some(pdata) = crate::portable::data_dir()
            && kh.starts_with(pdata.join("cache"))
        {
            crate::portable::ensure_safe_cache_subdir_in(Some(&pdata), "ssh", parent)?;
        } else {
            if let Some(gp) = parent.parent()
                && !gp.as_os_str().is_empty()
                && std::fs::symlink_metadata(gp).is_err()
            {
                std::fs::create_dir_all(gp)?;
            }
            crate::portable::ensure_non_reparse_dir_step(parent)?;
        }
    }
    if matches!(rf_core::sec::is_symlink_or_reparse(&kh), Ok(true))
        || matches!(rf_core::sec::is_symlink_or_reparse(&kh), Err(e) if e.kind() != std::io::ErrorKind::NotFound)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing symlink/reparse point known_hosts file",
        ));
    }
    russh::keys::known_hosts::learn_known_hosts_path(&host, port, &key, kh)
        .map_err(std::io::Error::other)
}

#[cfg(test)]
static TEST_SSH_DIR_OVERRIDE: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

#[cfg(test)]
fn set_test_ssh_dir(dir: Option<PathBuf>) {
    *TEST_SSH_DIR_OVERRIDE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap() = dir;
}

fn ssh_dir() -> std::io::Result<PathBuf> {
    #[cfg(test)]
    if let Some(dir) = TEST_SSH_DIR_OVERRIDE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap()
        .clone()
    {
        return Ok(dir);
    }
    std::env::home_dir()
        .map(|h| h.join(".ssh"))
        .ok_or_else(|| std::io::Error::other("no home folder"))
}

fn known_hosts() -> std::io::Result<PathBuf> {
    #[cfg(test)]
    if let Some(dir) = TEST_SSH_DIR_OVERRIDE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap()
        .clone()
    {
        return Ok(dir.join("known_hosts"));
    }
    // Portable Mode privacy: never write host-key entries into host `~/.ssh/known_hosts`.
    if let Some(portable_data) = crate::portable::data_dir() {
        return Ok(portable_data.join("cache").join("ssh").join("known_hosts"));
    }
    Ok(ssh_dir()?.join("known_hosts"))
}

/// What the server's key turned out to be, read after a connection that stopped.
#[derive(Default)]
enum KeyCheck {
    #[default]
    NotYet,
    Known,
    Unknown(PublicKey),
    Changed,
    Unreadable(String),
}

struct Client {
    host: String,
    port: u16,
    seen: Arc<Mutex<KeyCheck>>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = key.public_key();
        let check = match known_hosts() {
            Ok(path) => match russh::keys::known_hosts::check_known_hosts_path(
                &self.host, self.port, &key, &path,
            ) {
                Ok(true) => KeyCheck::Known,
                // a key of another type than the one on record: russh calls that no match, but the host is known, and someone
                // in the way would offer just that; it is refused like a changed key, not asked about
                Ok(false)
                    if russh::keys::known_hosts::known_host_keys_path(
                        &self.host, self.port, &path,
                    )
                    .is_ok_and(|k| !k.is_empty()) =>
                {
                    KeyCheck::Changed
                }
                Ok(false) => KeyCheck::Unknown(key),
                Err(russh::keys::Error::KeyChanged { .. }) => KeyCheck::Changed,
                Err(e) => KeyCheck::Unreadable(e.to_string()),
            },
            Err(e) => KeyCheck::Unreadable(e.to_string()),
        };
        let ok = matches!(check, KeyCheck::Known);
        *self.seen.lock().unwrap() = check;
        Ok(ok)
    }
}

fn fail(text: impl Into<String>) -> std::io::Error {
    let msg = text.into();
    // Always pass error text through the canonical redactor & control/bidi sanitizer so
    // embedded URLs, bare credentials, CRLF, BiDi overrides, and spoofed `\u{1}sftp:` markers
    // can never reach logs or UI handlers.
    std::io::Error::other(crate::remote::redact_remote_url(&msg))
}

fn asked(q: Question) -> std::io::Error {
    // `Question::encode` emits the intentional `\u{1}sftp:` wire marker with sanitized fields;
    // bypass `fail()` so only trusted in-process prompts can emit `MARK`.
    std::io::Error::other(q.encode())
}

async fn connect(u: &SftpUrl) -> std::io::Result<Conn> {
    let target = u.target();
    let seen = Arc::new(Mutex::new(KeyCheck::NotYet));
    let config = Arc::new(client::Config {
        inactivity_timeout: None,
        ..Default::default()
    });
    let handler = Client {
        host: u.host.clone(),
        port: u.port,
        seen: seen.clone(),
    };
    let connected = client::connect(config, (u.host.as_str(), u.port), handler).await;
    let check = std::mem::take(&mut *seen.lock().unwrap());
    let mut handle = match (connected, check) {
        (Ok(h), KeyCheck::Known) => h,
        (_, KeyCheck::Unknown(key)) => {
            let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
            let algorithm = key.algorithm().to_string();
            unknown_keys()
                .lock()
                .unwrap()
                .insert(target.clone(), (u.host.clone(), u.port, key));
            return Err(asked(Question::UnknownKey {
                target,
                algorithm,
                fingerprint,
            }));
        }
        (_, KeyCheck::Changed) => {
            return Err(fail(
                crate::tr::tr(
                    "The key of {host} differs from the one in known_hosts; not connected",
                )
                .replace("{host}", &u.host),
            ));
        }
        (_, KeyCheck::Unreadable(e)) => return Err(fail(format!("known_hosts: {e}"))),
        (Err(e), _) => return Err(fail(format!("{}: {e}", crate::tr::tr("SFTP connection")))),
        (Ok(_), KeyCheck::NotYet) => return Err(fail(crate::tr::tr("SFTP connection"))),
    };
    let user = u.user_name();
    struct ClearPendingPassword(String);
    impl Drop for ClearPendingPassword {
        fn drop(&mut self) {
            passwords().lock().unwrap().remove(&self.0);
        }
    }
    // Always scrub any queued password for `target` once authentication runs (including when SSH
    // keys succeed or the server rejects password auth), so credentials never linger in memory.
    let _clear_pw = ClearPendingPassword(target.clone());
    let signed = sign_in(&mut handle, &user).await;
    if !signed.done {
        // A server that does not take a password (one that takes only keys) is not asked for one that cannot work: it says so
        // (a server with only keys allowed asked for a password, PR 1490)
        if !signed.password {
            let msg = if signed.keys {
                "{host} accepts only SSH keys, and none of yours was accepted"
            } else {
                "{host} accepts only SSH keys, and none was found in the SSH agent or in .ssh"
            };
            return Err(fail(crate::tr::tr(msg).replace("{host}", &u.host)));
        }
        // the password is taken out here: a refused one is not tried again
        let typed = passwords().lock().unwrap().remove(&target);
        match typed {
            Some(pw) => {
                let ok = handle
                    .authenticate_password(user.as_str(), pw)
                    .await
                    .map_err(|e| fail(e.to_string()))?
                    .success();
                if !ok {
                    return Err(asked(Question::Password {
                        target,
                        wrong: true,
                        keys: signed.keys,
                    }));
                }
            }
            None => {
                return Err(asked(Question::Password {
                    target,
                    wrong: false,
                    keys: signed.keys,
                }));
            }
        }
    }
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|e| fail(e.to_string()))?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| fail(e.to_string()))?;
    let sftp = SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| fail(e.to_string()))?;
    sftp.set_timeout(ASK_FOR_SECS);
    Ok(Conn {
        _handle: handle,
        sftp,
    })
}

/// How signing in with keys went: `done` when one was taken; else `keys` when one was offered at all, and `password` when the
/// server still lists a password among the ways in.
struct SignedIn {
    done: bool,
    keys: bool,
    password: bool,
}

impl SignedIn {
    /// Takes in one answer of the server: signed in, or the ways in it still allows.
    fn take(&mut self, r: AuthResult) {
        match r {
            AuthResult::Success => self.done = true,
            AuthResult::Failure {
                remaining_methods, ..
            } => self.password = remaining_methods.contains(&MethodKind::Password),
        }
    }
}

/// Signs in with a key: the agent's, then the files' without a passphrase.
async fn sign_in(handle: &mut client::Handle<Client>, user: &str) -> SignedIn {
    // (a password is assumed allowed until the server says otherwise: one that never answers with its list is still asked)
    let mut s = SignedIn {
        done: false,
        keys: false,
        password: true,
    };
    // "none" first: its refusal is the list of the ways in the server takes
    if let Ok(r) = handle.authenticate_none(user).await {
        s.take(r);
        if s.done {
            return s;
        }
    }
    let rsa_hash = handle
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten();
    #[cfg(windows)]
    let agent = russh::keys::agent::client::AgentClient::connect_named_pipe(AGENT_PIPE).await;
    #[cfg(not(windows))]
    let agent = russh::keys::agent::client::AgentClient::connect_env().await;
    if let Ok(mut agent) = agent
        && let Ok(ids) = agent.request_identities().await
    {
        for id in ids {
            let russh::keys::agent::AgentIdentity::PublicKey { key, .. } = id else {
                continue;
            };
            s.keys = true;
            if let Ok(r) = handle
                .authenticate_publickey_with(user, key, rsa_hash, &mut agent)
                .await
            {
                s.take(r);
                if s.done {
                    return s;
                }
            }
        }
    }
    let Ok(dir) = ssh_dir() else { return s };
    for name in KEY_FILES {
        // (a key with a passphrase is left to the agent, which asks for it itself)
        let Ok(key) = russh::keys::load_secret_key(dir.join(name), None) else {
            continue;
        };
        s.keys = true;
        if let Ok(r) = handle
            .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash))
            .await
        {
            s.take(r);
            if s.done {
                return s;
            }
        }
    }
    s
}

/// The kept connection to `u`'s server, or a new one.
async fn conn(u: &SftpUrl) -> std::io::Result<Arc<Conn>> {
    let target = u.target();
    if let Some(c) = pool().lock().unwrap().get(&target).cloned() {
        return Ok(c);
    }
    let c = Arc::new(
        tokio::time::timeout(CONNECT_FOR, connect(u))
            .await
            .map_err(|_| fail(crate::tr::tr("zaman aşımı")))??,
    );
    pool().lock().unwrap().insert(target, c.clone());
    Ok(c)
}

/// What a server's refusal says, once: OpenSSH sends the status's own name as its message, which russh-sftp prints after the
/// name ("Permission denied: Permission denied", PR 1490).
fn says(e: &russh_sftp::client::error::Error) -> String {
    match e {
        russh_sftp::client::error::Error::Status(st) => {
            let code = st.status_code.to_string();
            let msg = st.error_message.trim();
            if msg.is_empty() || msg.eq_ignore_ascii_case(&code) {
                code
            } else {
                format!("{code}: {msg}")
            }
        }
        e => e.to_string(),
    }
}

/// `/~` and `/~/…` on the server's home folder.
async fn real_path(sftp: &SftpSession, path: &str) -> std::io::Result<String> {
    if !path.starts_with('/')
        || path
            .chars()
            .any(|c| c.is_control() || rf_core::history::is_bidi_control(c))
        || path.split('/').any(|seg| seg == "." || seg == "..")
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            crate::tr::tr("invalid SFTP address"),
        ));
    }
    let Some(rest) = path
        .strip_prefix("/~")
        .filter(|r| r.is_empty() || r.starts_with('/'))
    else {
        return Ok(path.to_string());
    };
    let home = sftp.canonicalize(".").await.map_err(|e| fail(says(&e)))?;
    if !home.starts_with('/')
        || home
            .chars()
            .any(|c| c.is_control() || rf_core::history::is_bidi_control(c))
        || home.split('/').any(|seg| seg == "." || seg == "..")
    {
        return Err(fail("invalid remote home path"));
    }
    let base = home.trim_end_matches('/');
    if base.is_empty() && rest.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("{base}{rest}"))
    }
}

async fn list_on(sftp: &SftpSession, path: &str) -> std::io::Result<Vec<Entry>> {
    let dir = real_path(sftp, path).await?;
    let read = sftp
        .read_dir(dir.as_str())
        .await
        .map_err(|e| fail(format!("{dir}: {}", says(&e))))?;
    let mut out = Vec::new();
    for e in read {
        let name = e.file_name();
        if !safe_name(&name) {
            continue;
        }
        let mut meta = e.metadata();
        if e.file_type().is_symlink() {
            // a link is listed as what it points to, a folder one opened like a folder; a broken one stays a file
            if let Ok(m) = sftp.metadata(join(&dir, &name)).await {
                meta = m;
            }
        }
        out.push(entry(
            &name,
            meta.is_dir(),
            meta.size.unwrap_or(0),
            meta.mtime,
        ));
    }
    Ok(out)
}

/// Whether a server's name can stand for one item of the folder. The app makes an item's location by joining its name to the
/// folder's, and on Windows a name holding `\`, `/` or a drive (`C:\Windows`) would not stay under the `sftp://` folder: it could
/// make a local path the read-only guards let through. A server may send any bytes, so such names are left out of the listing.
pub(crate) fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.chars().any(|c| {
            c.is_control()
                || rf_core::history::is_bidi_override_or_isolate(c)
                || matches!(c, '/' | '\\' | ':')
        })
}

/// Cross-platform check of whether `name` is a safe Windows filename (rejecting traversal,
/// control/BiDi-override chars, illegal Windows chars, trailing dots/spaces, and DOS device names
/// including `CONIN$`/`CONOUT$` and superscript `COM¹`/`LPT³`).
pub fn windows_name_ok(name: &str) -> bool {
    const DEVICES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    // Use char iteration (NOT byte len == 4!) because superscripts `¹`, `²`, `³` are 2-byte UTF-8.
    let numbered = (stem.starts_with("COM") || stem.starts_with("LPT")) && {
        let mut rest = stem[3..].chars();
        matches!(
            (rest.next(), rest.next()),
            (Some(c), None) if c.is_ascii_digit() || matches!(c, '¹' | '²' | '³')
        )
    };
    safe_name(name)
        && !name.ends_with(['.', ' '])
        && !name
            .chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        && !DEVICES.contains(&stem.as_str())
        && !numbered
}

/// An entry as the folder view shows it; names starting with a dot are hidden, as Unix keeps them.
/// Whether a server's name can be a file's name on this PC as it is. Windows takes `CON`, `NUL`, `COM1`… (with any extension) for
/// devices, and drops a name's trailing dots and spaces, so `a.` would be written over `a`; such items are left out of a download.
/// Linux takes every name that stays inside the folder.
#[cfg(not(windows))]
pub fn local_name_ok(name: &str) -> bool {
    safe_name(name)
}

#[cfg(windows)]
pub fn local_name_ok(name: &str) -> bool {
    windows_name_ok(name)
}

fn entry(name: &str, dir: bool, size: u64, mtime: Option<u32>) -> Entry {
    const HIDDEN: u32 = 0x2;
    const DIRECTORY: u32 = 0x10;
    let attrs = if dir { DIRECTORY } else { 0 } | if name.starts_with('.') { HIDDEN } else { 0 };
    let modified = mtime.map_or(0, |t| i64::from(t) * 1000);
    Entry::new(
        name,
        if dir { EntryKind::Dir } else { EntryKind::File },
        if dir { 0 } else { size },
        modified,
        0,
        attrs,
    )
}

/// `name` inside the remote directory `dir` (a path on the server).
fn join(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Lists a remote directory. An error may carry a [`Question`] for the user.
pub fn list(url: &str) -> std::io::Result<Vec<Entry>> {
    let u = SftpUrl::parse(url).ok_or_else(|| fail(crate::tr::tr("invalid SFTP address")))?;
    runtime().block_on(async {
        let c = conn(&u).await?;
        match list_on(&c.sftp, &u.path).await {
            Ok(v) => Ok(v),
            Err(e) => {
                // a connection the server closed meanwhile is opened again once; a folder that cannot be read fails as it is
                if c._handle.is_closed() {
                    pool().lock().unwrap().remove(&u.target());
                    let c = conn(&u).await?;
                    return list_on(&c.sftp, &u.path).await;
                }
                Err(e)
            }
        }
    })
}

/// Runs `work` on `url`'s server with the server's path of `url` (`/~` resolved). A connection the server already closed is opened
/// again first; nothing that changes the server is tried twice, since a connection lost halfway may have done its part.
fn on_server<T>(
    url: &str,
    work: impl AsyncFn(&SftpSession, String) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let u = SftpUrl::parse(url).ok_or_else(|| fail(crate::tr::tr("invalid SFTP address")))?;
    runtime().block_on(async {
        let mut c = conn(&u).await?;
        if c._handle.is_closed() {
            pool().lock().unwrap().remove(&u.target());
            c = conn(&u).await?;
        }
        let path = real_path(&c.sftp, &u.path).await?;
        work(&c.sftp, path).await
    })
}

fn sftp_error(what: &'static str, path: &str, e: impl std::fmt::Display) -> std::io::Error {
    // (a server's refusal named twice, "Permission denied: Permission denied", is said once, as in `says`)
    let e = e.to_string();
    let e = match e.split_once(": ") {
        Some((name, msg)) if name.eq_ignore_ascii_case(msg.trim()) => name.to_string(),
        _ => e,
    };
    fail(format!("{}: {path}: {e}", crate::tr::tr(what)))
}

/// Deletes `url`: a file, or a folder with all it holds. A link is deleted itself, never what it points to, and only what the
/// listing said is a folder is emptied.
pub fn delete(url: &str, is_dir: bool) -> std::io::Result<()> {
    let u = SftpUrl::parse(url).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            crate::tr::tr("invalid SFTP address"),
        )
    })?;
    if u.path == "/" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to delete SFTP root '/'",
        ));
    }
    on_server(url, async |sftp, path| {
        if path == "/" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to delete SFTP root '/'",
            ));
        }
        delete_on(sftp, path, is_dir, 0).await
    })
}

async fn delete_on(
    sftp: &SftpSession,
    path: String,
    is_dir: bool,
    depth: u32,
) -> std::io::Result<()> {
    // The listing shows a link to a folder as the folder (it opens like one), so what the server says of the path itself decides:
    // a link is removed as a link, and only a real folder is emptied; emptying through a link would delete what it points to.
    let own = sftp
        .symlink_metadata(path.as_str())
        .await
        .map_err(|e| sftp_error("SFTP delete", &path, e))?;
    if !is_dir || own.is_symlink() || !own.is_dir() {
        return sftp
            .remove_file(path.as_str())
            .await
            .map_err(|e| sftp_error("SFTP delete", &path, e));
    }
    if depth > 64 {
        return Err(sftp_error("SFTP delete", &path, "folders too deep"));
    }
    let read = sftp
        .read_dir(path.as_str())
        .await
        .map_err(|e| sftp_error("SFTP delete", &path, e))?;
    for e in read {
        let name = e.file_name();
        // (a name that would not stay inside this folder is not followed; each item is asked about again before it goes, above)
        if !safe_name(&name) {
            continue;
        }
        let dir = e.file_type().is_dir();
        Box::pin(delete_on(sftp, join(&path, &name), dir, depth + 1)).await?;
    }
    sftp.remove_dir(path.as_str())
        .await
        .map_err(|e| sftp_error("SFTP delete", &path, e))
}

/// Renames `url` to `new_name` in the same folder.
pub fn rename(url: &str, new_name: &str) -> std::io::Result<()> {
    if !safe_name(new_name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            crate::tr::tr("invalid name"),
        ));
    }
    let u = SftpUrl::parse(url).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            crate::tr::tr("invalid SFTP address"),
        )
    })?;
    if u.path == "/" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot rename SFTP root '/'",
        ));
    }
    on_server(url, async |sftp, path| {
        if path == "/" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cannot rename SFTP root '/'",
            ));
        }
        let parent = path
            .rsplit_once('/')
            .map_or("/", |(p, _)| if p.is_empty() { "/" } else { p })
            .to_string();
        sftp.rename(path.as_str(), join(&parent, new_name))
            .await
            .map_err(|e| sftp_error("SFTP rename", &path, e))
    })
}

/// Whether `a` and `b` are on the same server, as the same user: a move between them can be done on the server.
pub fn same_server(a: &str, b: &str) -> bool {
    matches!((SftpUrl::parse(a), SftpUrl::parse(b)), (Some(a), Some(b)) if a.target() == b.target())
}

/// Moves the items `urls` into the folder `dir_url` on the same server, each by a rename on the server: nothing goes down to the
/// PC and back up (a move cut and pasted within a server was downloaded, uploaded and deleted, PR 1490 / issue 1379). Uses
/// `posix-rename@openssh.com` when the server lists it, the plain rename otherwise. A name already in the folder is never
/// replaced (posix-rename would replace it): that item is left where it was and reported, the others still move. A folder is
/// not moved into itself.
pub fn move_into(urls: &[String], dir_url: &str) -> std::io::Result<()> {
    let target = SftpUrl::parse(dir_url)
        .ok_or_else(|| fail(crate::tr::tr("invalid SFTP address")))?
        .target();
    let mut from = Vec::new();
    for url in urls {
        let u = SftpUrl::parse(url)
            .filter(|u| u.target() == target)
            .ok_or_else(|| fail(crate::tr::tr("invalid SFTP address")))?;
        from.push(u.path);
    }
    on_server(dir_url, async |sftp, dir| {
        let mut first_error = None;
        for path in &from {
            let path = real_path(sftp, path).await?;
            let name = path.rsplit('/').next().unwrap_or_default();
            if !safe_name(name) {
                continue;
            }
            let to = join(&dir, name);
            if to == path {
                continue;
            }
            let moved = async {
                if dir == path || dir.starts_with(&format!("{path}/")) {
                    return Err(sftp_error(
                        "SFTP move",
                        &path,
                        crate::tr::tr("a folder cannot go into itself"),
                    ));
                }
                match sftp.symlink_metadata(to.as_str()).await {
                    Ok(_) => {
                        return Err(sftp_error(
                            "SFTP move",
                            &to,
                            crate::tr::tr("already exists"),
                        ));
                    }
                    Err(russh_sftp::client::error::Error::Status(s))
                        if s.status_code == russh_sftp::protocol::StatusCode::NoSuchFile => {}
                    Err(e) => return Err(sftp_error("SFTP move", &to, e)),
                }
                // Use non-clobbering SFTP v3 `SSH_FXP_RENAME` instead of `posix-rename` so a
                // concurrent file created at `to` after the metadata check can never be replaced.
                sftp.rename(path.as_str(), to.as_str())
                    .await
                    .map_err(|e| sftp_error("SFTP move", &path, e))?;
                Ok(())
            };
            if let Err(e) = moved.await {
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    })
}

/// Makes the folder `name` inside `dir_url`.
pub fn make_dir(dir_url: &str, name: &str) -> std::io::Result<()> {
    if !safe_name(name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            crate::tr::tr("invalid name"),
        ));
    }
    on_server(dir_url, async |sftp, path| {
        let made = join(&path, name);
        sftp.create_dir(made.as_str())
            .await
            .map_err(|e| sftp_error("SFTP new folder", &made, e))
    })
}

/// Makes the empty file `name` inside `dir_url`, only if nothing of that name is there: New > Text document picks its name from the
/// listing on screen, which may be older than the server (#1716: a file made there since was emptied). `AlreadyExists` when the
/// name is taken.
pub fn new_file(dir_url: &str, name: &str) -> std::io::Result<()> {
    use russh_sftp::protocol::OpenFlags;
    if !safe_name(name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            crate::tr::tr("invalid name"),
        ));
    }
    on_server(dir_url, async |sftp, path| {
        let made = join(&path, name);
        match sftp
            .open_with_flags(
                made.as_str(),
                OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
            )
            .await
        {
            Ok(_) => Ok(()),
            // (SFTP 3 has no code of its own for "exists": a refused create of a name that is there is taken as that)
            Err(_) if sftp.symlink_metadata(made.as_str()).await.is_ok() => {
                Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    sftp_error("SFTP new file", &made, "already exists").to_string(),
                ))
            }
            Err(e) => Err(sftp_error("SFTP new file", &made, e)),
        }
    })
}

fn reject_non_regular_dest(dest: &Path) -> std::io::Result<()> {
    match rf_core::sec::is_symlink_or_reparse(dest) {
        Ok(true) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to overwrite symlink or reparse point",
        )),
        Ok(false) => {
            let meta = std::fs::symlink_metadata(dest)?;
            if !meta.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to overwrite non-regular file",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Downloads the file `url` to `dest`, refusing symlink/reparse/non-regular targets and staging
/// through a unique `create_new` sibling file so mid-stream failures never leak partial files or
/// clobber an existing copy.
pub fn download(url: &str, dest: &Path) -> std::io::Result<()> {
    reject_non_regular_dest(dest)?;
    on_server(url, async |sftp, path| {
        fetch(sftp, path, false, dest, 0, true, &mut Vec::new()).await
    })
}

/// Downloads `url` into the local folder `dest_dir` under its own name: a file, or a folder with all it holds. Returns what was made.
pub fn download_into(url: &str, is_dir: bool, dest_dir: &Path) -> std::io::Result<PathBuf> {
    download_checked(url, is_dir, dest_dir).map(|f| f.path)
}

/// What [`download_checked`] made, and the server paths inside it that did not come down (#1716).
pub struct Fetched {
    pub path: PathBuf,
    pub left_out: Vec<String>,
}

/// [`download_into`], saying which items inside a folder were left out: a name Windows cannot use as it is, a second name that
/// differs from one already written only in case (Windows takes them for one file, so the second would be written over the
/// first), and a link to a folder. A cut deletes on the server only what came down whole. An item whose own name cannot be used,
/// or that would land on an item already in `dest_dir`, is an error: it is not written under another name.
pub fn download_checked(url: &str, is_dir: bool, dest_dir: &Path) -> std::io::Result<Fetched> {
    let parsed = SftpUrl::parse(url).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            crate::tr::tr("invalid SFTP address"),
        )
    })?;
    let name = parsed
        .path
        .rsplit('/')
        .next()
        .map(str::to_string)
        .unwrap_or_default();
    if !local_name_ok(&name) {
        let safe_display = crate::remote::redact_remote_url(&name);
        let msg = if cfg!(windows) {
            "{name}: this name cannot be used on Windows"
        } else {
            "invalid name"
        };
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            crate::tr::tr(msg).replace("{name}", &safe_display),
        ));
    }
    let local = dest_dir.join(&name);
    if local.symlink_metadata().is_ok() {
        let safe_display = crate::remote::redact_remote_url(&name);
        let msg = if cfg!(windows) {
            "{name}: an item of this name is already copied (Windows does not tell names apart by case)"
        } else {
            "already exists"
        };
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            crate::tr::tr(msg).replace("{name}", &safe_display),
        ));
    }
    let left_out = on_server(url, async |sftp, path| {
        let mut left_out = Vec::new();
        fetch(sftp, path, is_dir, &local, 0, false, &mut left_out)
            .await
            .map(|()| left_out)
    })?;
    Ok(Fetched {
        path: local,
        left_out,
    })
}

/// Cross-platform helper for [`comes_down`], allowing both Windows and POSIX collision rules to
/// be verified on any host OS.
fn comes_down_with_policy(
    name: &str,
    taken: &mut std::collections::HashSet<String>,
    windows_rules: bool,
) -> bool {
    let ok = if windows_rules {
        windows_name_ok(name)
    } else {
        safe_name(name)
    };
    ok && taken.insert(if windows_rules {
        name.to_lowercase()
    } else {
        name.to_string()
    })
}

/// Whether the item `name` of a server's folder is written into the local copy: a name Windows can use as it is, and not one that
/// differs only in case from a name already written there (`taken`, which it joins).
fn comes_down(name: &str, taken: &mut std::collections::HashSet<String>) -> bool {
    // (Linux tells names apart by case: `File.txt` and `file.txt` are two files there)
    comes_down_with_policy(name, taken, cfg!(windows))
}

async fn fetch(
    sftp: &SftpSession,
    path: String,
    is_dir: bool,
    local: &Path,
    depth: u32,
    allow_overwrite_root: bool,
    left_out: &mut Vec<String>,
) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;
    if !is_dir {
        let allow_replace = allow_overwrite_root && depth == 0;
        if allow_replace {
            reject_non_regular_dest(local)?;
        } else if local.symlink_metadata().is_ok() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{}: already exists", local.display()),
            ));
        }
        let mut from = sftp
            .open(path.as_str())
            .await
            .map_err(|e| sftp_error("SFTP download", &path, e))?;
        // Always stage into a unique CSPRNG `create_new` sibling file so partial downloads never
        // corrupt or expose half-written targets, and publish atomically on completion (`rename`
        // after re-verifying non-symlink/regular target when `allow_replace`, or `rename_no_replace`
        // for `download_checked` and nested tree entries).
        let parent = local
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if depth == 0 {
            std::fs::create_dir_all(parent)?;
        }
        let (mut to, write_target) = rf_core::sec::create_unique_temp_file(parent, ".rf-sftp-dl")?;
        let mut buf = vec![0u8; 256 * 1024];
        let copy_res: std::io::Result<()> = async {
            loop {
                let n = from
                    .read(&mut buf)
                    .await
                    .map_err(|e| sftp_error("SFTP download", &path, e))?;
                if n == 0 {
                    std::io::Write::flush(&mut to)?;
                    to.sync_all()?;
                    return Ok(());
                }
                std::io::Write::write_all(&mut to, &buf[..n])?;
            }
        }
        .await;
        drop(to);
        if let Err(e) = copy_res {
            let _ = std::fs::remove_file(&write_target);
            return Err(e);
        }
        let pub_res = if allow_replace {
            reject_non_regular_dest(local).and_then(|()| std::fs::rename(&write_target, local))
        } else {
            crate::fileops::rename_no_replace(&write_target, local)
        };
        if let Err(e) = pub_res {
            let _ = std::fs::remove_file(&write_target);
            return Err(e);
        }
        let _ = rf_core::sec::sync_parent_dir(local);
        return Ok(());
    }
    if depth > 64 {
        return Err(sftp_error("SFTP download", &path, "folders too deep"));
    }
    if depth == 0 && !allow_overwrite_root {
        if let Some(parent) = local.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::create_dir(local)?;
    } else if depth > 0 {
        // Atomic non-following dir creation inside downloaded trees prevents pre-planted symlink escape.
        std::fs::create_dir(local)?;
    } else {
        std::fs::create_dir_all(local)?;
    }
    let read = sftp
        .read_dir(path.as_str())
        .await
        .map_err(|e| sftp_error("SFTP download", &path, e))?;
    // (the names written in this folder, as Windows compares them)
    let mut taken = std::collections::HashSet::new();
    for e in read {
        let name = e.file_name();
        let inner = join(&path, &name);
        // (only names that stay inside `local` and mean the same file on this PC)
        if !comes_down(&name, &mut taken) {
            left_out.push(inner);
            continue;
        }
        let dir = if e.file_type().is_symlink() {
            // Inside a folder a link to a file is fetched as the file, and a link to a folder is not followed: links that point at
            // each other would make the copy grow without end, whatever the depth limit. The folder the user chose is fetched even
            // when it is a link.
            match sftp.metadata(inner.as_str()).await {
                Ok(m) if m.is_dir() => {
                    left_out.push(inner);
                    continue;
                }
                Ok(_) => false,
                Err(_) => {
                    left_out.push(inner);
                    continue;
                }
            }
        } else {
            e.file_type().is_dir()
        };
        Box::pin(fetch(
            sftp,
            inner,
            dir,
            &local.join(&name),
            depth + 1,
            false,
            left_out,
        ))
        .await?;
    }
    Ok(())
}

/// Uploads the local file `local` into the remote folder `dir_url`, over a file of that name already there.
pub fn upload(local: &Path, dir_url: &str) -> std::io::Result<()> {
    let name = local_name(local)?;
    on_server(dir_url, async |sftp, path| {
        put(sftp, local, join(&path, &name)).await
    })
}

/// Checks whether a remote entry exists at `url`.
pub fn exists(url: &str) -> std::io::Result<bool> {
    on_server(url, async |sftp, path| {
        match sftp.symlink_metadata(path.as_str()).await {
            Ok(_) => Ok(true),
            Err(russh_sftp::client::error::Error::Status(s))
                if s.status_code == russh_sftp::protocol::StatusCode::NoSuchFile =>
            {
                Ok(false)
            }
            Err(e) => Err(sftp_error("SFTP stat", &path, e)),
        }
    })
}

/// Checks whether a remote directory specifically exists at `url`.
pub fn dir_exists(url: &str) -> std::io::Result<bool> {
    on_server(url, async |sftp, path| {
        match sftp.symlink_metadata(path.as_str()).await {
            Ok(meta) => Ok(meta.is_dir()),
            Err(russh_sftp::client::error::Error::Status(s))
                if s.status_code == russh_sftp::protocol::StatusCode::NoSuchFile =>
            {
                Ok(false)
            }
            Err(e) => Err(sftp_error("SFTP stat", &path, e)),
        }
    })
}

/// Uploads an already-open local file handle to `remote_file_url` using genuine exclusive
/// staging (`OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE`, NEVER `TRUNCATE`)
/// and non-clobbering SFTP v3 `SSH_FXP_RENAME` publication. Cleans up the staging file on any
/// error, cancellation, local mutation, or target race, reporting cleanup errors honestly (A04).
pub fn upload_file_handle_hashed_with_cancel(
    file: &mut std::fs::File,
    remote_file_url: &str,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> std::io::Result<([u8; 32], u64)> {
    use russh_sftp::protocol::OpenFlags;
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use tokio::io::AsyncWriteExt;

    let pre = crate::remote::local_handle_stamp(file)?;
    let f_ro: &std::fs::File = file;
    on_server(remote_file_url, async |sftp, path| {
        use std::io::Seek;
        if path == "/" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cannot upload a file onto SFTP root '/'",
            ));
        }
        let (parent, leaf) = match path.rsplit_once('/') {
            Some(("", n)) => ("/", n),
            Some((p, n)) => (p, n),
            None => ("/", path.as_str()),
        };
        if !safe_name(leaf) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                crate::tr::tr("invalid name"),
            ));
        }
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nonce = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let stage = join(
            parent,
            &format!(
                ".{leaf}.rfstage-{}-{ts:x}-{nonce:x}.part",
                std::process::id()
            ),
        );

        let mut reader = f_ro;
        reader.seek(std::io::SeekFrom::Start(0))?;
        let mut to = sftp
            .open_with_flags(
                stage.as_str(),
                OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
            )
            .await
            .map_err(|e| sftp_error("SFTP exclusive stage", &stage, e))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut total = 0u64;
        let stream_res = async {
            loop {
                if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "SFTP upload cancelled",
                    ));
                }
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
                to.write_all(&buf[..n])
                    .await
                    .map_err(|e| sftp_error("SFTP upload", &stage, e))?;
            }
            to.shutdown()
                .await
                .map_err(|e| sftp_error("SFTP upload", &stage, e))?;
            Ok(())
        }
        .await;
        drop(to);

        let cleanup_err = async |primary: std::io::Error| -> std::io::Error {
            match sftp.remove_file(stage.as_str()).await {
                Ok(()) => primary,
                Err(ce) => std::io::Error::new(
                    primary.kind(),
                    crate::remote::redact_remote_url(&format!(
                        "{primary} (additionally failed cleaning remote stage '{stage}': {ce})"
                    )),
                ),
            }
        };

        if let Err(e) = stream_res {
            return Err(cleanup_err(e).await);
        }
        let post = match crate::remote::local_handle_stamp(f_ro) {
            Ok(p) => p,
            Err(e) => return Err(cleanup_err(e).await),
        };
        if post != pre || total != pre.byte_len {
            return Err(cleanup_err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "local source file changed during SFTP upload",
            ))
            .await);
        }
        // Standard SFTP v3 SSH_FXP_RENAME: atomic and strictly non-clobbering by protocol spec.
        if let Err(e) = sftp.rename(stage.as_str(), path.as_str()).await {
            let publish_err = if sftp.symlink_metadata(path.as_str()).await.is_ok() {
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    sftp_error("SFTP publish", &path, "already exists").to_string(),
                )
            } else {
                sftp_error("SFTP publish", &path, e)
            };
            return Err(cleanup_err(publish_err).await);
        }
        Ok((hasher.finalize().into(), total))
    })
}

/// Uploads an already-open local file handle directly to `remote_file_url` with exclusive staging.
pub fn upload_file_handle_hashed(
    file: &mut std::fs::File,
    remote_file_url: &str,
) -> std::io::Result<([u8; 32], u64)> {
    upload_file_handle_hashed_with_cancel(file, remote_file_url, None)
}

/// Streams a remote SFTP file back to compute its SHA-256 digest (only when its size is at most
/// `max_bytes`). Returns `Ok(None)` when size exceeds `max_bytes`.
pub fn remote_file_sha256(url: &str, max_bytes: u64) -> std::io::Result<Option<[u8; 32]>> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;
    on_server(url, async |sftp, path| {
        // Use lstat (`symlink_metadata`) so a remote symlink swap cannot redirect verification.
        let meta = sftp
            .symlink_metadata(path.as_str())
            .await
            .map_err(|e| sftp_error("SFTP stat", &path, e))?;
        if meta.is_symlink() || meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                sftp_error("SFTP verify", &path, "target is not a regular file").to_string(),
            ));
        }
        if let Some(sz) = meta.size
            && sz > max_bytes
        {
            return Ok(None);
        }
        let mut from = sftp
            .open(path.as_str())
            .await
            .map_err(|e| sftp_error("SFTP verify", &path, e))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = from
                .read(&mut buf)
                .await
                .map_err(|e| sftp_error("SFTP verify", &path, e))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > max_bytes {
                if meta.size.is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "remote file grew past verification limit",
                    ));
                }
                return Ok(None);
            }
            hasher.update(&buf[..n]);
        }
        if let Some(expected) = meta.size
            && total != expected
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "remote file size changed during SHA-256 verification",
            ));
        }
        Ok(Some(hasher.finalize().into()))
    })
}

/// Uploads the local file or folder `local` into the remote folder `dir_url` (a folder with all it holds; one that is already
/// there is written into).
pub fn upload_tree(local: &Path, dir_url: &str) -> std::io::Result<()> {
    let name = local_name(local)?;
    on_server(dir_url, async |sftp, path| {
        put_tree(sftp, local, join(&path, &name), 0).await
    })
}

fn local_name(local: &Path) -> std::io::Result<String> {
    let name = local
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                crate::tr::tr("dosya adı yok"),
            )
        })?;
    if !safe_name(&name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            crate::tr::tr("invalid name"),
        ));
    }
    Ok(name)
}

fn is_local_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

async fn put_tree(
    sftp: &SftpSession,
    local: &Path,
    remote: String,
    depth: u32,
) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(local)?;
    if is_local_reparse_or_symlink(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to upload symlink or reparse point '{}'",
                local.display()
            ),
        ));
    }
    if !meta.is_dir() {
        return put(sftp, local, remote).await;
    }
    if depth > 64 {
        return Err(sftp_error("SFTP upload", &remote, "folders too deep"));
    }
    if let Err(e) = sftp.create_dir(remote.as_str()).await {
        // (already there: written into; anything else shows when its files fail)
        log::debug!("sftp mkdir {remote}: {e}");
    }
    for e in std::fs::read_dir(local)? {
        let p = e?.path();
        let name = local_name(&p)?;
        Box::pin(put_tree(sftp, &p, join(&remote, &name), depth + 1)).await?;
    }
    Ok(())
}

async fn put(sftp: &SftpSession, local: &Path, remote: String) -> std::io::Result<()> {
    use russh_sftp::protocol::OpenFlags;
    use tokio::io::AsyncWriteExt;
    if remote == "/" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot upload a file onto SFTP root '/'",
        ));
    }
    let lmeta = std::fs::symlink_metadata(local)?;
    if is_local_reparse_or_symlink(&lmeta) || !lmeta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to upload symlink or non-regular file '{}'",
                local.display()
            ),
        ));
    }
    let (parent, leaf) = match remote.rsplit_once('/') {
        Some(("", n)) => ("/", n),
        Some((p, n)) => (p, n),
        None => ("/", remote.as_str()),
    };
    if !safe_name(leaf) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            crate::tr::tr("invalid name"),
        ));
    }
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nonce = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let stage = join(
        parent,
        &format!(
            ".{leaf}.rfstage-{}-{ts:x}-{nonce:x}.part",
            std::process::id()
        ),
    );
    let mut from = crate::remote::open_local_regular_file(local)?;
    let pre = crate::remote::local_handle_stamp(&from)?;
    let mut to = sftp
        .open_with_flags(
            stage.as_str(),
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
        )
        .await
        .map_err(|e| sftp_error("SFTP exclusive stage", &stage, e))?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    let stream_res = async {
        loop {
            let n = std::io::Read::read(&mut from, &mut buf)?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            to.write_all(&buf[..n])
                .await
                .map_err(|e| sftp_error("SFTP upload", &stage, e))?;
        }
        to.shutdown()
            .await
            .map_err(|e| sftp_error("SFTP upload", &stage, e))
    }
    .await;
    drop(to);

    let cleanup_err = async |primary: std::io::Error| -> std::io::Error {
        match sftp.remove_file(stage.as_str()).await {
            Ok(()) => primary,
            Err(ce) => std::io::Error::new(
                primary.kind(),
                crate::remote::redact_remote_url(&format!(
                    "{primary} (additionally failed cleaning remote stage '{stage}': {ce})"
                )),
            ),
        }
    };

    if let Err(e) = stream_res {
        return Err(cleanup_err(e).await);
    }
    let post = match crate::remote::local_handle_stamp(&from) {
        Ok(p) => p,
        Err(e) => return Err(cleanup_err(e).await),
    };
    if post != pre || total != pre.byte_len {
        return Err(cleanup_err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "local source file changed during SFTP upload",
        ))
        .await);
    }
    if let Err(e) = sftp.rename(stage.as_str(), remote.as_str()).await {
        let publish_err = if sftp.symlink_metadata(remote.as_str()).await.is_ok() {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                sftp_error("SFTP publish", &remote, "already exists").to_string(),
            )
        } else {
            sftp_error("SFTP publish", &remote, e)
        };
        return Err(cleanup_err(publish_err).await);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_windows_would_read_otherwise_is_not_downloaded_as_it_is() {
        for ok in [
            "readme.txt",
            ".profile",
            "console.log",
            "COM10",
            "nul-ish.txt",
            "a b",
        ] {
            assert!(windows_name_ok(ok), "{ok}");
            assert!(local_name_ok(ok), "{ok}");
        }
        for bad in [
            "CON",
            "con.txt",
            "CON .txt",
            "CONIN$",
            "CONOUT$.log",
            "NUL",
            "aux.tar.gz",
            "COM1",
            "COM¹",
            "COM².txt",
            "LPT³.log",
            "lpt9.log",
            "a.",
            "a ",
            "a?b",
            "a*",
            "x|y",
            "...",
            "inv\u{202E}gpj.exe",
        ] {
            assert!(!windows_name_ok(bad), "{bad}");
            #[cfg(windows)]
            assert!(!local_name_ok(bad), "{bad}");
        }
        #[cfg(not(windows))]
        for bad_posix in [
            "",
            ".",
            "..",
            "a/b",
            r"a\b",
            "a:b",
            "a\0b",
            "a\nb",
            "inv\u{202E}gpj.exe",
        ] {
            assert!(!local_name_ok(bad_posix), "{bad_posix:?}");
        }
    }

    #[test]
    fn a_move_stays_on_its_server_and_user() {
        assert!(same_server("sftp://me@h:22/a/x", "sftp://me@h/b"));
        assert!(!same_server("sftp://me@h/a", "sftp://you@h/a"));
        assert!(!same_server("sftp://me@h/a", "sftp://me@h:2222/a"));
        assert!(!same_server("sftp://me@h/a", "ftp://me@h/a"));
        assert!(
            move_into(&["sftp://me@other/x".into()], "sftp://me@h/b").is_err(),
            "not moved across servers"
        );
    }

    #[test]
    fn a_name_that_would_leave_the_folder_is_left_out() {
        for ok in ["readme.txt", ".profile", "a b", "ünï", "تقرير.txt"] {
            assert!(safe_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            r"a\b",
            "C:",
            r"C:\Windows",
            "x\0y",
            "x\ny",
            "x\ry",
            "doc\u{202E}fdp.exe",
            "doc\u{2066}hidden",
        ] {
            assert!(!safe_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn an_address_gives_its_server_user_and_path() {
        let u = SftpUrl::parse("sftp://me@example.com:2222/srv/www/").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.user.as_deref(), u.path.as_str()),
            ("example.com", 2222, Some("me"), "/srv/www")
        );
        let u = SftpUrl::parse(r"sftp://example.com\home\me\a b").unwrap();
        assert_eq!(
            (u.port, u.path.as_str(), u.user),
            (22, "/home/me/a b", None)
        );
        assert_eq!(SftpUrl::parse("SFTP://h").unwrap().path, "/");
        assert_eq!(SftpUrl::parse("sftp://h//a///b").unwrap().path, "/a/b");
        assert_eq!(SftpUrl::parse("sftp://[::1]:22/x").unwrap().host, "::1");
        assert_eq!(SftpUrl::parse("sftp://[::1]/x").unwrap().host, "::1");
        assert!(SftpUrl::parse("sftp:///x").is_none());
        assert!(SftpUrl::parse("ftp://h/x").is_none());
    }

    #[test]
    fn a_password_in_the_address_is_left_out() {
        let u = SftpUrl::parse("sftp://me:secret@h/x").unwrap();
        assert_eq!(u.user.as_deref(), Some("me"));
        assert_eq!(u.target(), "me@h:22");
        assert!(!format!("{u:?}").contains("secret"));
    }

    #[test]
    fn redteam_sftp_url_parse_rejects_credential_host_ipv6_malformed_traversal_and_controls() {
        // Malformed URL missing `@` must NOT treat `:SECRET` as part of hostname.
        assert!(SftpUrl::parse("sftp://alice:TOP_SECRET/dir").is_none());
        assert!(SftpUrl::parse("sftp://:TOP_SECRET/dir").is_none());
        assert!(SftpUrl::parse("sftp://host:notaport/dir").is_none());
        assert!(SftpUrl::parse("sftp://host:0/dir").is_none());
        assert!(SftpUrl::parse("sftp://host:99999/dir").is_none());

        // IPv6 literals: valid with/without port, invalid ports/brackets rejected.
        let v6 = SftpUrl::parse("sftp://alice:p@ss@[::1]:2222/pub").unwrap();
        assert_eq!((v6.host.as_str(), v6.port, v6.user.as_deref()), ("::1", 2222, Some("alice")));
        assert_eq!(v6.target(), "alice@[::1]:2222");
        assert!(!format!("{v6:?}").contains("p@ss"));
        assert!(SftpUrl::parse("sftp://[::1]:abc/pub").is_none());
        assert!(SftpUrl::parse("sftp://[::1]:0/pub").is_none());
        assert!(SftpUrl::parse("sftp://[::1/pub").is_none());
        assert!(SftpUrl::parse("sftp://::1]/pub").is_none());
        assert!(SftpUrl::parse("sftp://[notipv6]/pub").is_none());

        // Percent-encoded `%3A` password and empty username must never leak into user/target/Debug.
        let enc = SftpUrl::parse("sftp://alice%3ASECRET99@host:22/x").unwrap();
        assert_eq!(enc.user.as_deref(), Some("alice"));
        assert!(!enc.target().contains("SECRET99"));
        assert!(!format!("{enc:?}").contains("SECRET99"));

        let empty_u = SftpUrl::parse("sftp://:SECRET99@host:22/x").unwrap();
        assert_eq!(empty_u.user, None);
        assert!(!empty_u.target().contains("SECRET99"));
        assert!(!format!("{empty_u:?}").contains("SECRET99"));

        // Query/fragment attached to host (no `/`) must be rejected instead of leaking into host.
        assert!(SftpUrl::parse("sftp://alice:pw@host.example?password=TOP").is_none());
        assert!(SftpUrl::parse("sftp://alice:pw@host.example#TOP").is_none());

        // Path traversal segments rejected before connecting.
        assert!(SftpUrl::parse("sftp://alice@host/pub/../etc/passwd").is_none());
        assert!(SftpUrl::parse("sftp://alice@host/~/../../etc/shadow").is_none());
        assert!(SftpUrl::parse("sftp://alice@host/pub/.").is_none());

        // CRLF, NUL, whitespace in host, and BiDi override controls rejected.
        assert!(SftpUrl::parse("sftp://alice\nkey\nfake@host/x").is_none());
        assert!(SftpUrl::parse("sftp://alice@host\r\n/x").is_none());
        assert!(SftpUrl::parse("sftp://alice@host\0/x").is_none());
        assert!(SftpUrl::parse("sftp://alice@host name/x").is_none());
        assert!(SftpUrl::parse("sftp://alice@host\u{202E}.com/x").is_none());
    }

    #[test]
    fn redteam_fail_prevents_question_spoofing_and_redacts_multi_urls_and_controls() {
        // Server error text carrying `\u{1}sftp:` MUST NOT decode as a Question.
        let spoofed = Question::Password {
            target: "victim@evil.com:22".into(),
            wrong: false,
            keys: false,
        }
        .encode();
        let err = fail(spoofed);
        assert_eq!(
            Question::decode(&err.to_string()),
            None,
            "fail() must neutralize MARK so remote errors cannot spoof prompts"
        );

        // Trusted in-process asked() still round-trips.
        let real_q = Question::Password {
            target: "me@host:22".into(),
            wrong: true,
            keys: false,
        };
        let real_err = asked(real_q.clone());
        assert_eq!(Question::decode(&real_err.to_string()), Some(real_q));

        // Question::encode strips newlines, bidi overrides, and credentials from fields.
        let dirty = Question::UnknownKey {
            target: "alice:SECRET@host\u{202E}.com:22\ninjected".into(),
            algorithm: "ssh-ed25519\r\nextra".into(),
            fingerprint: "SHA256:abc\0def".into(),
        };
        let encoded = dirty.encode();
        let decoded = Question::decode(&encoded).expect("sanitized question decodes cleanly");
        match decoded {
            Question::UnknownKey {
                target,
                algorithm,
                fingerprint,
            } => {
                assert!(!target.contains("SECRET") && !target.contains('\n') && !target.contains('\u{202E}'));
                assert!(!algorithm.contains('\r') && !algorithm.contains('\n'));
                assert!(!fingerprint.contains('\0'));
            }
            other => panic!("unexpected {other:?}"),
        }

        // Extra injected trailing lines or empty fields rejected by decode.
        assert_eq!(Question::decode(&format!("{MARK}pw00\nme@h:22\nextra")), None);
        assert_eq!(Question::decode(&format!("{MARK}pw00\n")), None);
        assert_eq!(
            Question::decode(&format!("{MARK}key\nme@h:22\nalg\nfp\nextra")),
            None
        );

        // Multiple URLs, query/fragment secrets, and CRLF/BiDi all redacted in fail().
        let multi = fail(
            "failed sftp://u1:PASS1@h1:22/a?token=TOK1#F1 and FTPS://:PASS2@[::1]:990/b?password=PASS3#F2\r\n\u{202E}bad",
        )
        .to_string();
        for tok in ["u1", "PASS1", "TOK1", "F1", "PASS2", "PASS3", "F2"] {
            assert!(!multi.contains(tok), "leaked {tok:?} in {multi:?}");
        }
        assert!(!multi.contains('\r') && !multi.contains('\n') && !multi.contains('\u{202E}'));
    }

    #[test]
    fn only_an_sftp_address_is_one() {
        assert!(is_sftp(Path::new("sftp://h/x")));
        assert!(is_sftp(Path::new(r"SFTP://h\x")));
        assert!(!is_sftp(Path::new("ftp://h/x")));
        assert!(!is_sftp(Path::new(r"C:\Öğrenci")));
        assert!(!is_sftp(Path::new("sftp://")));
    }

    #[test]
    fn a_question_survives_the_error_text_it_travels_in() {
        let key = Question::UnknownKey {
            target: "me@h:22".into(),
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:abc+/=".into(),
        };
        assert_eq!(Question::decode(&key.encode()), Some(key));
        for (wrong, keys) in [(false, false), (false, true), (true, false), (true, true)] {
            let pw = Question::Password {
                target: "me@h:2222".into(),
                wrong,
                keys,
            };
            assert_eq!(Question::decode(&pw.encode()), Some(pw));
        }
        assert_eq!(Question::decode("Permission denied"), None);
        assert_eq!(Question::decode(&format!("{MARK}what\nx")), None);
    }

    #[test]
    fn a_refusal_whose_message_is_its_name_says_it_once() {
        use russh_sftp::client::error::Error;
        use russh_sftp::protocol::{Status, StatusCode};
        let st = |m: &str| {
            Error::Status(Status {
                id: 1,
                status_code: StatusCode::PermissionDenied,
                error_message: m.into(),
                language_tag: "en".into(),
            })
        };
        assert_eq!(says(&st("Permission denied")), "Permission denied");
        assert_eq!(says(&st("")), "Permission denied");
        assert_eq!(
            says(&st("quota reached")),
            "Permission denied: quota reached"
        );
        assert_eq!(says(&Error::Timeout), "Timeout");
    }

    #[test]
    fn a_listed_entry_is_hidden_when_its_name_starts_with_a_dot() {
        let e = entry(".bashrc", false, 3771, Some(1_700_000_000));
        assert_eq!(
            (e.size, e.modified_ms, e.attrs & 0x2),
            (3771, 1_700_000_000_000, 0x2)
        );
        let d = entry("www", true, 4096, None);
        assert!(d.is_dir());
        assert_eq!(
            (d.size, d.attrs & 0x2),
            (0, 0),
            "a folder's own size is the server's block, not what it holds"
        );
    }

    #[test]
    #[cfg(not(windows))]
    fn on_linux_every_name_that_stays_in_the_folder_comes_down() {
        let mut taken = std::collections::HashSet::new();
        for ok in [
            "CON",
            "aux.txt",
            "trailing.",
            "what?.txt",
            "File.txt",
            "file.txt",
        ] {
            assert!(comes_down(ok, &mut taken), "{ok}");
        }
        for bad in ["", "..", "a/b", "x\0y"] {
            assert!(!comes_down(bad, &mut taken), "{bad:?}");
        }
    }

    #[test]
    fn a_folder_comes_down_without_names_windows_takes_for_one() {
        // Windows collision and reserved-name rules (tested cross-platform).
        let mut taken = std::collections::HashSet::new();
        assert!(comes_down_with_policy("File.txt", &mut taken, true));
        assert!(
            !comes_down_with_policy("file.txt", &mut taken, true),
            "a name differing only in case is left out, not written over the first"
        );
        assert!(!comes_down_with_policy("FILE.TXT", &mut taken, true));
        assert!(comes_down_with_policy("other.txt", &mut taken, true));
        for bad in ["what?.txt", "CON", "COM¹", "CONIN$", "trailing.", "aux.txt"] {
            assert!(!comes_down_with_policy(bad, &mut taken, true), "{bad}");
        }

        // POSIX preserves case distinctions while still rejecting traversal / control / BiDi.
        let mut taken_posix = std::collections::HashSet::new();
        assert!(comes_down_with_policy("File.txt", &mut taken_posix, false));
        assert!(comes_down_with_policy("file.txt", &mut taken_posix, false));
        assert!(!comes_down_with_policy("file.txt", &mut taken_posix, false));
        for bad in ["..", ".", "a:b", "a/b", "x\0y", "bad\u{202E}exe"] {
            assert!(!comes_down_with_policy(bad, &mut taken_posix, false), "{bad:?}");
        }
    }

    #[test]
    fn an_item_whose_own_name_cannot_come_down_is_an_error_not_another_name() {
        // (refused before any connection: the port is never asked)
        let dest = std::env::temp_dir().join(format!("rf-sftp-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dest);
        std::fs::create_dir_all(&dest).unwrap();
        #[cfg(windows)]
        let bad_names = ["CON", "aux.txt", "trailing.", "COM¹", "CONIN$"];
        #[cfg(not(windows))]
        let bad_names = ["..", ".", "bad:ads", "bad\u{202E}exe"];
        for bad in bad_names {
            let e = download_checked(&format!("sftp://u@127.0.0.1:9/d/{bad}"), false, &dest)
                .err()
                .expect(bad);
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{bad}: {e}");
        }
        std::fs::write(dest.join("File.txt"), b"UPPER").unwrap();
        #[cfg(windows)]
        let collide_url = "sftp://u@127.0.0.1:9/d/file.txt";
        #[cfg(not(windows))]
        let collide_url = "sftp://u@127.0.0.1:9/d/File.txt";
        let e = download_checked(collide_url, false, &dest)
            .err()
            .expect("a name already there");
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists, "{e}");
        assert_eq!(
            std::fs::read(dest.join("File.txt")).unwrap(),
            b"UPPER",
            "the copy already there is not written over"
        );
        assert_eq!(
            std::fs::read_dir(&dest).unwrap().count(),
            1,
            "nothing is made under another name"
        );
        let _ = std::fs::remove_dir_all(&dest);
    }

    /// Needs a server: RF_SFTP_TEST=sftp://user@host/path, signed in with the agent or a key in ~/.ssh, its key in known_hosts.
    #[test]
    fn live_server() {
        let Ok(base) = std::env::var("RF_SFTP_TEST") else {
            return;
        };
        let entries = list(&base).expect("list");
        eprintln!(
            "{:?}",
            entries
                .iter()
                .map(|e| e.name.to_string())
                .collect::<Vec<_>>()
        );
        assert!(!entries.is_empty());
        // asked again, the kept connection answers
        let again = list(&base).expect("list again");
        assert_eq!(again.len(), entries.len());
    }

    /// The whole way in, against four local servers with known_hosts and keys of a home of their own (USERPROFILE set to a test
    /// folder): RF_SFTP_FLOW=1, user `tester`; 127.0.0.1:2222 takes the home's id_ed25519, :2223 only the password `pw-test`, :2224
    /// has a key of its own, :2225 takes only a key that is not the home's. Each server's key must be unknown at the start.
    #[test]
    fn live_way_in() {
        if std::env::var("RF_SFTP_FLOW").is_err() {
            return;
        }
        let question =
            |url: &str| Question::decode(&list(url).expect_err("a question").to_string());
        // an unknown server asks first, and is listed once trusted, signed in with the home's key
        let url = "sftp://tester@127.0.0.1:2222/";
        let Some(Question::UnknownKey {
            target,
            algorithm,
            fingerprint,
        }) = question(url)
        else {
            panic!("asked about the key")
        };
        assert_eq!(
            (target.as_str(), algorithm.as_str()),
            ("tester@127.0.0.1:2222", "ssh-ed25519")
        );
        assert!(fingerprint.starts_with("SHA256:"), "{fingerprint}");
        assert!(
            trust(&target, "SHA256:not-the-one-shown").is_err(),
            "only the key the user was shown is trusted"
        );
        trust(&target, &fingerprint).expect("trust");
        let names: Vec<String> = list(url)
            .expect("list")
            .iter()
            .map(|e| e.name.to_string())
            .collect();
        assert!(
            names.contains(&"readme.txt".to_string()) && names.contains(&"docs".to_string()),
            "{names:?}"
        );
        let inner = list("sftp://tester@127.0.0.1:2222/docs").expect("a folder inside");
        assert_eq!(
            inner
                .iter()
                .map(|e| (e.name.to_string(), e.size))
                .collect::<Vec<_>>(),
            vec![("data.bin".to_string(), 5000)]
        );
        // a server that takes no key asks for a password, again when the one typed is refused, and lists with the right one
        let url = "sftp://tester@127.0.0.1:2223/";
        let Some(Question::UnknownKey {
            target,
            fingerprint,
            ..
        }) = question(url)
        else {
            panic!("asked about the key")
        };
        trust(&target, &fingerprint).unwrap();
        assert_eq!(
            question(url),
            Some(Question::Password {
                target: target.clone(),
                wrong: false,
                keys: true
            })
        );
        set_password(&target, "nope".into());
        assert_eq!(
            question(url),
            Some(Question::Password {
                target: target.clone(),
                wrong: true,
                keys: true
            })
        );
        assert_eq!(
            question(url),
            Some(Question::Password {
                target: target.clone(),
                wrong: false,
                keys: true
            }),
            "a refused password is not kept"
        );
        set_password(&target, "pw-test".into());
        assert!(!list(url).expect("list with the password").is_empty());
        assert!(
            passwords().lock().unwrap().is_empty(),
            "the password is forgotten once used"
        );
        // a server that takes only keys, none of them the home's, says so and asks for no password (PR 1490)
        let url = "sftp://tester@127.0.0.1:2225/";
        let Some(Question::UnknownKey {
            target,
            fingerprint,
            ..
        }) = question(url)
        else {
            panic!("asked about the key")
        };
        trust(&target, &fingerprint).unwrap();
        let e = list(url).expect_err("refused").to_string();
        assert!(
            Question::decode(&e).is_none()
                && e.contains("accepts only SSH keys, and none of yours"),
            "{e}"
        );
        // a server whose key is not the one known_hosts has for it is refused, and asks nothing
        let path = known_hosts().unwrap();
        let (_, other) = russh::keys::known_hosts::known_host_keys_path("127.0.0.1", 2222, &path)
            .unwrap()
            .remove(0);
        russh::keys::known_hosts::learn_known_hosts_path("127.0.0.1", 2224, &other, &path).unwrap();
        let e = list("sftp://tester@127.0.0.1:2224/")
            .expect_err("refused")
            .to_string();
        assert!(
            Question::decode(&e).is_none() && e.contains("known_hosts"),
            "{e}"
        );
    }

    /// Against the test server where the home's key signs in, `RF_SFTP_RW` set: a folder made, files and a folder sent up and back, renamed, deleted.
    #[test]
    fn live_changes() {
        if std::env::var("RF_SFTP_RW").is_err() {
            return;
        }
        let base = "sftp://tester@127.0.0.1:2222/";
        let names = |url: &str| -> Vec<String> {
            list(url)
                .expect("list")
                .iter()
                .map(|e| e.name.to_string())
                .collect()
        };
        // (the server's key trusted first if no other test did)
        if let Err(e) = list(base)
            && let Some(Question::UnknownKey {
                target,
                fingerprint,
                ..
            }) = Question::decode(&e.to_string())
        {
            trust(&target, &fingerprint).expect("trust");
        }
        let _ = delete(&format!("{base}rw"), true);
        make_dir(base, "rw").expect("new folder");
        let rw = format!("{base}rw");
        let local = std::env::temp_dir().join(format!("rf-sftp-rw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&local);
        std::fs::create_dir_all(local.join("tree/inner")).unwrap();
        let body: Vec<u8> = (0..700_000u32).map(|i| (i * 7) as u8).collect();
        std::fs::write(local.join("big.bin"), &body).unwrap();
        std::fs::write(local.join("tree/inner/x.txt"), b"x").unwrap();
        upload(&local.join("big.bin"), &rw).expect("upload");
        upload_tree(&local.join("tree"), &rw).expect("upload a folder");
        assert_eq!(names(&rw).len(), 2);
        let back = local.join("back.bin");
        download(&format!("{rw}/big.bin"), &back).expect("download");
        assert_eq!(
            std::fs::read(&back).unwrap(),
            body,
            "the file comes back as it went"
        );
        let got = download_into(&format!("{rw}/tree"), true, &local.join("got"))
            .expect("download a folder");
        assert_eq!(std::fs::read(got.join("inner/x.txt")).unwrap(), b"x");
        // New > file: made only where the name is free, never over a file made since the listing (#1716)
        new_file(&rw, "new.txt").expect("a new file");
        upload(&local.join("tree/inner/x.txt"), &rw).expect("x.txt up");
        assert_eq!(
            new_file(&rw, "x.txt").expect_err("taken").kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            download(&format!("{rw}/x.txt"), &local.join("x-back.txt"))
                .map(|()| std::fs::read(local.join("x-back.txt")).unwrap())
                .unwrap(),
            b"x",
            "not emptied"
        );
        delete(&format!("{rw}/new.txt"), false).expect("delete new.txt");
        delete(&format!("{rw}/x.txt"), false).expect("delete x.txt");
        rename(&format!("{rw}/big.bin"), "renamed.bin").expect("rename");
        assert!(names(&rw).contains(&"renamed.bin".to_string()));
        assert!(
            rename(&format!("{rw}/renamed.bin"), r"..\out").is_err(),
            "a name that leaves the folder is refused"
        );
        // a move on the server: into a folder, never over a name already there, never a folder into itself
        move_into(&[format!("{rw}/renamed.bin")], &format!("{rw}/tree"))
            .expect("move on the server");
        assert!(
            names(&format!("{rw}/tree")).contains(&"renamed.bin".to_string())
                && !names(&rw).contains(&"renamed.bin".to_string())
        );
        upload(&local.join("big.bin"), &format!("{rw}/tree/inner")).expect("a second file");
        std::fs::write(local.join("renamed.bin"), b"other").unwrap();
        upload(&local.join("renamed.bin"), &rw).expect("same name above");
        assert!(
            move_into(&[format!("{rw}/renamed.bin")], &format!("{rw}/tree")).is_err(),
            "a name already there is not replaced"
        );
        assert_eq!(
            download(&format!("{rw}/tree/renamed.bin"), &local.join("kept.bin"))
                .map(|()| std::fs::read(local.join("kept.bin")).unwrap())
                .unwrap(),
            body
        );
        assert!(
            move_into(&[format!("{rw}/tree")], &format!("{rw}/tree/inner")).is_err(),
            "a folder does not go into itself"
        );
        // a link to a folder, listed as a folder, is deleted itself: what it points to stays (where the server can make links;
        // servers differ on the order of symlink's two paths, so whichever made a link to the folder counts)
        let link = |a: &'static str, b: &'static str| {
            on_server(&rw, async |sftp, path| {
                sftp.symlink(join(&path, a), join(&path, b))
                    .await
                    .map_err(|e| fail(e.to_string()))
            })
        };
        if link("link", "tree").is_ok() || link("tree", "link").is_ok() {
            let listed = list(&rw).expect("list");
            if listed.iter().any(|e| &*e.name == "link" && e.is_dir()) {
                delete(&format!("{rw}/link"), true).expect("delete a link");
                let tree = list(&format!("{rw}/tree")).expect("the folder is still there");
                assert!(
                    tree.iter().any(|e| &*e.name == "inner"),
                    "the folder a link pointed to keeps what it holds"
                );
            }
        }
        delete(&rw, true).expect("delete a folder with all it holds");
        assert!(!names(base).contains(&"rw".to_string()));
        let _ = std::fs::remove_dir_all(&local);
    }

    #[test]
    fn a04_v3_loopback_sftp_streams_without_temp_exclusive_create_and_redacts_urls() {
        use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
        use russh::{Channel, ChannelId};
        use russh_sftp::protocol::{
            Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString,
            Status, StatusCode, Version,
        };
        use sha2::{Digest, Sha256};
        use std::collections::{HashMap, HashSet};
        use std::net::SocketAddr;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        struct SshDirGuard(PathBuf);
        impl Drop for SshDirGuard {
            fn drop(&mut self) {
                set_test_ssh_dir(None);
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        struct OpenFile {
            path: String,
            data: Vec<u8>,
            writable: bool,
            dirty: bool,
        }

        struct VfsState {
            files: HashMap<String, Vec<u8>>,
            open_calls: Vec<(String, OpenFlags)>,
            rename_calls: Vec<(String, String)>,
            remove_calls: Vec<String>,
            inject_race_on_next_rename: bool,
            race_target: String,
            race_bytes: Vec<u8>,
        }

        impl VfsState {
            fn normalize(p: &str) -> String {
                let mut s = p.replace('\\', "/");
                if !s.starts_with('/') {
                    s.insert(0, '/');
                }
                while s.contains("//") {
                    s = s.replace("//", "/");
                }
                while s.len() > 1 && s.ends_with('/') {
                    s.pop();
                }
                s
            }

            fn ok_status(id: u32) -> Status {
                Status {
                    id,
                    status_code: StatusCode::Ok,
                    error_message: "Ok".to_string(),
                    language_tag: "en-US".to_string(),
                }
            }
        }

        struct LoopbackSftpHandler {
            state: Arc<Mutex<VfsState>>,
            next_handle: AtomicU64,
            open_files: HashMap<Vec<u8>, OpenFile>,
            open_dirs: HashMap<Vec<u8>, (String, bool)>,
        }

        impl russh_sftp::server::Handler for LoopbackSftpHandler {
            type Error = StatusCode;

            fn unimplemented(&self) -> Self::Error {
                StatusCode::OpUnsupported
            }

            async fn init(
                &mut self,
                _version: u32,
                _extensions: HashMap<String, String>,
            ) -> Result<Version, Self::Error> {
                Ok(Version::new())
            }

            async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
                let raw = path.as_str();
                let norm = if raw == "/~" || raw == "~" || raw == "." || raw.is_empty() {
                    "/".to_string()
                } else {
                    VfsState::normalize(&raw)
                };
                Ok(Name {
                    id,
                    files: vec![File::dummy(norm)],
                })
            }

            async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
                let norm = VfsState::normalize(&path);
                if norm == "/" {
                    return Ok(Attrs {
                        id,
                        attrs: FileAttributes {
                            permissions: Some(0o040755),
                            ..Default::default()
                        },
                    });
                }
                let st = self.state.lock().unwrap();
                let bytes = st.files.get(&norm).ok_or(StatusCode::NoSuchFile)?;
                Ok(Attrs {
                    id,
                    attrs: FileAttributes {
                        size: Some(bytes.len() as u64),
                        permissions: Some(0o100644),
                        ..Default::default()
                    },
                })
            }

            async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
                self.stat(id, path).await
            }

            async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
                let norm = VfsState::normalize(&path);
                let h = self
                    .next_handle
                    .fetch_add(1, Ordering::Relaxed)
                    .to_le_bytes()
                    .to_vec();
                self.open_dirs.insert(h.clone(), (norm, false));
                Ok(Handle {
                    id,
                    handle: SftpHandle::from(h),
                })
            }

            async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
                let entry = self
                    .open_dirs
                    .get_mut(handle.as_bytes())
                    .ok_or(StatusCode::Failure)?;
                if entry.1 {
                    return Err(StatusCode::Eof);
                }
                entry.1 = true;
                let dir = entry.0.clone();
                let st = self.state.lock().unwrap();
                let prefix = if dir == "/" {
                    "/".to_string()
                } else {
                    format!("{dir}/")
                };
                let mut files = Vec::new();
                for (path, bytes) in &st.files {
                    if let Some(rest) = path.strip_prefix(&prefix)
                        && !rest.contains('/')
                    {
                        files.push(File::new(
                            rest.to_string(),
                            FileAttributes {
                                size: Some(bytes.len() as u64),
                                permissions: Some(0o100644),
                                ..Default::default()
                            },
                        ));
                    }
                }
                Ok(Name { id, files })
            }

            async fn open(
                &mut self,
                id: u32,
                filename: SftpString,
                pflags: OpenFlags,
                _attrs: FileAttributes,
            ) -> Result<Handle, Self::Error> {
                let norm = VfsState::normalize(&filename);
                let mut st = self.state.lock().unwrap();
                st.open_calls.push((norm.clone(), pflags));
                let exists = st.files.contains_key(&norm);
                if pflags.contains(OpenFlags::CREATE)
                    && pflags.contains(OpenFlags::EXCLUDE)
                    && exists
                {
                    return Err(StatusCode::Failure);
                }
                let writable = pflags.contains(OpenFlags::WRITE);
                let data = if pflags.contains(OpenFlags::TRUNCATE) {
                    Vec::new()
                } else if let Some(existing) = st.files.get(&norm) {
                    existing.clone()
                } else if pflags.contains(OpenFlags::CREATE) {
                    st.files.insert(norm.clone(), Vec::new());
                    Vec::new()
                } else {
                    return Err(StatusCode::NoSuchFile);
                };
                let h = self
                    .next_handle
                    .fetch_add(1, Ordering::Relaxed)
                    .to_le_bytes()
                    .to_vec();
                self.open_files.insert(
                    h.clone(),
                    OpenFile {
                        path: norm,
                        data,
                        writable,
                        dirty: pflags.contains(OpenFlags::CREATE)
                            || pflags.contains(OpenFlags::TRUNCATE),
                    },
                );
                Ok(Handle {
                    id,
                    handle: SftpHandle::from(h),
                })
            }

            async fn read(
                &mut self,
                id: u32,
                handle: SftpHandle,
                offset: u64,
                len: u32,
            ) -> Result<Data, Self::Error> {
                let f = self
                    .open_files
                    .get(handle.as_bytes())
                    .ok_or(StatusCode::Failure)?;
                let start = offset as usize;
                if start >= f.data.len() {
                    return Err(StatusCode::Eof);
                }
                let end = start.saturating_add(len as usize).min(f.data.len());
                Ok(Data {
                    id,
                    data: f.data[start..end].to_vec(),
                })
            }

            async fn write(
                &mut self,
                id: u32,
                handle: SftpHandle,
                offset: u64,
                data: Vec<u8>,
            ) -> Result<Status, Self::Error> {
                let f = self
                    .open_files
                    .get_mut(handle.as_bytes())
                    .ok_or(StatusCode::Failure)?;
                if !f.writable {
                    return Err(StatusCode::PermissionDenied);
                }
                let start = offset as usize;
                let end = start.saturating_add(data.len());
                if f.data.len() < end {
                    f.data.resize(end, 0);
                }
                f.data[start..end].copy_from_slice(&data);
                f.dirty = true;
                Ok(VfsState::ok_status(id))
            }

            async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
                if let Some(f) = self.open_files.remove(handle.as_bytes()) {
                    if f.dirty {
                        self.state.lock().unwrap().files.insert(f.path, f.data);
                    }
                } else {
                    self.open_dirs.remove(handle.as_bytes());
                }
                Ok(VfsState::ok_status(id))
            }

            async fn rename(
                &mut self,
                id: u32,
                oldpath: SftpString,
                newpath: SftpString,
            ) -> Result<Status, Self::Error> {
                let old_norm = VfsState::normalize(&oldpath);
                let new_norm = VfsState::normalize(&newpath);
                let mut st = self.state.lock().unwrap();
                st.rename_calls.push((old_norm.clone(), new_norm.clone()));
                if st.inject_race_on_next_rename && new_norm == st.race_target {
                    st.inject_race_on_next_rename = false;
                    let target = st.race_target.clone();
                    let winner = st.race_bytes.clone();
                    st.files.insert(target, winner);
                }
                // Standard SFTP v3 SSH_FXP_RENAME is strictly non-clobbering.
                if st.files.contains_key(&new_norm) {
                    return Err(StatusCode::Failure);
                }
                let data = st.files.remove(&old_norm).ok_or(StatusCode::NoSuchFile)?;
                st.files.insert(new_norm, data);
                Ok(VfsState::ok_status(id))
            }

            async fn remove(
                &mut self,
                id: u32,
                filename: SftpString,
            ) -> Result<Status, Self::Error> {
                let norm = VfsState::normalize(&filename);
                let mut st = self.state.lock().unwrap();
                st.remove_calls.push(norm.clone());
                st.files.remove(&norm).ok_or(StatusCode::NoSuchFile)?;
                Ok(VfsState::ok_status(id))
            }
        }

        #[derive(Clone)]
        struct LoopbackServer {
            state: Arc<Mutex<VfsState>>,
            expected_password: String,
        }

        struct LoopbackSshSession {
            state: Arc<Mutex<VfsState>>,
            expected_password: String,
            clients: HashMap<ChannelId, Channel<Msg>>,
        }

        impl russh::server::Server for LoopbackServer {
            type Handler = LoopbackSshSession;

            fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
                LoopbackSshSession {
                    state: self.state.clone(),
                    expected_password: self.expected_password.clone(),
                    clients: HashMap::new(),
                }
            }
        }

        impl russh::server::Handler for LoopbackSshSession {
            type Error = anyhow::Error;

            async fn auth_password(
                &mut self,
                user: &str,
                password: &str,
            ) -> Result<Auth, Self::Error> {
                if user == "loopback" && password == self.expected_password {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }

            async fn channel_open_session(
                &mut self,
                channel: Channel<Msg>,
                reply: ChannelOpenHandle,
                _session: &mut Session,
            ) -> Result<(), Self::Error> {
                self.clients.insert(channel.id(), channel);
                reply.accept().await;
                Ok(())
            }

            async fn channel_eof(
                &mut self,
                channel: ChannelId,
                session: &mut Session,
            ) -> Result<(), Self::Error> {
                session.close(channel)?;
                Ok(())
            }

            async fn subsystem_request(
                &mut self,
                channel_id: ChannelId,
                name: &str,
                session: &mut Session,
            ) -> Result<(), Self::Error> {
                if name == "sftp" {
                    let Some(channel) = self.clients.remove(&channel_id) else {
                        session.channel_failure(channel_id)?;
                        return Ok(());
                    };
                    let sftp = LoopbackSftpHandler {
                        state: self.state.clone(),
                        next_handle: AtomicU64::new(1),
                        open_files: HashMap::new(),
                        open_dirs: HashMap::new(),
                    };
                    session.channel_success(channel_id)?;
                    russh_sftp::server::run(channel.into_stream(), sftp).await;
                } else {
                    session.channel_failure(channel_id)?;
                }
                Ok(())
            }
        }

        let state = Arc::new(Mutex::new(VfsState {
            files: HashMap::from([("/existing.bin".to_string(), b"DO-NOT-CLOBBER".to_vec())]),
            open_calls: Vec::new(),
            rename_calls: Vec::new(),
            remove_calls: Vec::new(),
            inject_race_on_next_rename: false,
            race_target: "/race.bin".to_string(),
            race_bytes: b"CONCURRENT-WINNER".to_vec(),
        }));

        let seed = [0x42u8; 32];
        let host_key: russh::keys::PrivateKey =
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed).into();
        let config = Arc::new(russh::server::Config {
            auth_rejection_time: Duration::from_secs(0),
            auth_rejection_time_initial: Some(Duration::from_secs(0)),
            keys: vec![host_key],
            ..Default::default()
        });

        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let srv_state = state.clone();
        let srv_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let mut server = LoopbackServer {
                    state: srv_state,
                    expected_password: "loopback-secret-pw".to_string(),
                };
                let running = server.run_on_socket(config, &listener);
                let handle = running.handle();
                ready_tx.send(port).unwrap();
                let stopper = tokio::spawn(async move {
                    while !stop_bg.load(Ordering::Relaxed) {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    handle.shutdown("test complete".to_string());
                });
                let _ = running.await;
                let _ = stopper.await;
            });
        });

        let port = ready_rx.recv().unwrap();
        let scratch =
            std::env::temp_dir().join(format!("rf-a04-v3-sftp-loopback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        let ssh_dir = scratch.join("ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        set_test_ssh_dir(Some(ssh_dir.clone()));
        let _guard = SshDirGuard(scratch.clone());

        let root_url = format!("sftp://loopback@127.0.0.1:{port}/");
        let target = format!("loopback@127.0.0.1:{port}");

        // 1. UnknownKey -> trust() writes only to the isolated known_hosts override.
        let err = list(&root_url).expect_err("unknown host key must be rejected");
        match Question::decode(&err.to_string()).expect("UnknownKey question") {
            Question::UnknownKey {
                target: q_target,
                fingerprint,
                ..
            } => {
                assert_eq!(q_target, target);
                trust(&q_target, &fingerprint).expect("trust loopback host key");
                assert!(ssh_dir.join("known_hosts").is_file());
            }
            other => panic!("expected UnknownKey, got {other:?}"),
        }

        // 2. Password -> set_password() unlocks session.
        let err = list(&root_url).expect_err("password required");
        match Question::decode(&err.to_string()).expect("Password question") {
            Question::Password {
                target: q_target,
                wrong: false,
                ..
            } => {
                assert_eq!(q_target, target);
                set_password(&q_target, "loopback-secret-pw".to_string());
            }
            other => panic!("expected Password, got {other:?}"),
        }
        let entries = list(&root_url).expect("list after trust + password");
        assert!(entries.iter().any(|e| &*e.name == "existing.bin"));

        // 3. Direct handle streaming (>256 KB buffer) with zero %TEMP% staging.
        let payload: Vec<u8> = (0..(320 * 1024))
            .map(|i| ((i as u32).wrapping_mul(131) ^ (i as u32 >> 7)) as u8)
            .collect();
        let expected_sha: [u8; 32] = Sha256::digest(&payload).into();
        let local_src = scratch.join("payload.bin");
        std::fs::write(&local_src, &payload).unwrap();

        let temp_before: HashSet<_> = std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect();
        let payload_url = format!("sftp://loopback@127.0.0.1:{port}/payload.bin");
        let mut handle = std::fs::File::open(&local_src).unwrap();
        let (digest, written) =
            upload_file_handle_hashed(&mut handle, &payload_url).expect("streamed upload");
        assert_eq!(digest, expected_sha);
        assert_eq!(written, payload.len() as u64);

        let temp_after: HashSet<_> = std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect();
        let new_rf_temp: Vec<_> = temp_after
            .difference(&temp_before)
            .filter(|n| {
                let s = n.to_string_lossy().to_ascii_lowercase();
                s.contains("rfstage") || s.contains("sftp") || s.ends_with(".part")
            })
            .collect();
        assert!(
            new_rf_temp.is_empty(),
            "zero %TEMP% staging expected, found: {new_rf_temp:?}"
        );

        let remote_sha = remote_file_sha256(&payload_url, 1024 * 1024)
            .expect("remote_file_sha256")
            .expect("within size cap");
        assert_eq!(remote_sha, expected_sha);

        {
            let st = state.lock().unwrap();
            assert_eq!(
                st.files.get("/payload.bin").map(Vec::as_slice),
                Some(payload.as_slice())
            );
            assert!(
                !st.files.keys().any(|k| k.contains(".rfstage-")),
                "no leftover staging file on success"
            );
            let (stage_path, flags) = st
                .open_calls
                .iter()
                .find(|(p, _)| p.contains(".payload.bin.rfstage-") && p.ends_with(".part"))
                .expect("exclusive .rfstage-*.part open");
            assert!(flags.contains(OpenFlags::CREATE));
            assert!(flags.contains(OpenFlags::EXCLUDE));
            assert!(flags.contains(OpenFlags::WRITE));
            assert!(!flags.contains(OpenFlags::TRUNCATE));
            assert!(
                st.rename_calls
                    .iter()
                    .any(|(from, to)| from == stage_path && to == "/payload.bin"),
                "expected non-clobbering SSH_FXP_RENAME from {stage_path} -> /payload.bin"
            );
        }

        // 4. Pre-existing target is never clobbered, returns AlreadyExists, and removes stage file.
        let existing_url = format!("sftp://loopback@127.0.0.1:{port}/existing.bin");
        let err = upload_file_handle_hashed(&mut handle, &existing_url)
            .expect_err("must refuse overwriting existing target");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err}");
        {
            let st = state.lock().unwrap();
            assert_eq!(
                st.files.get("/existing.bin").map(Vec::as_slice),
                Some(b"DO-NOT-CLOBBER".as_slice())
            );
            assert!(
                !st.files.keys().any(|k| k.contains(".rfstage-")),
                "staging file must be cleaned on existing-target refusal"
            );
            assert!(
                st.remove_calls
                    .iter()
                    .any(|p| p.contains(".existing.bin.rfstage-")),
                "expected cleanup remove call for existing-target refusal"
            );
        }

        // 5. Concurrent target creation during publish race never clobbers the winning target.
        state.lock().unwrap().inject_race_on_next_rename = true;
        let race_url = format!("sftp://loopback@127.0.0.1:{port}/race.bin");
        let race_err = upload_file_handle_hashed(&mut handle, &race_url)
            .expect_err("must fail when target appears during rename");
        assert_eq!(race_err.kind(), std::io::ErrorKind::AlreadyExists, "{race_err}");
        {
            let st = state.lock().unwrap();
            assert_eq!(
                st.files.get("/race.bin").map(Vec::as_slice),
                Some(b"CONCURRENT-WINNER".as_slice())
            );
            assert!(
                !st.files.keys().any(|k| k.contains(".rfstage-")),
                "staging file must be cleaned after rename race"
            );
            assert!(
                st.remove_calls
                    .iter()
                    .any(|p| p.contains(".race.bin.rfstage-")),
                "expected cleanup remove call after rename race"
            );
        }

        // 6. Error strings redact credentials containing `?`, `#`, and `@`.
        let cred_url = format!("sftp://loopback:s3cr?et#pa@ss@127.0.0.1:{port}/existing.bin");
        let err = upload_file_handle_hashed(&mut handle, &cred_url)
            .expect_err("credentialed overwrite refusal");
        for secret in ["s3cr", "et#pa", "pa@ss", "loopback:"] {
            assert!(
                !err.to_string().contains(secret),
                "leaked secret fragment {secret:?} in {err}"
            );
        }
        let redacted_err = sftp_error("SFTP upload", &cred_url, "Permission denied");
        let redacted_msg = redacted_err.to_string();
        for secret in ["s3cr", "et#pa", "pa@ss", "loopback:"] {
            assert!(
                !redacted_msg.contains(secret),
                "leaked secret fragment {secret:?} in {redacted_msg}"
            );
        }
        assert!(
            redacted_msg.contains(&format!("127.0.0.1:{port}/existing.bin")),
            "host/path must be preserved in {redacted_msg}"
        );

        // 7. Chrooted `/~` resolving to `/` works instead of turning into `""`.
        let home_url = format!("sftp://loopback@127.0.0.1:{port}/~");
        let home_entries = list(&home_url).expect("list /~ on chroot '/' home");
        assert!(home_entries.iter().any(|e| &*e.name == "existing.bin"));

        // 8. Uploading onto root `/`, cancelling upload, and verifying directory fail cleanly.
        assert_eq!(
            upload_file_handle_hashed(&mut handle, &root_url)
                .expect_err("cannot upload onto root '/'")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let cancel = AtomicBool::new(true);
        let cancel_url = format!("sftp://loopback@127.0.0.1:{port}/cancelled.bin");
        let cancel_err = upload_file_handle_hashed_with_cancel(&mut handle, &cancel_url, Some(&cancel))
            .expect_err("cancelled upload must fail");
        assert_eq!(cancel_err.kind(), std::io::ErrorKind::Interrupted);
        {
            let st = state.lock().unwrap();
            assert!(!st.files.contains_key("/cancelled.bin"));
            assert!(
                !st.files.keys().any(|k| k.contains(".rfstage-")),
                "staging file must be cleaned on cancel"
            );
        }
        assert_eq!(
            remote_file_sha256(&root_url, 1024 * 1024)
                .expect_err("directory verification must fail")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );

        // 9. download_checked writes atomically via create_new and refuses overwriting existing copy.
        let dl_dir = scratch.join("dl");
        std::fs::create_dir_all(&dl_dir).unwrap();
        let fetched = download_checked(&existing_url, false, &dl_dir).expect("download_checked");
        assert_eq!(std::fs::read(&fetched.path).unwrap(), b"DO-NOT-CLOBBER");
        assert_eq!(
            download_checked(&existing_url, false, &dl_dir)
                .err()
                .expect("second download_checked must fail")
                .kind(),
            std::io::ErrorKind::AlreadyExists
        );

        // 10. upload() / upload_tree() refuse local symlinks.
        #[cfg(unix)]
        {
            let sym = scratch.join("sym.bin");
            std::os::unix::fs::symlink(&local_src, &sym).unwrap();
            assert!(
                upload(&sym, &root_url).is_err(),
                "upload() must refuse local symlink"
            );
            assert_eq!(
                upload_tree(&sym, &root_url)
                    .expect_err("upload_tree() must refuse local symlink")
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }

        // 11. Wave 4: delete()/rename() refuse '/' (and chroot '/~'), and download() refuses
        //     symlinks/dangling symlinks and leaves no partial/stage file on failure.
        assert_eq!(
            delete(&root_url, true)
                .expect_err("delete('/') must fail")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            delete(&home_url, true)
                .expect_err("delete('/~') resolving to '/' must fail")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            rename(&root_url, "moved")
                .expect_err("rename('/') must fail")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            rename(&home_url, "moved")
                .expect_err("rename('/~') resolving to '/' must fail")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        #[cfg(unix)]
        {
            let victim = dl_dir.join("victim.txt");
            std::fs::write(&victim, b"KEEP-ME").unwrap();
            let sym_dest = dl_dir.join("sym-dest.bin");
            std::os::unix::fs::symlink(&victim, &sym_dest).unwrap();
            assert_eq!(
                download(&existing_url, &sym_dest)
                    .expect_err("download() must refuse symlink dest")
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
            assert_eq!(std::fs::read(&victim).unwrap(), b"KEEP-ME");

            let dangling = dl_dir.join("dangling-dest.bin");
            std::os::unix::fs::symlink(dl_dir.join("nonexistent-target"), &dangling).unwrap();
            assert_eq!(
                download(&existing_url, &dangling)
                    .expect_err("download() must refuse dangling symlink dest")
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
        let regular_dest = dl_dir.join("refreshable.bin");
        download(&existing_url, &regular_dest).expect("download() to new regular file");
        assert_eq!(std::fs::read(&regular_dest).unwrap(), b"DO-NOT-CLOBBER");
        download(&existing_url, &regular_dest).expect("download() refreshes existing regular file");
        assert_eq!(std::fs::read(&regular_dest).unwrap(), b"DO-NOT-CLOBBER");
        let missing_url = format!("sftp://loopback@127.0.0.1:{port}/no-such-file.bin");
        let missing_dest = dl_dir.join("never-created.bin");
        assert!(download(&missing_url, &missing_dest).is_err());
        assert!(!missing_dest.exists());
        assert!(
            !std::fs::read_dir(&dl_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().contains(".rf-sftp-dl")),
            "no leftover .rf-sftp-dl staging files"
        );

        passwords().lock().unwrap().remove(&target);
        stop.store(true, Ordering::Relaxed);
        srv_thread.join().expect("server thread exited cleanly");
    }
}
