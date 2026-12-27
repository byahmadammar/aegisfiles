//! Sending, receiving and pairing over one QUIC connection each (see `proto`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};

use crate::proto::{
    self, Answer, Done, FileHeader, Hello, Item, Outcome, PairConfirm, Purpose, SpeedReport,
};
use crate::{EstimateSource, Inner, Offer, SpeedResult, TransferResult, Visibility};

/// Files sent at once, each on its own stream.
const PARALLEL: usize = 4;
const CHUNK: usize = 1 << 20;
/// What the sender reads and the receiver writes at a time.
const BLOCK: usize = 4 << 20;
/// How long the other side may take to say yes to an offer or a pairing code.
const DECISION: Duration = Duration::from_secs(180);
const CONNECT: Duration = Duration::from_secs(6);
/// The suffix of a file being received: renamed away only once its BLAKE3 matches.
pub const PART: &str = ".ferrying";
/// A transfer that moved less than this tells nothing about the speed.
const SPEED_FROM_TRANSFER_MIN: u64 = 4 << 20;

// ------------------------------------------------------------------------------------------------------------------------- sending

/// The offer's items for `paths`: files as they are, folders walked (an empty folder is an item of its own). Blocking.
pub fn collect(paths: &[PathBuf]) -> anyhow::Result<(Vec<Item>, Vec<Option<PathBuf>>)> {
    let mut items = Vec::new();
    let mut sources = Vec::new();
    for p in paths {
        let name = p
            .file_name()
            .ok_or_else(|| anyhow!("{} has no name", p.display()))?
            .to_string_lossy()
            .to_string();
        walk(p, &name, &mut items, &mut sources)?;
    }
    Ok((items, sources))
}

fn walk(
    path: &Path,
    rel: &str,
    items: &mut Vec<Item>,
    sources: &mut Vec<Option<PathBuf>>,
) -> anyhow::Result<()> {
    use unicode_normalization::UnicodeNormalization as _;
    // (names go on the wire in NFC: macOS hands out NFD, the others expect NFC)
    let rel: String = rel.nfc().collect();
    // (a link is sent as a link, never followed: a bundle's links must arrive as links, and following one could send half the disk)
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("cannot read {}", path.display()))?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64);
    if meta.file_type().is_symlink() {
        let target = std::fs::read_link(path)?
            .to_string_lossy()
            .replace('\\', "/");
        items.push(Item {
            path: rel,
            link: Some(target),
            mtime,
            ..Default::default()
        });
        sources.push(None);
    } else if meta.is_dir() {
        let mut children: Vec<_> = std::fs::read_dir(path)?.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        if children.is_empty() {
            items.push(Item {
                path: rel.clone(),
                dir: true,
                mtime,
                ..Default::default()
            });
            sources.push(None);
        }
        for c in children {
            let child_rel = format!("{rel}/{}", c.file_name().to_string_lossy());
            walk(&c.path(), &child_rel, items, sources)?;
        }
    } else if meta.is_file() {
        items.push(Item {
            path: rel,
            size: meta.len(),
            mode: mode_of(&meta),
            mtime,
            ..Default::default()
        });
        sources.push(Some(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(unix)]
fn mode_of(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt as _;
    Some(meta.permissions().mode() & 0o0777)
}

#[cfg(not(unix))]
fn mode_of(_: &std::fs::Metadata) -> Option<u32> {
    None
}

/// How long a device just found may take to announce an address this endpoint can reach (a Mac's IPv4 record can come seconds
/// after its IPv6 one).
const ADDRESS_WAIT: Duration = Duration::from_secs(10);

/// Connects to a device at one of `addrs`; with none (the device has announced no reachable address yet) it waits up to
/// [`ADDRESS_WAIT`] for discovery to bring one.
pub async fn connect(
    inner: &Inner,
    addrs: &[SocketAddr],
    peer_id: &str,
) -> anyhow::Result<quinn::Connection> {
    let mut addrs = addrs.to_vec();
    if addrs.is_empty() && !peer_id.is_empty() {
        let until = tokio::time::Instant::now() + ADDRESS_WAIT;
        while addrs.is_empty() && tokio::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(250)).await;
            addrs = inner.addrs_of(peer_id).unwrap_or_default();
        }
    }
    let mut last = anyhow!("the device has announced no address this computer can reach");
    for addr in &addrs {
        let attempt = async {
            let connecting =
                inner
                    .endpoint
                    .connect_with(inner.client.clone(), *addr, "rustyfiles")?;
            anyhow::Ok(connecting.await?)
        };
        match tokio::time::timeout(CONNECT, attempt).await {
            Ok(Ok(c)) => return Ok(c),
            Ok(Err(e)) => last = e,
            Err(_) => last = anyhow!("{addr} did not answer"),
        }
    }
    Err(last)
}

pub async fn send(
    inner: Arc<Inner>,
    tid: u64,
    addrs: Vec<SocketAddr>,
    peer_id: String,
    paths: Vec<PathBuf>,
) -> TransferResult {
    let r = send_inner(&inner, tid, &addrs, &peer_id, paths).await;
    inner.forget_transfer(tid);
    result_of(&inner, tid, r.map(|_| Vec::new()))
}

async fn send_inner(
    inner: &Arc<Inner>,
    tid: u64,
    addrs: &[SocketAddr],
    peer_id: &str,
    paths: Vec<PathBuf>,
) -> anyhow::Result<()> {
    let (items, sources) = tokio::task::spawn_blocking(move || collect(&paths)).await??;
    let conn = connect(inner, addrs, peer_id).await?;
    let fp = crate::tls::peer_fingerprint(&conn)
        .ok_or_else(|| anyhow!("the device showed no certificate"))?;
    // (the device must be the one that was chosen: its certificate proves its id)
    if !peer_id.is_empty()
        && !crate::trust::ct_eq_bytes(crate::identity::id_of(&fp).as_bytes(), peer_id.as_bytes())
    {
        conn.close(0u32.into(), b"wrong device");
        bail!("another device answered at that address");
    }
    inner.track(tid, conn.clone());
    let (mut ctl_send, mut ctl_recv) = conn.open_bi().await?;
    let hello = Hello {
        proto: proto::PROTOCOL,
        id: inner.me.id.clone(),
        name: inner.cfg.name.clone(),
        os: inner.cfg.os.clone(),
        purpose: Purpose::Send {
            items: items.clone(),
        },
    };
    proto::write_frame(&mut ctl_send, &hello).await?;
    let answer: Answer = tokio::time::timeout(DECISION, proto::read_frame(&mut ctl_recv))
        .await
        .map_err(|_| anyhow!("no answer from the device"))??;
    if !answer.accept {
        bail!(
            "{}",
            answer
                .reason
                .unwrap_or_else(|| "the device declined".into())
        );
    }
    let total: u64 = items.iter().map(|i| i.size).sum();
    let resumed = answer.resume.iter().sum::<u64>().min(total);
    let done = Arc::new(AtomicU64::new(resumed));
    let ticker = progress_ticker(inner.clone(), tid, done.clone(), total);
    let started = std::time::Instant::now();

    let sem = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
    let mut tasks = TaskGroup::new();
    for (index, (item, source)) in items.iter().zip(&sources).enumerate() {
        let Some(source) = source.clone() else {
            continue;
        };
        let offset = answer
            .resume
            .get(index)
            .copied()
            .unwrap_or(0)
            .min(item.size);
        let (conn, sem, done) = (conn.clone(), sem.clone(), done.clone());
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await?;
            send_file(&conn, index as u32, &source, offset, &done).await
        }));
    }
    let mut hashes = vec![String::new(); items.len()];
    let mut file_i = sources
        .iter()
        .enumerate()
        .filter(|(_, s)| s.is_some())
        .map(|(i, _)| i);
    while let Some(t) = tasks.pop_front() {
        let h = t.await??;
        if let Some(i) = file_i.next() {
            hashes[i] = h;
        }
    }
    ticker.stop();
    proto::write_frame(&mut ctl_send, &Done { hashes }).await?;
    // (the other side checks every file before it answers: give it time for a big transfer)
    let outcome: Outcome =
        tokio::time::timeout(Duration::from_secs(600), proto::read_frame(&mut ctl_recv))
            .await
            .map_err(|_| anyhow!("the device did not confirm"))??;
    let moved = total - resumed;
    if outcome.ok && moved >= SPEED_FROM_TRANSFER_MIN {
        inner.note_speed(
            &crate::identity::id_of(&fp),
            rate(moved, started.elapsed().as_micros() as u64),
            EstimateSource::Transfer,
            rtt_ms(&conn),
        );
    }
    let _ = ctl_send.finish();
    conn.close(0u32.into(), b"done");
    inner.listener.progress(tid, total, total);
    if outcome.ok {
        Ok(())
    } else {
        Err(anyhow!(
            "{}",
            outcome
                .error
                .unwrap_or_else(|| "the device could not keep the files".into())
        ))
    }
}

/// Sends one file from `offset` on a stream of its own; returns its BLAKE3 (of the whole file).
/// Sends one file from `offset` on a stream of its own; returns its BLAKE3 (of the whole file). The file is read and hashed on a thread
/// of its own in big blocks, a few ahead of the network: reading it through the runtime a megabyte at a time cost a fifth of the speed.
async fn send_file(
    conn: &quinn::Connection,
    index: u32,
    path: &Path,
    offset: u64,
    done: &AtomicU64,
) -> anyhow::Result<String> {
    let mut stream = conn.open_uni().await?;
    proto::write_frame(&mut stream, &FileHeader { index, offset }).await?;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
    let path = path.to_path_buf();
    let reader = tokio::task::spawn_blocking(move || -> anyhow::Result<String> {
        use std::io::Read as _;
        let mut file = crate::trust::open_regular_read_nofollow(&path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        let mut hasher = blake3::Hasher::new();
        // (the part the other side already has still counts in the hash)
        if offset > 0 {
            let mut head = (&mut file).take(offset);
            let mut buf = vec![0u8; BLOCK];
            loop {
                let n = head.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
        }
        loop {
            let mut buf = vec![0u8; BLOCK];
            let n = read_full(&mut file, &mut buf)?;
            if n == 0 {
                break;
            }
            buf.truncate(n);
            hasher.update(&buf);
            if tx.blocking_send(buf).is_err() {
                // (the sending side gave up: its error is the one that counts)
                break;
            }
        }
        Ok(hasher.finalize().to_hex().to_string())
    });
    while let Some(buf) = rx.recv().await {
        stream.write_all(&buf).await?;
        done.fetch_add(buf.len() as u64, Ordering::Relaxed);
    }
    let hash = reader.await??;
    stream.finish()?;
    Ok(hash)
}

/// Reads until `buf` is full or the file ends.
fn read_full(file: &mut std::fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    use std::io::Read as _;
    let mut n = 0;
    while n < buf.len() {
        match file.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// Stops the progress ticker task automatically when dropped (including on early `?` or cancel).
struct TickerGuard(Arc<AtomicBool>);

impl TickerGuard {
    fn stop(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Drop for TickerGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Aborts all remaining spawned tasks when dropped so an error or cancellation never leaves
/// detached file-writer tasks mutating `.ferrying` staging files in the background.
struct TaskGroup<T>(std::collections::VecDeque<tokio::task::JoinHandle<T>>);

impl<T> TaskGroup<T> {
    fn new() -> Self {
        Self(std::collections::VecDeque::new())
    }

    fn push(&mut self, handle: tokio::task::JoinHandle<T>) {
        self.0.push_back(handle);
    }

    fn pop_front(&mut self) -> Option<tokio::task::JoinHandle<T>> {
        self.0.pop_front()
    }
}

impl<T> Drop for TaskGroup<T> {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

/// Reports `done / total` to the listener at most ten times a second while the transfer runs; stops once the guard is stopped or dropped.
fn progress_ticker(
    inner: Arc<Inner>,
    tid: u64,
    done: Arc<AtomicU64>,
    total: u64,
) -> TickerGuard {
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    tokio::spawn(async move {
        let mut last = u64::MAX;
        while !s.load(Ordering::Relaxed) {
            let d = done.load(Ordering::Relaxed);
            if d != last {
                inner.listener.progress(tid, d, total);
                last = d;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    TickerGuard(stop)
}

fn result_of(inner: &Inner, tid: u64, r: anyhow::Result<Vec<String>>) -> TransferResult {
    let cancelled = inner.was_cancelled(tid);
    match r {
        Ok(paths) => TransferResult {
            ok: true,
            cancelled: false,
            error: None,
            paths,
        },
        Err(e) => {
            log::warn!("nearby: transfer {tid}: {e:#}");
            TransferResult {
                ok: false,
                cancelled,
                error: (!cancelled).then(|| format!("{e:#}")),
                paths: Vec::new(),
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------------------------------- incoming

/// One incoming connection: its hello says whether it is an offer or a pairing.
pub async fn incoming(
    inner: Arc<Inner>,
    incoming: quinn::Incoming,
    before_hello: tokio::sync::OwnedSemaphorePermit,
) -> anyhow::Result<()> {
    let conn = incoming.await?;
    let fp = crate::tls::peer_fingerprint(&conn).ok_or_else(|| anyhow!("no certificate"))?;
    let (mut ctl_send, mut ctl_recv) =
        tokio::time::timeout(Duration::from_secs(10), conn.accept_bi()).await??;
    // the hello within a time too (a private security report: a peer that opened a stream and sent nothing kept the connection forever)
    let hello: Hello =
        tokio::time::timeout(Duration::from_secs(30), proto::read_frame(&mut ctl_recv)).await??;
    // one of the few connections that may be waiting for their hello at once (`lib.rs`): this one is past it
    drop(before_hello);
    if hello.proto != proto::PROTOCOL
        || !crate::trust::ct_eq_bytes(
            hello.id.as_bytes(),
            crate::identity::id_of(&fp).as_bytes(),
        )
    {
        conn.close(1u32.into(), b"bad hello");
        bail!("a peer sent a hello that does not match its certificate");
    }
    match hello.purpose.clone() {
        Purpose::Send { items } => {
            let tid = inner.next_id();
            inner.track(tid, conn.clone());
            let r = receive(
                &inner,
                tid,
                &conn,
                &mut ctl_send,
                &mut ctl_recv,
                &hello,
                &fp,
                items,
            )
            .await;
            inner.forget_transfer(tid);
            let declined = matches!(&r, Err(e) if e.downcast_ref::<Declined>().is_some());
            if !declined {
                inner.listener.finished(tid, result_of(&inner, tid, r));
            }
            Ok(())
        }
        Purpose::Pair => {
            pair(
                &inner,
                &conn,
                &mut ctl_send,
                &mut ctl_recv,
                &hello.id,
                &hello.name,
                &fp,
                false,
            )
            .await
        }
        Purpose::Speed => {
            speed_serve(&inner, &conn, &mut ctl_send, &mut ctl_recv, &hello.id, &fp).await
        }
    }
}

/// An offer this side said no to (or the user did, or nobody answered): nothing to report as a failed transfer.
#[derive(Debug)]
struct Declined;
impl std::fmt::Display for Declined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("declined")
    }
}
impl std::error::Error for Declined {}

#[allow(clippy::too_many_arguments)]
async fn receive(
    inner: &Arc<Inner>,
    tid: u64,
    conn: &quinn::Connection,
    ctl_send: &mut quinn::SendStream,
    ctl_recv: &mut quinn::RecvStream,
    hello: &Hello,
    fp: &str,
    items: Vec<Item>,
) -> anyhow::Result<Vec<String>> {
    let decline = |reason: &str| Answer {
        accept: false,
        reason: Some(reason.to_string()),
        resume: Vec::new(),
    };
    if items.is_empty()
        || items.iter().any(|i| {
            safe_offer_parts(&i.path).is_none() || (!i.is_file() && i.size != 0)
        })
    {
        proto::write_frame(ctl_send, &decline("a file name is not allowed")).await?;
        return Err(Declined.into());
    }
    // the sizes are the sender's numbers: a sum that wraps around showed a few KB in the offer for hundreds of GB (reported
    // privately)
    let Some(total) = items.iter().try_fold(0u64, |a, i| a.checked_add(i.size)) else {
        proto::write_frame(ctl_send, &decline("the sizes do not add up")).await?;
        return Err(Declined.into());
    };
    let trusted = inner.trusts(fp);
    if inner.visibility() == Visibility::Trusted && !trusted {
        proto::write_frame(
            ctl_send,
            &decline("the device only takes files from its trusted devices"),
        )
        .await?;
        return Err(Declined.into());
    }
    // the destination: a trusted device's files go straight to the inbox when the app says so; everything else is asked
    let mut names: Vec<String> = Vec::new();
    for i in &items {
        let top = i.path.split('/').next().unwrap_or_default().to_string();
        if !names.contains(&top) {
            names.push(top);
        }
    }
    let dest = if trusted && inner.cfg.auto_accept_trusted {
        let offer = Offer {
            id: 0,
            transfer: tid,
            from_id: hello.id.clone(),
            from_name: hello.name.clone(),
            from_os: hello.os.clone(),
            trusted,
            names,
            file_count: items.iter().filter(|i| i.is_file()).count() as u64,
            total_bytes: total,
        };
        inner.listener.receiving(offer);
        Some(PathBuf::from(&inner.cfg.inbox))
    } else {
        let offer = Offer {
            id: inner.next_id(),
            transfer: tid,
            from_id: hello.id.clone(),
            from_name: hello.name.clone(),
            from_os: hello.os.clone(),
            trusted,
            names,
            file_count: items.iter().filter(|i| i.is_file()).count() as u64,
            total_bytes: total,
        };
        if !inner.begin_asking(&hello.id) {
            proto::write_frame(ctl_send, &decline("the device is busy with other offers")).await?;
            return Err(Declined.into());
        }
        let rx = inner.ask(offer);
        let answer = tokio::time::timeout(DECISION, rx)
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten();
        inner.end_asking(&hello.id);
        answer
    };
    let Some(dest) = dest else {
        proto::write_frame(ctl_send, &decline("declined")).await?;
        return Err(Declined.into());
    };
    tokio::fs::create_dir_all(&dest)
        .await
        .with_context(|| format!("cannot make {}", dest.display()))?;
    let targets = targets(&dest, &items);
    // everything is written at its staging path and takes its real name only once the whole transfer checks out
    let stages: Vec<PathBuf> = targets.iter().map(|t| staging(&dest, t)).collect();
    let resume: Vec<u64> = items
        .iter()
        .zip(&stages)
        .map(|(i, s)| {
            if !i.is_file() {
                0
            } else {
                staged_regular_len_nofollow(&dest, s)
                    .ok()
                    .flatten()
                    .filter(|&l| l <= i.size)
                    .unwrap_or(0)
            }
        })
        .collect();
    proto::write_frame(
        ctl_send,
        &Answer {
            accept: true,
            reason: None,
            resume: resume.clone(),
        },
    )
    .await?;
    let started = std::time::Instant::now();

    let done = Arc::new(AtomicU64::new(resume.iter().sum()));
    let ticker = progress_ticker(inner.clone(), tid, done.clone(), total);
    let files = items.iter().filter(|i| i.is_file()).count();
    let dest_root = Arc::new(dest.clone());
    let stages = Arc::new(stages);
    let sizes: Arc<Vec<u64>> = Arc::new(items.iter().map(|i| i.size).collect());
    let is_file: Arc<Vec<bool>> = Arc::new(items.iter().map(Item::is_file).collect());
    let resume = Arc::new(resume);
    let mut tasks = TaskGroup::new();
    for _ in 0..files {
        let mut stream = conn.accept_uni().await?;
        let (dest_root, stages, sizes, is_file, resume, done) = (
            dest_root.clone(),
            stages.clone(),
            sizes.clone(),
            is_file.clone(),
            resume.clone(),
            done.clone(),
        );
        tasks.push(tokio::spawn(async move {
            let header: FileHeader = proto::read_frame(&mut stream).await?;
            let index = header.index as usize;
            let stage = stages
                .get(index)
                .ok_or_else(|| anyhow!("no item {index}"))?;
            anyhow::ensure!(
                is_file.get(index).copied().unwrap_or(false),
                "item {index} is not a regular file"
            );
            // (a stream may start no later than what this side said it already has: a later start made the file that long
            // without its bytes being sent, and the sender can hash zeros as easily as anything; reported privately)
            anyhow::ensure!(
                header.offset <= resume[index] && header.offset <= sizes[index],
                "offset past what was asked for"
            );
            // the file is written, and hashed as it is written, on a thread of its own (the network hands over small pieces: one
            // trip to the runtime's file threads each cost a fifth of the speed, and hashing it all again at the end took minutes)
            let offset = header.offset;
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
            let path = stage.clone();
            let root = dest_root.clone();
            let writer = tokio::task::spawn_blocking(move || -> anyhow::Result<String> {
                use std::io::{Read as _, Seek as _, Write as _};
                let mut file = open_staging_file_rw_pinned(&root, &path, true, offset > 0)?;
                file.set_len(offset)?;
                let mut hasher = blake3::Hasher::new();
                // (what an earlier attempt left counts in the hash too)
                if offset > 0 {
                    let mut head = (&mut file).take(offset);
                    let mut buf = vec![0u8; BLOCK];
                    loop {
                        let n = head.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                    }
                }
                file.seek(std::io::SeekFrom::Start(offset))?;
                let mut out = std::io::BufWriter::with_capacity(BLOCK, file);
                while let Some(piece) = rx.blocking_recv() {
                    hasher.update(&piece);
                    out.write_all(&piece)?;
                }
                out.flush()?;
                out.into_inner()
                    .map_err(|e| e.into_error())?
                    .sync_all()?;
                Ok(hasher.finalize().to_hex().to_string())
            });
            let mut written = offset;
            while let Some(chunk) = stream.read_chunk(CHUNK, true).await? {
                written += chunk.bytes.len() as u64;
                anyhow::ensure!(written <= sizes[index], "more bytes than offered");
                let n = chunk.bytes.len() as u64;
                if tx.send(chunk.bytes.to_vec()).await.is_err() {
                    // (the writer stopped: its error is the one that counts)
                    break;
                }
                done.fetch_add(n, Ordering::Relaxed);
            }
            drop(tx);
            let hash = writer.await??;
            anyhow::Ok((index, hash))
        }));
    }
    let mut got_hashes = std::collections::HashMap::new();
    while let Some(t) = tasks.pop_front() {
        let (index, hash) = t.await??;
        anyhow::ensure!(
            got_hashes.insert(index, hash).is_none(),
            "duplicate file index {index}"
        );
    }
    ticker.stop();
    let Done { hashes } = proto::read_frame(ctl_recv).await?;
    anyhow::ensure!(hashes.len() == items.len(), "hash count mismatch");
    // every file is checked; a damaged one is thrown away, so the next attempt sends it again instead of going on from its end
    let mut failure = None;
    for (index, item) in items.iter().enumerate() {
        let stage = &stages[index];
        if item.dir {
            create_staging_dirs_nofollow(&dest, stage)?;
            continue;
        }
        if !item.is_file() {
            continue;
        }
        let want = &hashes[index];
        let Some(got) = got_hashes.get(&index) else {
            failure = Some(format!("{} missing", item.path));
            continue;
        };
        if !crate::trust::ct_eq_hex_32(got, want) {
            let _ = unlink_staging_file_pinned(&dest, stage);
            failure = Some(format!("{} arrived damaged", item.path));
            continue;
        }
        keep_attributes_pinned(&dest, stage, item);
    }
    // links last: none exists while files are written, so no file can be written through one
    let mut tops: Vec<String> = Vec::new();
    if failure.is_none() {
        let mut link_paths: Vec<String> = Vec::new();
        for (idx, item) in items.iter().enumerate() {
            if item.link.is_some() {
                link_paths.push(item.path.clone());
                if let Ok(rel) = targets[idx].strip_prefix(&dest) {
                    let s = rel.to_string_lossy().replace('\\', "/");
                    if s != item.path {
                        link_paths.push(s);
                    }
                }
            }
        }
        let links: std::collections::HashSet<&str> =
            link_paths.iter().map(String::as_str).collect();
        for (index, item) in items.iter().enumerate() {
            if let Some(to) = &item.link {
                make_link(&dest, &stages[index], to, &item.path, &links);
            }
        }
        // then each top-level item takes its real name without clobbering any existing file/symlink
        let mut seen = std::collections::HashSet::new();
        for target in targets.iter() {
            let top = top_of(&dest, target);
            if !seen.insert(top.clone()) {
                continue;
            }
            let stage = staging(&dest, &top);
            if std::fs::symlink_metadata(&stage).is_err() {
                continue;
            }
            let name = top
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            match commit_staged_no_replace(&dest, &stage, &name).await {
                Ok(to) => tops.push(to.to_string_lossy().to_string()),
                Err(e) => {
                    failure = Some(format!("cannot name {}: {e}", dest.join(&name).display()));
                    break;
                }
            }
        }
    }
    let outcome = Outcome {
        ok: failure.is_none(),
        error: failure.clone(),
    };
    proto::write_frame(ctl_send, &outcome).await?;
    let moved = total.saturating_sub(resume.iter().sum());
    if failure.is_none() && moved >= SPEED_FROM_TRANSFER_MIN {
        inner.note_speed(
            &hello.id,
            rate(moved, started.elapsed().as_micros() as u64),
            EstimateSource::Transfer,
            rtt_ms(conn),
        );
    }
    let _ = ctl_send.finish();
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    inner.listener.progress(tid, total, total);
    if let Some(f) = failure {
        bail!(f);
    }
    Ok(tops)
}

/// Hardened offer path validation on top of [`proto::safe_parts`]: additionally rejects
/// backslashes (`\`), colons (`:`, Windows drive/ADS), DEL (`0x7f`), and any top-level name
/// whose Windows-trimmed, case-folded spelling ends with the staging suffix `.ferrying`.
pub(crate) fn safe_offer_parts(path: &str) -> Option<Vec<&str>> {
    let parts = proto::safe_parts(path)?;
    if parts.iter().any(|p| {
        p.contains(['\\', ':']) || p.chars().any(|c| (c as u32) < 32 || c == '\x7f')
    }) {
        return None;
    }
    if parts.first().is_some_and(|top| {
        top.trim_end_matches(['.', ' '])
            .to_ascii_lowercase()
            .ends_with(PART)
    }) {
        return None;
    }
    Some(parts)
}

/// Hardened local component name helper: guards ALL Windows reserved device names (including
/// trailing spaces before `.` and extended devices `CONIN$`, `CONOUT$`, `COM0`..`COM9`,
/// `LPT0`..`LPT9`, `COM¹`/`²`/`³`, `LPT¹`/`²`/`³`) and ensures no segment can collapse to `.`,
/// `..`, empty, or contain separators.
fn safe_local_name_with(mut s: String, check_windows_reserved: bool) -> String {
    if check_windows_reserved && proto::is_windows_reserved_name(&s) {
        s = format!("_{s}");
    }
    if s.is_empty() || matches!(s.as_str(), "." | "..") || s.contains(['/', '\\', '\0']) {
        "_".to_string()
    } else {
        s
    }
}

fn safe_local_name(part: &str) -> String {
    safe_local_name_with(proto::local_name(part), cfg!(windows))
}

#[cfg(unix)]
mod unix_fs {
    use std::ffi::{CString, OsStr, c_char, c_int, c_uint};
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use std::ffi::c_long;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
    type ModeT = u16;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly"
    )))]
    type ModeT = u32;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod sys {
        use std::ffi::{c_int, c_long};

        pub const O_RDONLY: c_int = 0;
        pub const O_WRONLY: c_int = 1;
        pub const O_RDWR: c_int = 2;
        pub const O_CREAT: c_int = 0o100;
        pub const O_CLOEXEC: c_int = 0o2_000_000;
        pub const O_NONBLOCK: c_int = 0o4_000;

        #[cfg(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))]
        pub const O_NOFOLLOW: c_int = 0o100_000;
        #[cfg(not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )))]
        pub const O_NOFOLLOW: c_int = 0o400_000;

        #[cfg(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))]
        pub const O_DIRECTORY: c_int = 0o40_000;
        #[cfg(not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )))]
        pub const O_DIRECTORY: c_int = 0o200_000;

        pub const AT_FDCWD: c_int = -100;
        pub const RENAME_NOREPLACE: u32 = 1;

        pub const ELOOP: c_int = 40;
        pub const ENOTDIR: c_int = 20;
        pub const ENOSYS: c_int = 38;
        pub const EOPNOTSUPP: c_int = 95;

        #[cfg(target_arch = "x86_64")]
        pub const SYS_RENAMEAT2: c_long = 316;
        #[cfg(target_arch = "x86")]
        pub const SYS_RENAMEAT2: c_long = 353;
        #[cfg(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "loongarch64"
        ))]
        pub const SYS_RENAMEAT2: c_long = 276;
        #[cfg(target_arch = "arm")]
        pub const SYS_RENAMEAT2: c_long = 382;
        #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
        pub const SYS_RENAMEAT2: c_long = 357;
        #[cfg(target_arch = "s390x")]
        pub const SYS_RENAMEAT2: c_long = 347;
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    mod sys {
        use std::ffi::c_int;

        pub const O_RDONLY: c_int = 0;
        pub const O_WRONLY: c_int = 1;
        pub const O_RDWR: c_int = 2;
        pub const O_CREAT: c_int = 0x0200;
        pub const O_CLOEXEC: c_int = 0x0100_0000;
        pub const O_NONBLOCK: c_int = 0x0004;
        pub const O_NOFOLLOW: c_int = 0x0100;
        pub const O_DIRECTORY: c_int = 0x0010_0000;
        pub const ELOOP: c_int = 62;
        pub const ENOTDIR: c_int = 20;
        #[cfg(target_os = "macos")]
        pub const RENAME_EXCL: u32 = 0x0000_0004;
        #[cfg(target_os = "macos")]
        pub const ENOSYS: c_int = 78;
        #[cfg(target_os = "macos")]
        pub const ENOTSUP: c_int = 45;
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    mod sys {
        use std::ffi::c_int;

        pub const O_RDONLY: c_int = 0;
        pub const O_WRONLY: c_int = 1;
        pub const O_RDWR: c_int = 2;
        pub const O_CREAT: c_int = 0x0200;
        #[cfg(target_os = "openbsd")]
        pub const O_CLOEXEC: c_int = 0x0001_0000;
        #[cfg(target_os = "netbsd")]
        pub const O_CLOEXEC: c_int = 0x0040_0000;
        #[cfg(not(any(target_os = "openbsd", target_os = "netbsd")))]
        pub const O_CLOEXEC: c_int = 0x0010_0000;
        pub const O_NONBLOCK: c_int = 0x0004;
        pub const O_NOFOLLOW: c_int = 0x0100;
        #[cfg(target_os = "netbsd")]
        pub const O_DIRECTORY: c_int = 0x0020_0000;
        #[cfg(not(target_os = "netbsd"))]
        pub const O_DIRECTORY: c_int = 0x0002_0000;
        pub const ELOOP: c_int = 62;
        pub const ENOTDIR: c_int = 20;
    }

    unsafe extern "C" {
        fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        fn openat(dirfd: c_int, path: *const c_char, oflag: c_int, ...) -> c_int;
        fn mkdirat(dirfd: c_int, path: *const c_char, mode: ModeT) -> c_int;
        fn unlinkat(dirfd: c_int, path: *const c_char, flags: c_int) -> c_int;
        fn symlinkat(target: *const c_char, newdirfd: c_int, linkpath: *const c_char) -> c_int;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        fn syscall(num: c_long, ...) -> c_long;
        #[cfg(target_os = "macos")]
        fn renamex_np(from: *const c_char, to: *const c_char, flags: c_uint) -> c_int;
    }

    fn cstring_from_os(s: &OsStr, label: &str) -> io::Result<CString> {
        CString::new(s.as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{label} contains NUL byte"),
            )
        })
    }

    fn strip_trailing_slashes(path: &Path) -> PathBuf {
        let bytes = path.as_os_str().as_bytes();
        let mut end = bytes.len();
        while end > 1 && bytes[end - 1] == b'/' {
            end -= 1;
        }
        PathBuf::from(OsStr::from_bytes(&bytes[..end]))
    }

    fn map_dir_open_err(err: io::Error, path: &Path) -> io::Error {
        if matches!(err.raw_os_error(), Some(code) if code == sys::ELOOP || code == sys::ENOTDIR) {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to traverse symlink or non-directory '{}'",
                    path.display()
                ),
            )
        } else {
            err
        }
    }

    /// Opens `dir` as a pinned directory fd (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`),
    /// stripping trailing `/` so POSIX never dereferences a directory symlink.
    pub(super) fn open_dir_nofollow(dir: &Path) -> io::Result<File> {
        let clean = strip_trailing_slashes(dir);
        let c_dir = cstring_from_os(clean.as_os_str(), "directory path")?;
        let fd = unsafe {
            open(
                c_dir.as_ptr(),
                sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW | sys::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(map_dir_open_err(io::Error::last_os_error(), dir));
        }
        // SAFETY: `fd` is a newly opened, owned file descriptor returned by `open`.
        Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    fn collect_normal_comps<'a>(dest: &Path, path: &'a Path) -> io::Result<Vec<&'a OsStr>> {
        let rel = path.strip_prefix(dest).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "staging path escapes destination root",
            )
        })?;
        let mut out = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => out.push(seg),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid staging path component",
                    ));
                }
            }
        }
        Ok(out)
    }

    fn split_staging_rel<'a>(
        dest: &Path,
        stage: &'a Path,
    ) -> io::Result<(Vec<&'a OsStr>, &'a OsStr)> {
        let mut comps = collect_normal_comps(dest, stage)?;
        let Some(leaf) = comps.pop() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty staging path",
            ));
        };
        Ok((comps, leaf))
    }

    fn create_staging_dirs_comps(dest: &Path, comps: &[&OsStr]) -> io::Result<File> {
        let mut cur = open_dir_nofollow(dest)?;
        let mut cur_path = dest.to_path_buf();
        for seg in comps {
            cur_path.push(seg);
            let c_seg = cstring_from_os(seg, "directory component")?;
            let rc = unsafe { mkdirat(cur.as_raw_fd(), c_seg.as_ptr(), 0o777 as ModeT) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::AlreadyExists {
                    return Err(err);
                }
            }
            let next_fd = unsafe {
                openat(
                    cur.as_raw_fd(),
                    c_seg.as_ptr(),
                    sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW | sys::O_CLOEXEC,
                )
            };
            if next_fd < 0 {
                return Err(map_dir_open_err(io::Error::last_os_error(), &cur_path));
            }
            // SAFETY: `next_fd` is a newly opened, owned file descriptor returned by `openat`.
            cur = File::from(unsafe { OwnedFd::from_raw_fd(next_fd) });
        }
        Ok(cur)
    }

    fn open_staging_dir_existing_comps(dest: &Path, comps: &[&OsStr]) -> io::Result<Option<File>> {
        let mut cur = match open_dir_nofollow(dest) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut cur_path = dest.to_path_buf();
        for seg in comps {
            cur_path.push(seg);
            let c_seg = cstring_from_os(seg, "directory component")?;
            let next_fd = unsafe {
                openat(
                    cur.as_raw_fd(),
                    c_seg.as_ptr(),
                    sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW | sys::O_CLOEXEC,
                )
            };
            if next_fd < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::NotFound {
                    return Ok(None);
                }
                return Err(map_dir_open_err(err, &cur_path));
            }
            // SAFETY: `next_fd` is a newly opened, owned file descriptor returned by `openat`.
            cur = File::from(unsafe { OwnedFd::from_raw_fd(next_fd) });
        }
        Ok(Some(cur))
    }

    /// Creates directories from `dest` down to `dir` step-by-step using `mkdirat` +
    /// `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and returns the pinned leaf
    /// directory fd.
    pub(super) fn create_staging_dirs_pinned(dest: &Path, dir: &Path) -> io::Result<File> {
        let comps = collect_normal_comps(dest, dir)?;
        create_staging_dirs_comps(dest, &comps)
    }

    /// Opens or creates a regular file `leaf` strictly inside an already-pinned `parent_fd` using
    /// `openat(..., O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)` and verifies `fstat` reports a
    /// plain regular file.
    pub(super) fn open_regular_in_dirfd(
        parent_fd: &File,
        leaf: &OsStr,
        create: bool,
        read: bool,
    ) -> io::Result<File> {
        let c_leaf = cstring_from_os(leaf, "filename")?;
        let access = if read { sys::O_RDWR } else { sys::O_WRONLY };
        let mut flags = access | sys::O_NOFOLLOW | sys::O_NONBLOCK | sys::O_CLOEXEC;
        if create {
            flags |= sys::O_CREAT;
        }
        let fd = if create {
            unsafe { openat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), flags, 0o600 as c_uint) }
        } else {
            unsafe { openat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), flags) }
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(sys::ELOOP) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to open symlink in staging path",
                ));
            }
            return Err(err);
        }
        // SAFETY: `fd` is a newly opened, owned file descriptor returned by `openat`.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let meta = file.metadata()?;
        if crate::trust::is_symlink_or_reparse_meta(&meta) || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to write non-regular file or symlink in staging path",
            ));
        }
        Ok(file)
    }

    /// Pins every intermediate directory from `dest` to `stage.parent()` via `mkdirat`/`openat`
    /// (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`) and opens `stage`'s leaf via `openat` against the
    /// pinned parent dirfd (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, mode `0o600`) + `fstat` check.
    pub(super) fn open_staging_file_rw_pinned(
        dest: &Path,
        stage: &Path,
        create: bool,
        read: bool,
    ) -> io::Result<File> {
        let (parent_comps, leaf) = split_staging_rel(dest, stage)?;
        let parent_fd = if create {
            create_staging_dirs_comps(dest, &parent_comps)?
        } else {
            open_staging_dir_existing_comps(dest, &parent_comps)?.ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "staging parent directory missing")
            })?
        };
        open_regular_in_dirfd(&parent_fd, leaf, create, read)
    }

    /// Reads the length of an existing staged regular file via pinned dirfd `openat` + `fstat`.
    pub(super) fn staged_regular_len_pinned(dest: &Path, stage: &Path) -> io::Result<Option<u64>> {
        let (parent_comps, leaf) = split_staging_rel(dest, stage)?;
        let Some(parent_fd) = open_staging_dir_existing_comps(dest, &parent_comps)? else {
            return Ok(None);
        };
        let c_leaf = cstring_from_os(leaf, "filename")?;
        let flags = sys::O_RDONLY | sys::O_NOFOLLOW | sys::O_NONBLOCK | sys::O_CLOEXEC;
        let fd = unsafe { openat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), flags) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            if err.raw_os_error() == Some(sys::ELOOP) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing symlink at staging path",
                ));
            }
            return Err(err);
        }
        // SAFETY: `fd` is a newly opened, owned file descriptor returned by `openat`.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let meta = file.metadata()?;
        if crate::trust::is_symlink_or_reparse_meta(&meta) || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "staging target is not a regular file",
            ));
        }
        Ok(Some(meta.len()))
    }

    /// Unlinks a staged file via `unlinkat` strictly inside its pinned parent dirfd.
    pub(super) fn unlink_staging_file_pinned(dest: &Path, stage: &Path) -> io::Result<()> {
        let (parent_comps, leaf) = split_staging_rel(dest, stage)?;
        let Some(parent_fd) = open_staging_dir_existing_comps(dest, &parent_comps)? else {
            return Ok(());
        };
        let c_leaf = cstring_from_os(leaf, "filename")?;
        let rc = unsafe { unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Creates a symbolic link inside `dest` via pinned `mkdirat`/`openat` + `symlinkat`.
    pub(super) fn symlink_staging_pinned(dest: &Path, target: &Path, to: &str) -> io::Result<()> {
        let (parent_comps, leaf) = split_staging_rel(dest, target)?;
        let parent_fd = create_staging_dirs_comps(dest, &parent_comps)?;
        let c_to = cstring_from_os(OsStr::new(to), "symlink target")?;
        let c_leaf = cstring_from_os(leaf, "symlink name")?;
        let rc = unsafe { symlinkat(c_to.as_ptr(), parent_fd.as_raw_fd(), c_leaf.as_ptr()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Verifies that `stage` stays under `dest` and no existing component along the chain is a
    /// symlink (or non-dir intermediate) via dirfd-pinned `openat(..., O_NOFOLLOW)`.
    #[cfg(test)]
    pub(super) fn verify_staging_chain_pinned(dest: &Path, stage: &Path) -> io::Result<()> {
        let (parent_comps, leaf) = split_staging_rel(dest, stage)?;
        let Some(parent_fd) = open_staging_dir_existing_comps(dest, &parent_comps)? else {
            return Ok(());
        };
        let c_leaf = cstring_from_os(leaf, "filename")?;
        let flags = sys::O_RDONLY | sys::O_NOFOLLOW | sys::O_NONBLOCK | sys::O_CLOEXEC;
        let fd = unsafe { openat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), flags) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(());
            }
            if err.raw_os_error() == Some(sys::ELOOP) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to traverse or overwrite symlink in staging path",
                ));
            }
            return Err(err);
        }
        // SAFETY: `fd` is a newly opened, owned file descriptor returned by `openat`.
        let _file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        Ok(())
    }

    /// Atomically renames `from` to `to` without replacing any existing file, directory, or
    /// symlink (`SYS_renameat2(..., RENAME_NOREPLACE)` on Linux/Android, `renamex_np(...,
    /// RENAME_EXCL)` on macOS). Never falls back to clobbering `rename`.
    pub(super) fn rename_no_replace_sync(
        from: &Path,
        to: &Path,
        is_regular: bool,
    ) -> io::Result<()> {
        let src = cstring_from_os(from.as_os_str(), "source path")?;
        let dst = cstring_from_os(to.as_os_str(), "destination path")?;

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let rc = unsafe {
                syscall(
                    sys::SYS_RENAMEAT2,
                    sys::AT_FDCWD as c_long,
                    src.as_ptr(),
                    sys::AT_FDCWD as c_long,
                    dst.as_ptr(),
                    sys::RENAME_NOREPLACE as c_long,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(code) if code == sys::ENOSYS || code == sys::EOPNOTSUPP
            ) {
                return super::rename_noreplace_fallback(from, to, is_regular);
            }
            return Err(err);
        }

        #[cfg(target_os = "macos")]
        {
            let rc = unsafe { renamex_np(src.as_ptr(), dst.as_ptr(), sys::RENAME_EXCL) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(code) if code == sys::ENOSYS || code == sys::ENOTSUP
            ) {
                return super::rename_noreplace_fallback(from, to, is_regular);
            }
            return Err(err);
        }

        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
        {
            let _ = (src, dst);
            super::rename_noreplace_fallback(from, to, is_regular)
        }
    }
}

/// Strictly non-clobbering fallback when `renameat2(RENAME_NOREPLACE)` / `renamex_np` returns
/// `ENOSYS | EOPNOTSUPP`: uses atomic `hard_link` + `unlink` for regular files ONLY, and returns
/// an explicit error for directories rather than ever falling back to clobbering `rename`.
#[cfg(unix)]
fn rename_noreplace_fallback(from: &Path, to: &Path, is_regular: bool) -> std::io::Result<()> {
    if !is_regular {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "atomic non-replacing directory rename is not supported by this filesystem",
        ));
    }
    std::fs::hard_link(from, to)?;
    if let Err(e) = std::fs::remove_file(from) {
        let _ = std::fs::remove_file(to);
        return Err(e);
    }
    Ok(())
}

#[cfg(unix)]
fn rename_no_replace_sync(from: &Path, to: &Path, is_regular: bool) -> std::io::Result<()> {
    unix_fs::rename_no_replace_sync(from, to, is_regular)
}

#[cfg(windows)]
fn rename_no_replace_sync(from: &Path, to: &Path, _is_regular: bool) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }
    let encode = |p: &Path| -> std::io::Result<Vec<u16>> {
        let mut wide: Vec<u16> = p.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path contains NUL",
            ));
        }
        wide.push(0);
        Ok(wide)
    };
    let src = encode(from)?;
    let dst = encode(to)?;
    // dwFlags = 0 (no MOVEFILE_REPLACE_EXISTING): never clobbers an existing file, dir, or reparse.
    let ok = unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), 0) };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Non-replacing rename that retries transient Windows antivirus/indexer locks without ever
/// falling back to a clobbering rename.
async fn rename_no_replace_retrying(
    from: &Path,
    to: &Path,
    is_regular: bool,
) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match rename_no_replace_sync(from, to, is_regular) {
            Err(e)
                if cfg!(windows)
                    && tries < 10
                    && (e.kind() == std::io::ErrorKind::PermissionDenied
                        || e.raw_os_error() == Some(32)) =>
            {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            r => return r,
        }
    }
}

/// Verifies `stage` stays under `dest` and that no existing path component from `dest` down to
/// `stage` (inclusive) is a symlink or reparse point, and no intermediate component is a non-dir.
#[cfg(any(not(unix), test))]
fn verify_staging_chain_nofollow(dest: &Path, stage: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        unix_fs::verify_staging_chain_pinned(dest, stage)
    }
    #[cfg(not(unix))]
    {
        let rel = stage.strip_prefix(dest).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "staging path escapes destination root",
            )
        })?;
        let comps: Vec<_> = rel.components().collect();
        if comps.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "empty staging path",
            ));
        }
        let mut cur = dest.to_path_buf();
        for (idx, comp) in comps.iter().enumerate() {
            match comp {
                std::path::Component::Normal(name) => cur.push(name),
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "invalid staging path component",
                    ));
                }
            }
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if crate::trust::is_symlink_or_reparse_meta(&meta) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "refusing to traverse or overwrite symlink in staging path",
                        ));
                    }
                    if idx + 1 < comps.len() && !meta.is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "staging ancestor is not a directory",
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// Creates directories from `dest` down to `dir` one component at a time, refusing to traverse
/// any pre-existing symlink or reparse point along the way. On Unix, walks with pinned `mkdirat` /
/// `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
fn create_staging_dirs_nofollow(dest: &Path, dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        unix_fs::create_staging_dirs_pinned(dest, dir).map(|_| ())
    }
    #[cfg(not(unix))]
    {
        if dir == dest {
            return Ok(());
        }
        let rel = dir.strip_prefix(dest).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "directory escapes destination root",
            )
        })?;
        let mut cur = dest.to_path_buf();
        for comp in rel.components() {
            match comp {
                std::path::Component::Normal(name) => cur.push(name),
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "invalid directory component",
                    ));
                }
            }
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if crate::trust::is_symlink_or_reparse_meta(&meta) || !meta.is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "refusing to traverse symlink or non-directory in staging tree",
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    match std::fs::create_dir(&cur) {
                        Ok(()) => {}
                        Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                            let meta = std::fs::symlink_metadata(&cur)?;
                            if crate::trust::is_symlink_or_reparse_meta(&meta) || !meta.is_dir() {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    "refusing to traverse symlink created concurrently",
                                ));
                            }
                        }
                        Err(ce) => return Err(ce),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn open_staging_file_rw_pinned(
    dest: &Path,
    stage: &Path,
    create: bool,
    read: bool,
) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        // `open_regular_rw_nofollow` is used on non-Unix targets and unit tests; keep it live for
        // `-D warnings` without ever falling back to path-based opens on Unix.
        let _ = crate::trust::open_regular_rw_nofollow
            as fn(&Path, bool) -> std::io::Result<std::fs::File>;
        unix_fs::open_staging_file_rw_pinned(dest, stage, create, read)
    }
    #[cfg(not(unix))]
    {
        let _ = read;
        if create {
            if let Some(dir) = stage.parent() {
                create_staging_dirs_nofollow(dest, dir)?;
            }
        }
        verify_staging_chain_nofollow(dest, stage)?;
        crate::trust::open_regular_rw_nofollow(stage, create)
    }
}

fn staged_regular_len_nofollow(dest: &Path, stage: &Path) -> std::io::Result<Option<u64>> {
    #[cfg(unix)]
    {
        unix_fs::staged_regular_len_pinned(dest, stage)
    }
    #[cfg(not(unix))]
    {
        verify_staging_chain_nofollow(dest, stage)?;
        match std::fs::symlink_metadata(stage) {
            Ok(m) if !crate::trust::is_symlink_or_reparse_meta(&m) && m.is_file() => {
                Ok(Some(m.len()))
            }
            Ok(_) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "staging target is not a regular file",
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

fn unlink_staging_file_pinned(dest: &Path, stage: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        unix_fs::unlink_staging_file_pinned(dest, stage)
    }
    #[cfg(not(unix))]
    {
        verify_staging_chain_nofollow(dest, stage)?;
        std::fs::remove_file(stage)
    }
}

/// Commits a staged top-level file or folder to a free name inside `dest` atomically without
/// clobbering any existing file, directory, or dangling symlink (`SYS_renameat2(...,
/// RENAME_NOREPLACE)` on Linux, `renamex_np(..., RENAME_EXCL)` on macOS, `MoveFileExW(..., 0)` on
/// Windows — zero silent clobber fallback).
async fn commit_staged_no_replace(
    dest: &Path,
    stage: &Path,
    base_name: &str,
) -> std::io::Result<PathBuf> {
    let meta = std::fs::symlink_metadata(stage)?;
    if crate::trust::is_symlink_or_reparse_meta(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to commit symlink at staging root",
        ));
    }
    let is_regular = meta.is_file();
    let (mut candidate_name, mut next_n) = next_free_name(dest, base_name);
    for _ in 0..10_000u32 {
        let to = dest.join(&candidate_name);
        match rename_no_replace_retrying(stage, &to, is_regular).await {
            Ok(()) => {
                let _ = crate::trust::sync_parent_dir(&to);
                return Ok(to);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                candidate_name = numbered(base_name, next_n);
                next_n = next_n.saturating_add(1);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate free destination name",
    ))
}

/// Where each item goes under `dest`, each name as this platform can store it ([`proto::local_name`]). A top-level name that is
/// already taken there (by a finished file or folder, not by an unfinished `.ferrying`) gets " (2)", " (3)"... before its extension, and
/// so does an item whose path differs from an earlier one only in letter case (they would be one file on NTFS and APFS).
pub fn targets(dest: &Path, items: &[Item]) -> Vec<PathBuf> {
    let mut renamed: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut taken: std::collections::HashSet<String> = std::collections::HashSet::new();
    items
        .iter()
        .map(|i| {
            let parts: Vec<String> = safe_offer_parts(&i.path)
                .unwrap_or_default()
                .into_iter()
                .map(safe_local_name)
                .collect();
            let top = parts
                .first()
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "_".to_string());
            let top_new = renamed
                .entry(top.to_lowercase())
                .or_insert_with(|| free_name(dest, &top))
                .clone();
            let mut p = dest.join(top_new);
            for rest in parts.iter().skip(1) {
                p.push(rest);
            }
            if !taken.insert(p.to_string_lossy().to_lowercase()) {
                // (an item whose path only differs in case from an earlier one: number its own name)
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let parent = p.parent().map(Path::to_path_buf).unwrap_or_default();
                for n in 2.. {
                    let candidate = parent.join(numbered(&name, n));
                    if (parts.len() > 1 || std::fs::symlink_metadata(&candidate).is_err())
                        && taken.insert(candidate.to_string_lossy().to_lowercase())
                    {
                        p = candidate;
                        break;
                    }
                }
            }
            p
        })
        .collect()
}

fn numbered(name: &str, n: u32) -> String {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    format!("{stem} ({n}){ext}")
}

fn next_free_name(dest: &Path, name: &str) -> (String, u32) {
    if std::fs::symlink_metadata(dest.join(name)).is_err() {
        return (name.to_string(), 2);
    }
    for n in 2..u32::MAX {
        let cand = numbered(name, n);
        if std::fs::symlink_metadata(dest.join(&cand)).is_err() {
            return (cand, n.saturating_add(1));
        }
    }
    (name.to_string(), 2)
}

fn free_name(dest: &Path, name: &str) -> String {
    next_free_name(dest, name).0
}

fn apply_attributes(file: &std::fs::File, target: &Path, item: &Item) {
    if let Some(ms) = item.mtime {
        let when = std::time::UNIX_EPOCH + Duration::from_millis(ms.max(0) as u64);
        if let Err(e) = file.set_modified(when) {
            log::info!("nearby: cannot set the time of {}: {e}", target.display());
        }
    }
    #[cfg(unix)]
    if let Some(mode) = item.mode {
        use std::os::unix::fs::PermissionsExt as _;
        // Strip SUID/SGID/sticky bits (0o7000) so a network peer can never plant privileged files.
        let safe_mode = mode & 0o0777;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(safe_mode));
    }
}

/// A received file keeps the sender's modification time and, on Unix, its safe permission bits
/// (SUID/SGID/sticky stripped, opened strictly via pinned dirfd `O_NOFOLLOW | O_NONBLOCK`).
fn keep_attributes_pinned(dest: &Path, stage: &Path, item: &Item) {
    let Ok(file) = open_staging_file_rw_pinned(dest, stage, false, true) else {
        return;
    };
    apply_attributes(&file, stage, item);
}

#[cfg(test)]
fn keep_attributes(target: &Path, item: &Item) {
    let Ok(file) = crate::trust::open_regular_rw_nofollow(target, false) else {
        return;
    };
    apply_attributes(&file, target, item);
}

/// Makes a received symbolic link, when its target stays inside the item it came with (a bundle's own links do); one that points
/// elsewhere, or absolutely, is left out. On Windows links are left out (making one needs a privilege most users don't have).
fn make_link(
    dest: &Path,
    target: &Path,
    to: &str,
    rel: &str,
    links: &std::collections::HashSet<&str>,
) {
    if !link_stays_inside_of(rel, to, links) {
        log::warn!("nearby: the link {rel} -> {to} points outside what was sent; left out");
        return;
    }
    #[cfg(unix)]
    {
        if let Err(e) = unix_fs::symlink_staging_pinned(dest, target, to) {
            log::warn!("nearby: cannot make the link {}: {e}", target.display());
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dest;
        log::info!(
            "nearby: the link {rel} -> {to} was left out (links are not made on this platform); target {}",
            target.display()
        );
    }
}

/// Whether a link at `rel` (a path of the offer) pointing at `to` lands inside the top-level item it came with. A link sent on its
/// own (at the top level) never does: its target is outside what was sent.
#[cfg(test)]
pub fn link_stays_inside(rel: &str, to: &str) -> bool {
    link_stays_inside_of(rel, to, &std::collections::HashSet::new())
}

/// [`link_stays_inside`], with the paths of the transfer's other links (`links`): a target that goes THROUGH one of them is refused.
/// The check is on the text, and a link on the way can lead anywhere, so `a/link/../..` was let through although it resolved outside
/// (a private security report; macOS only, links are not made on Windows).
///
/// The link's own place counts the same way: a link whose folder runs through another link of the transfer would be made
/// wherever that one points, and its target followed from there (a private security report; macOS only).
pub fn link_stays_inside_of(rel: &str, to: &str, links: &std::collections::HashSet<&str>) -> bool {
    use unicode_normalization::UnicodeNormalization as _;
    if to.is_empty()
        || to.starts_with('/')
        || to.contains([':', '\\'])
        || to.chars().any(|c| c.is_control() || c == '\x7f')
    {
        return false;
    }
    let Some(rel_parts) = safe_offer_parts(rel) else {
        return false;
    };
    let mut at: Vec<String> = rel_parts
        .into_iter()
        .map(|s| s.nfc().collect::<String>())
        .collect();
    at.pop();
    if at.is_empty() {
        return false;
    }
    // Pre-normalize link paths to NFC + lowercase to defeat macOS APFS/HFS+ NFC/NFD & case mismatch.
    let norm_links: std::collections::HashSet<String> = links
        .iter()
        .map(|l| l.nfc().collect::<String>().to_lowercase())
        .collect();
    let is_link = |path: &str| norm_links.contains(&path.nfc().collect::<String>().to_lowercase());
    if (1..=at.len()).any(|n| is_link(&at[..n].join("/"))) {
        return false;
    }
    let to_nfc: String = to.nfc().collect();
    let trailing_slash = to_nfc.ends_with('/');
    let parts: Vec<&str> = to_nfc
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    for (i, part) in parts.iter().enumerate() {
        match *part {
            ".." => {
                if at.len() <= 1 {
                    return false;
                }
                at.pop();
            }
            p => {
                at.push(p.to_string());
                // A link on the way (or at the end with a trailing `/` forcing directory deref):
                // what lies after it is not where the lexical path says.
                if i + 1 < parts.len() || trailing_slash {
                    if is_link(&at.join("/")) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// Where an item is written while it arrives: a top-level file as `<name>.ferrying`, and everything of a top-level folder under
/// `<folder>.ferrying/`. A broken transfer so leaves nothing that looks finished, and sending the same things again finds the parts
/// at the same place (the real name is still free) and goes on from there.
fn staging(dest: &Path, target: &Path) -> PathBuf {
    let rel = target.strip_prefix(dest).unwrap_or(target);
    let mut parts = rel.components();
    let Some(top) = parts.next() else {
        return part(target);
    };
    let mut name = top.as_os_str().to_owned();
    name.push(PART);
    let mut p = dest.join(name);
    p.extend(parts);
    p
}

/// The top-level item `target` belongs to (itself, for a top-level file).
fn top_of(dest: &Path, target: &Path) -> PathBuf {
    match target
        .strip_prefix(dest)
        .ok()
        .and_then(|r| r.components().next())
    {
        Some(top) => dest.join(top),
        None => target.to_path_buf(),
    }
}

fn part(target: &Path) -> PathBuf {
    suffixed(target, PART)
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

// ------------------------------------------------------------------------------------------------------------------------- speed test

/// How long each direction of a speed test is counted (the receiving side stops the stream then) and the most a side sends.
const SPEED_TIME: Duration = Duration::from_secs(2);
const SPEED_MAX: u64 = 512 << 20;
/// The start of each direction is not counted: QUIC's congestion control and Wi-Fi's rate are still ramping up. 200 ms was too short:
/// the direction measured first came out 15-25% lower than the same direction measured second (Windows and Mac, 2026-11-18).
const SPEED_WARMUP: Duration = Duration::from_millis(750);
/// The same device may test this one once in this long, and only this many tests run here at once.
pub(crate) const SPEED_SPACING: Duration = Duration::from_secs(10);
pub(crate) const SPEED_AT_ONCE: usize = 2;

fn rate(bytes: u64, micros: u64) -> u64 {
    if micros == 0 {
        0
    } else {
        (u128::from(bytes) * 1_000_000 / u128::from(micros)) as u64
    }
}

fn rtt_ms(conn: &quinn::Connection) -> u32 {
    conn.rtt().as_millis().min(u128::from(u32::MAX)) as u32
}

/// Runs a speed test with a device: up (this side sends, the other counts and reports), then down (the other side sends, this
/// one counts).
pub async fn speed_test(inner: Arc<Inner>, addrs: Vec<SocketAddr>, peer_id: String) -> SpeedResult {
    if !inner.begin_measuring(&peer_id) {
        return SpeedResult {
            error: Some("a speed test with the device is running".into()),
            ..Default::default()
        };
    }
    let r = speed_client(&inner, &addrs, &peer_id).await;
    inner.end_measuring(&peer_id);
    match r {
        Ok((up, down, rtt, id)) => {
            inner.note_speed(&id, up.min(down), EstimateSource::Measured, rtt);
            SpeedResult {
                ok: true,
                up_bps: up,
                down_bps: down,
                rtt_ms: rtt,
                error: None,
            }
        }
        Err(e) => {
            log::info!("nearby: speed test with {peer_id}: {e:#}");
            SpeedResult {
                ok: false,
                error: Some(format!("{e:#}")),
                ..Default::default()
            }
        }
    }
}

async fn speed_client(
    inner: &Arc<Inner>,
    addrs: &[SocketAddr],
    peer_id: &str,
) -> anyhow::Result<(u64, u64, u32, String)> {
    let conn = connect(inner, addrs, peer_id).await?;
    let fp = crate::tls::peer_fingerprint(&conn)
        .ok_or_else(|| anyhow!("the device showed no certificate"))?;
    let id = crate::identity::id_of(&fp);
    anyhow::ensure!(
        peer_id.is_empty() || crate::trust::ct_eq_bytes(id.as_bytes(), peer_id.as_bytes()),
        "another device answered at that address"
    );
    let (mut send, mut recv) = conn.open_bi().await?;
    let hello = Hello {
        proto: proto::PROTOCOL,
        id: inner.me.id.clone(),
        name: inner.cfg.name.clone(),
        os: inner.cfg.os.clone(),
        purpose: Purpose::Speed,
    };
    proto::write_frame(&mut send, &hello).await?;
    let answer: Answer = tokio::time::timeout(CONNECT, proto::read_frame(&mut recv))
        .await
        .map_err(|_| anyhow!("no answer from the device"))??;
    if !answer.accept {
        bail!(
            "{}",
            answer
                .reason
                .unwrap_or_else(|| "the device declined".into())
        );
    }
    // the round trip before the load: after it, the queues the test filled make it look several times longer
    let rtt = rtt_ms(&conn);
    blast(conn.open_uni().await?).await;
    let report: SpeedReport = tokio::time::timeout(SPEED_TIME * 3, proto::read_frame(&mut recv))
        .await
        .map_err(|_| anyhow!("the device did not report"))??;
    let stream = tokio::time::timeout(SPEED_TIME * 2, conn.accept_uni())
        .await
        .map_err(|_| anyhow!("the device sent nothing"))??;
    let (bytes, micros) = measure(stream).await?;
    let _ = send.finish();
    conn.close(0u32.into(), b"done");
    Ok((
        rate(report.bytes, report.micros),
        rate(bytes, micros),
        rtt,
        id,
    ))
}

/// The other side of a speed test: nothing is written to disk and nothing is asked; it is taken from the devices this one's
/// visibility admits, a few at a time.
async fn speed_serve(
    inner: &Arc<Inner>,
    conn: &quinn::Connection,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    peer_id: &str,
    fp: &str,
) -> anyhow::Result<()> {
    let _ = recv;
    let reason = if inner.visibility() == Visibility::Trusted && !inner.trusts(fp) {
        Some("the device only takes files from its trusted devices")
    } else if !inner.begin_speed_test(peer_id) {
        Some("the device is busy with another speed test")
    } else {
        None
    };
    if let Some(reason) = reason {
        proto::write_frame(
            send,
            &Answer {
                accept: false,
                reason: Some(reason.to_string()),
                resume: Vec::new(),
            },
        )
        .await?;
        // (the answer must arrive before the connection goes: the other side closes it once it has read it)
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
        return Ok(());
    }
    let r = async {
        proto::write_frame(
            send,
            &Answer {
                accept: true,
                reason: None,
                resume: Vec::new(),
            },
        )
        .await?;
        inner.note_rtt(peer_id, rtt_ms(conn));
        let stream = tokio::time::timeout(SPEED_TIME * 2, conn.accept_uni())
            .await
            .map_err(|_| anyhow!("nothing came"))??;
        let (bytes, micros) = measure(stream).await?;
        proto::write_frame(send, &SpeedReport { bytes, micros }).await?;
        blast(conn.open_uni().await?).await;
        let _ = tokio::time::timeout(SPEED_TIME * 3, conn.closed()).await;
        anyhow::Ok(())
    }
    .await;
    inner.end_speed_test(peer_id);
    r
}

/// Sends bytes that do not compress until the other side stops reading, or for a little longer than it counts, or `SPEED_MAX`.
async fn blast(mut s: quinn::SendStream) {
    let mut buf = vec![0u8; 64 << 10];
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for b in buf.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        b.copy_from_slice(&x.to_le_bytes()[..b.len()]);
    }
    let start = std::time::Instant::now();
    let mut sent = 0u64;
    while sent < SPEED_MAX
        && start.elapsed() < SPEED_WARMUP + SPEED_TIME + Duration::from_millis(500)
    {
        // (an error: the other side stopped reading, its time is up)
        if s.write_all(&buf).await.is_err() {
            return;
        }
        sent += buf.len() as u64;
    }
    let _ = s.finish();
}

/// Counts what arrives on a stream for `SPEED_TIME` from its first byte (then stops it), leaving out the warm-up: (bytes, µs).
async fn measure(mut s: quinn::RecvStream) -> anyhow::Result<(u64, u64)> {
    let begun = std::time::Instant::now();
    let mut first: Option<std::time::Instant> = None;
    let mut warm: Option<(std::time::Instant, u64)> = None;
    let mut total = 0u64;
    loop {
        let until = match first {
            Some(f) => f + SPEED_WARMUP + SPEED_TIME,
            None => begun + SPEED_TIME * 2,
        };
        match tokio::time::timeout(
            until.saturating_duration_since(std::time::Instant::now()),
            s.read_chunk(1 << 20, false),
        )
        .await
        {
            Ok(Ok(Some(c))) => {
                let now = std::time::Instant::now();
                let f = *first.get_or_insert(now);
                total += c.bytes.len() as u64;
                if warm.is_none() && now.duration_since(f) >= SPEED_WARMUP {
                    warm = Some((now, total));
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                let _ = s.stop(0u32.into());
                break;
            }
        }
    }
    let end = std::time::Instant::now();
    let Some(f) = first else {
        bail!("nothing arrived")
    };
    Ok(match warm {
        Some((t, b)) if total > b && end > t => {
            (total - b, end.duration_since(t).as_micros() as u64)
        }
        _ => (total, end.duration_since(f).as_micros().max(1) as u64),
    })
}

// ------------------------------------------------------------------------------------------------------------------------- pairing

/// Starts pairing with a device: both sides show the same code and both users confirm it.
pub async fn pair_with(
    inner: Arc<Inner>,
    addrs: Vec<SocketAddr>,
    peer_id: String,
    peer_name: String,
) {
    let r = async {
        let conn = connect(&inner, &addrs, &peer_id).await?;
        let fp = crate::tls::peer_fingerprint(&conn).ok_or_else(|| anyhow!("no certificate"))?;
        anyhow::ensure!(
            crate::trust::ct_eq_bytes(crate::identity::id_of(&fp).as_bytes(), peer_id.as_bytes()),
            "another device answered at that address"
        );
        let (mut send, mut recv) = conn.open_bi().await?;
        let hello = Hello {
            proto: proto::PROTOCOL,
            id: inner.me.id.clone(),
            name: inner.cfg.name.clone(),
            os: inner.cfg.os.clone(),
            purpose: Purpose::Pair,
        };
        proto::write_frame(&mut send, &hello).await?;
        pair(
            &inner, &conn, &mut send, &mut recv, &peer_id, &peer_name, &fp, true,
        )
        .await
    }
    .await;
    if let Err(e) = r {
        log::warn!("nearby: pairing with {peer_id}: {e:#}");
        inner.listener.paired(peer_id, false);
    }
}

/// Both sides of a pairing run this: show the code, wait for this side's user, tell the other side, hear its answer; both yes: trusted.
/// `outgoing`: this side opened the connection. When both devices started pairing at once, the one both pick goes on and the other
/// steps back without a word to the user ([`crate::crossing_winner`]).
#[allow(clippy::too_many_arguments)]
async fn pair(
    inner: &Arc<Inner>,
    conn: &quinn::Connection,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    peer_id: &str,
    peer_name: &str,
    fp: &str,
    outgoing: bool,
) -> anyhow::Result<()> {
    if inner.visibility() == Visibility::Off {
        conn.close(2u32.into(), b"not visible");
        bail!("not visible");
    }
    let code = crate::tls::pairing_code(conn).ok_or_else(|| anyhow!("no pairing code"))?;
    let Some((ticket, rx)) = inner.ask_pairing(peer_id, outgoing) else {
        log::info!(
            "nearby: pairing with {peer_id} started both ways at once; the other one goes on"
        );
        conn.close(3u32.into(), b"pairing crossed");
        return Ok(());
    };
    inner.listener.pairing_code(peer_id.to_string(), code);
    let mine = match tokio::time::timeout(DECISION, rx).await {
        Ok(Ok(yes)) => yes,
        // another pairing with the device took this one's place: it asks the user now
        Ok(Err(_)) => {
            log::info!("nearby: pairing with {peer_id} gave way to another one");
            conn.close(3u32.into(), b"pairing crossed");
            return Ok(());
        }
        Err(_) => {
            inner.end_pairing(peer_id, ticket);
            false
        }
    };
    proto::write_frame(send, &PairConfirm { ok: mine }).await?;
    let theirs: PairConfirm = tokio::time::timeout(DECISION, proto::read_frame(recv))
        .await
        .map_err(|_| anyhow!("no answer"))??;
    let _ = send.finish();
    let ok = mine && theirs.ok;
    if ok {
        inner.trust_device(peer_id, peer_name, fp);
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    inner.listener.paired(peer_id.to_string(), ok);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taken_names_get_a_number_and_folders_keep_their_inside() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"x").unwrap();
        std::fs::create_dir(dir.path().join("pics")).unwrap();
        let items = vec![
            Item {
                path: "a.txt".into(),
                size: 1,
                ..Default::default()
            },
            Item {
                path: "pics/1.jpg".into(),
                size: 1,
                ..Default::default()
            },
            Item {
                path: "pics/sub/2.jpg".into(),
                size: 1,
                ..Default::default()
            },
            Item {
                path: "new.bin".into(),
                size: 1,
                ..Default::default()
            },
        ];
        let t = targets(dir.path(), &items);
        assert_eq!(t[0], dir.path().join("a (2).txt"));
        assert_eq!(t[1], dir.path().join("pics (2)").join("1.jpg"));
        assert_eq!(t[2], dir.path().join("pics (2)").join("sub").join("2.jpg"));
        assert_eq!(t[3], dir.path().join("new.bin"));
    }

    #[test]
    fn paths_that_differ_only_in_case_do_not_land_on_one_file() {
        let dir = tempfile::tempdir().unwrap();
        let items = vec![
            Item {
                path: "Docs/Report.txt".into(),
                size: 1,
                ..Default::default()
            },
            Item {
                path: "Docs/report.txt".into(),
                size: 1,
                ..Default::default()
            },
            Item {
                path: "docs/other.txt".into(),
                size: 1,
                ..Default::default()
            },
        ];
        let t = targets(dir.path(), &items);
        assert_eq!(t[0], dir.path().join("Docs").join("Report.txt"));
        assert_eq!(t[1], dir.path().join("Docs").join("report (2).txt"));
        // (one top-level folder for both spellings of it)
        assert_eq!(t[2], dir.path().join("Docs").join("other.txt"));
        let top = vec![
            Item {
                path: "A.txt".into(),
                ..Default::default()
            },
            Item {
                path: "a.txt".into(),
                ..Default::default()
            },
        ];
        let t = targets(dir.path(), &top);
        assert_eq!(
            t,
            vec![dir.path().join("A.txt"), dir.path().join("A (2).txt")]
        );
    }

    #[test]
    fn links_must_stay_inside_what_was_sent() {
        assert!(link_stays_inside(
            "App.app/Contents/Frameworks/Lib",
            "Versions/Current/Lib"
        ));
        assert!(link_stays_inside("App.app/Contents/x", "../Resources/y"));
        assert!(!link_stays_inside("App.app/x", "../../etc/passwd"));
        assert!(!link_stays_inside("App.app/x", "../Other.app"));
        assert!(!link_stays_inside("lonely-link", "target"));
        assert!(!link_stays_inside("App.app/x", "/etc/passwd"));
        assert!(!link_stays_inside("App.app/x", "C:/Windows"));
        // a private security report: through another link of the same transfer, then up
        let links: std::collections::HashSet<&str> = ["App.app/a/l"].into_iter().collect();
        assert!(
            !link_stays_inside_of("App.app/x", "a/l/../../y", &links),
            "through the link a/l"
        );
        assert!(
            !link_stays_inside_of("App.app/x", "a/L/../../y", &links),
            "case-variant through the link a/l"
        );
        assert!(
            link_stays_inside_of("App.app/x", "a/l", &links),
            "a link to the link itself is fine"
        );
        assert!(
            link_stays_inside_of("App.app/x", "a/m/../y", &links),
            "another folder on the way is fine"
        );
        // the link's own folder runs through another link: it would be made wherever that one points
        let chain: std::collections::HashSet<&str> =
            ["Top/x/l1", "Top/x/l1/l2"].into_iter().collect();
        assert!(
            link_stays_inside_of("Top/x/l1", "..", &chain),
            "the first link itself stays inside"
        );
        assert!(
            !link_stays_inside_of("Top/x/l1/l2", "../..", &chain),
            "made through l1"
        );
        assert!(
            !link_stays_inside_of("Top/X/L1/l2/l3", "a", &chain),
            "case-variant, deeper"
        );
    }

    #[test]
    fn adversarial_offer_paths_and_symlink_escapes_rejected() {
        for bad in [
            "",
            "/etc/passwd",
            "../escape",
            "a/../../escape",
            "a/./b",
            "a//b",
            r"..\escape",
            r"a\..\b",
            "C:evil.txt",
            "a/file:ads",
            "a\0b",
            "a/\x7fb",
            "evil.ferrying",
            "evil.ferrying/x",
        ] {
            assert_eq!(safe_offer_parts(bad), None, "must reject {bad:?}");
        }

        // Symlink confinement adversarial cases:
        // 1. Malformed `rel` containing `..` must never inflate depth `at.len()`.
        assert!(!link_stays_inside("App.app/a/b/../../x", "../../../etc/passwd"));
        assert!(!link_stays_inside("App.app/./x", "y"));
        // 2. Control characters / NUL in target `to` must be rejected.
        assert!(!link_stays_inside("App.app/x", "a\0/../../etc/passwd"));
        assert!(!link_stays_inside("App.app/x", "a\nb"));
        // 3. Unicode NFC vs NFD mismatch must not bypass intermediate link check (APFS/HFS+).
        let nfc_links: std::collections::HashSet<&str> =
            ["App.app/caf\u{00e9}"].into_iter().collect();
        assert!(
            !link_stays_inside_of("App.app/x", "cafe\u{0301}/../../etc/passwd", &nfc_links),
            "NFD spelling of NFC link must still be caught"
        );
        // 4. Trailing slash forcing directory dereference through a link.
        let links: std::collections::HashSet<&str> = ["App.app/a/l"].into_iter().collect();
        assert!(!link_stays_inside_of("App.app/x", "a/l/", &links));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn adversarial_staging_symlink_escape_dangling_clobber_suid_and_fifo() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();

        // 1. Pre-existing symlink inside `<folder>.ferrying` must be refused by staging helpers.
        let stage_top = dir.path().join("Bundle.ferrying");
        std::fs::create_dir(&stage_top).unwrap();
        std::os::unix::fs::symlink(outside.path(), stage_top.join("sub")).unwrap();
        let evil_stage = stage_top.join("sub").join("pwn.txt");
        assert!(verify_staging_chain_nofollow(dir.path(), &evil_stage).is_err());
        assert!(create_staging_dirs_nofollow(dir.path(), &stage_top.join("sub")).is_err());

        // 2. Dangling symlink at destination must NOT be clobbered by free_name / commit_staged_no_replace.
        let dangling = dir.path().join("report.txt");
        std::os::unix::fs::symlink(outside.path().join("nonexistent_target"), &dangling).unwrap();
        assert_eq!(free_name(dir.path(), "report.txt"), "report (2).txt");

        let staged_file = dir.path().join("report.txt.ferrying");
        std::fs::write(&staged_file, b"payload").unwrap();
        let committed = commit_staged_no_replace(dir.path(), &staged_file, "report.txt")
            .await
            .unwrap();
        assert_eq!(committed, dir.path().join("report (2).txt"));
        assert!(
            std::fs::symlink_metadata(&dangling)
                .unwrap()
                .file_type()
                .is_symlink(),
            "dangling symlink must not be clobbered"
        );
        assert!(!outside.path().join("nonexistent_target").exists());

        // 3. keep_attributes must strip SUID/SGID/sticky bits (0o6755 -> 0o0755) and refuse symlinks.
        let regular = dir.path().join("bin.sh");
        std::fs::write(&regular, b"#!/bin/sh\n").unwrap();
        let suid_item = Item {
            path: "bin.sh".into(),
            mode: Some(0o6755),
            ..Default::default()
        };
        keep_attributes(&regular, &suid_item);
        let actual_mode = std::fs::symlink_metadata(&regular)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(actual_mode, 0o0755, "SUID/SGID/sticky bits must be stripped");

        let sym_target = dir.path().join("sym_to_victim");
        std::os::unix::fs::symlink(&victim, &sym_target).unwrap();
        let before_mode = std::fs::symlink_metadata(&victim)
            .unwrap()
            .permissions()
            .mode();
        keep_attributes(
            &sym_target,
            &Item {
                path: "sym".into(),
                mode: Some(0o0777),
                ..Default::default()
            },
        );
        assert_eq!(
            std::fs::symlink_metadata(&victim)
                .unwrap()
                .permissions()
                .mode(),
            before_mode,
            "keep_attributes must never chmod through a symlink"
        );

        // 4. collect() must skip FIFOs so a transfer never blocks on a named pipe.
        let fifo_dir = dir.path().join("with_fifo");
        std::fs::create_dir(&fifo_dir).unwrap();
        std::fs::write(fifo_dir.join("ok.txt"), b"hi").unwrap();
        let fifo = fifo_dir.join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let (collected_items, _) = collect(&[fifo_dir]).unwrap();
        assert_eq!(collected_items.len(), 1);
        assert_eq!(collected_items[0].path, "with_fifo/ok.txt");
    }

    #[test]
    fn adversarial_ferrying_case_trailing_dot_space_and_windows_device_space_bypasses() {
        for bypass in [
            "docs.FERRYING",
            "docs.FERRYING/evil.txt",
            "docs.Ferrying/sub/evil.txt",
            "docs.ferrying.",
            "docs.ferrying./evil.txt",
            "docs.ferrying /evil.txt",
            "docs.FERRYING. . /evil.txt",
            "docs.ferrying.../evil.txt",
        ] {
            assert_eq!(
                safe_offer_parts(bypass),
                None,
                "safe_offer_parts must reject .ferrying collision variant {bypass:?}"
            );
        }
        assert!(safe_offer_parts("docs.ferrying.txt").is_some());
        assert!(safe_offer_parts("docs/inner.ferrying").is_some());

        // Windows reserved device names with trailing spaces before `.` must be neutralized by
        // both `proto::local_name_windows` and `safe_local_name_with`.
        for evil in [
            "CON .txt",
            "NUL .bin",
            "AUX .txt",
            "PRN .doc",
            "COM0 .log",
            "COM1 .log",
            "COM9 .dat",
            "LPT0 .dat",
            "LPT9 .dat",
            "CONIN$ .txt",
            "CONOUT$ .bin",
            "COM¹ .txt",
            "COM² .txt",
            "COM³ .txt",
            "LPT¹ .dat",
            "LPT² .dat",
            "LPT³ .dat",
        ] {
            let from_proto = safe_local_name_with(proto::local_name_windows(evil), true);
            assert!(
                from_proto.starts_with('_'),
                "safe_local_name(proto::local_name_windows({evil:?})) must prefix '_', got {from_proto:?}"
            );
            // Even if passed directly without proto pre-sanitization, safe_local_name_with catches it.
            let direct = safe_local_name_with(evil.to_string(), true);
            assert!(
                direct.starts_with('_'),
                "safe_local_name_with({evil:?}, true) must prefix '_', got {direct:?}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn adversarial_dirfd_pinned_staging_and_atomic_directory_noreplace_commit() {
        use std::ffi::OsStr;
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        // 1. Intermediate-dir symlink swap TOCTOU defeated by dirfd pinning:
        //    pin `Bundle.ferrying/sub`, then swap `sub` -> symlink to `outside`, then open leaf
        //    through the pinned dirfd. Bytes MUST stay inside the original dir inode, never `outside`.
        let sub_dir = dir.path().join("Bundle.ferrying").join("sub");
        let parent_fd = unix_fs::create_staging_dirs_pinned(dir.path(), &sub_dir).unwrap();

        let sub_moved = dir.path().join("Bundle.ferrying").join("sub_orig");
        std::fs::rename(&sub_dir, &sub_moved).unwrap();
        std::os::unix::fs::symlink(outside.path(), &sub_dir).unwrap();

        let mut pinned_file =
            unix_fs::open_regular_in_dirfd(&parent_fd, OsStr::new("pwn.txt"), true, false).unwrap();
        pinned_file.write_all(b"confined").unwrap();
        drop(pinned_file);

        assert!(
            !outside.path().join("pwn.txt").exists(),
            "swapping intermediate dir to symlink must NEVER escape dest"
        );
        assert_eq!(std::fs::read(sub_moved.join("pwn.txt")).unwrap(), b"confined");
        let mode = std::fs::symlink_metadata(sub_moved.join("pwn.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "newly staged files must be created with 0o600");

        // Fresh pinned open through the now-symlinked `sub` must fail closed.
        let err = open_staging_file_rw_pinned(dir.path(), &sub_dir.join("pwn2.txt"), true, false)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!outside.path().join("pwn2.txt").exists());

        // Leaf FIFO and leaf symlink must both be rejected without blocking or following.
        let leaf_fifo = dir.path().join("fifo.ferrying");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&leaf_fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(open_staging_file_rw_pinned(dir.path(), &leaf_fifo, true, false).is_err());
        assert!(open_staging_file_rw_pinned(dir.path(), &leaf_fifo, true, true).is_err());

        let leaf_sym = dir.path().join("sym.ferrying");
        std::os::unix::fs::symlink(outside.path().join("escape.txt"), &leaf_sym).unwrap();
        let sym_err =
            open_staging_file_rw_pinned(dir.path(), &leaf_sym, true, false).unwrap_err();
        assert_eq!(sym_err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!outside.path().join("escape.txt").exists());

        // 2. Atomic directory commit with RENAME_NOREPLACE (even against an EMPTY existing dir,
        //    which plain rename(2) would silently clobber!) and dangling symlinks.
        let empty_existing_dir = dir.path().join("Docs");
        std::fs::create_dir(&empty_existing_dir).unwrap();
        let staged_dir = dir.path().join("Docs.ferrying");
        std::fs::create_dir(&staged_dir).unwrap();
        std::fs::write(staged_dir.join("new.txt"), b"incoming").unwrap();

        let direct_err = rename_no_replace_sync(&staged_dir, &empty_existing_dir, false)
            .unwrap_err();
        assert_eq!(
            direct_err.kind(),
            std::io::ErrorKind::AlreadyExists,
            "renameat2(RENAME_NOREPLACE) must refuse overwriting even an empty directory"
        );
        assert!(
            std::fs::read_dir(&empty_existing_dir)
                .unwrap()
                .next()
                .is_none(),
            "existing empty directory must remain untouched"
        );

        let committed_dir = commit_staged_no_replace(dir.path(), &staged_dir, "Docs")
            .await
            .unwrap();
        assert_eq!(committed_dir, dir.path().join("Docs (2)"));
        assert_eq!(std::fs::read(committed_dir.join("new.txt")).unwrap(), b"incoming");
        assert!(empty_existing_dir.is_dir());

        // 3. Fallback path (used on ENOSYS | EOPNOTSUPP): MUST error explicitly for directories
        //    (zero clobber fallback!) and use atomic hard_link + unlink for regular files only.
        let fb_dir_src = dir.path().join("FallbackDir.ferrying");
        let fb_dir_dst = dir.path().join("FallbackDir");
        std::fs::create_dir(&fb_dir_src).unwrap();
        let fb_dir_err = rename_noreplace_fallback(&fb_dir_src, &fb_dir_dst, false).unwrap_err();
        assert_eq!(fb_dir_err.kind(), std::io::ErrorKind::Unsupported);
        assert!(fb_dir_src.is_dir() && !fb_dir_dst.exists());

        let fb_file_src = dir.path().join("fb.txt.ferrying");
        let fb_file_existing = dir.path().join("fb_existing.txt");
        let fb_file_free = dir.path().join("fb_free.txt");
        std::fs::write(&fb_file_src, b"fb-data").unwrap();
        std::fs::write(&fb_file_existing, b"keep-me").unwrap();
        assert_eq!(
            rename_noreplace_fallback(&fb_file_src, &fb_file_existing, true)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&fb_file_existing).unwrap(), b"keep-me");
        rename_noreplace_fallback(&fb_file_src, &fb_file_free, true).unwrap();
        assert!(!fb_file_src.exists());
        assert_eq!(std::fs::read(&fb_file_free).unwrap(), b"fb-data");
    }

    #[test]
    fn ticker_guard_sets_stop_flag_on_drop() {
        let flag = Arc::new(AtomicBool::new(false));
        {
            let _guard = TickerGuard(flag.clone());
            assert!(!flag.load(Ordering::Relaxed));
        }
        assert!(flag.load(Ordering::Relaxed));
    }
}
