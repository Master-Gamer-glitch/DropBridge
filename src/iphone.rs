//! Android → iPhone. Each iPhone this Mac has reached over AWDL also shows up in Android's Quick
//! Share, as its own receiver (an extra `RQS` under the iPhone's name). What an Android device
//! sends there goes on to the iPhone over AirDrop. For files the iPhone's AirDrop prompt decides
//! before the Quick Share transfer is accepted; links and text are only readable after accepting,
//! so those are accepted first and then offered to the iPhone.

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rqs_lib::channel::{ChannelAction, ChannelDirection, ChannelMessage, TransferType};
use rqs_lib::{DeviceType, RqsConfig, State, TransferMetadata, RQS};
use tokio::sync::{broadcast, oneshot, watch};
use tokio::task::JoinHandle;

use crate::airdrop_send::{self, Event, FileInfo, Offer, Sender, Session, Target};
use crate::sharing;

/// How long a wake-up scan runs; iPhones advertise for a while after it.
const WAKE_FOR: Duration = Duration::from_secs(10);
/// Background scans find iPhones that came into reach; transfers wake them on demand.
const WAKE_EVERY: Duration = Duration::from_secs(120);
/// How long to wait for a woken iPhone before giving up on a transfer.
const WAKE_WAIT: Duration = Duration::from_secs(20);
/// An iPhone that stopped advertising stays in Quick Share this long (it's usually still near).
const FORGET: Duration = Duration::from_secs(3600);

/// One iPhone shown in Quick Share. Its AirDrop id changes every few minutes but its AWDL
/// address doesn't, so bridges are keyed by address.
struct Bridge {
    name: String,
    rqs: RQS,
    /// None while the iPhone isn't advertising; a transfer then wakes it.
    target: watch::Sender<Option<Target>>,
    relay: JoinHandle<()>,
    dir: PathBuf,
    quiet_since: Option<Instant>,
}

impl Bridge {
    async fn stop(mut self) {
        self.relay.abort();
        self.rqs.stop().await; // unregisters it from Quick Share
        let _ = tokio::fs::remove_dir_all(&self.dir).await;
    }
}

/// Bridges iPhones until `shutdown` fires.
pub async fn run(sender: Sender, spool: PathBuf, mut shutdown: oneshot::Receiver<()>) {
    let mut events = match airdrop_send::browse(|_| false) {
        Ok(events) => events,
        Err(e) => return log::warn!("not looking for iPhones: {e:#}"),
    };
    let mut bridges: HashMap<Ipv6Addr, Bridge> = HashMap::new();
    let mut ids: HashMap<String, Ipv6Addr> = HashMap::new();
    let mut tick = tokio::time::interval(WAKE_EVERY);
    loop {
        let event = tokio::select! {
            _ = &mut shutdown => break,
            _ = crate::airdrop::NEARBY_SEEN.notified() => {
                // An iPhone just AirDropped here, so it's near: list it, once its upload is done.
                tokio::spawn(async {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    sharing::wake(WAKE_FOR).await;
                });
                continue;
            }
            _ = tick.tick() => {
                tokio::spawn(sharing::wake(WAKE_FOR));
                let gone: Vec<_> = bridges.iter().filter(|(_, b)| b.quiet_since.is_some_and(|t| t.elapsed() > FORGET)).map(|(ip, _)| *ip).collect();
                for ip in gone {
                    let b = bridges.remove(&ip).expect("listed above");
                    log::info!("{} (iPhone) left", b.name);
                    b.stop().await;
                }
                continue;
            }
            event = events.recv() => match event {
                Some(event) => event,
                None => break,
            },
        };
        match event {
            Event::Found(target) => {
                let ip = *target.addr.ip();
                ids.insert(target.id.clone(), ip);
                if let Some(b) = bridges.get_mut(&ip) {
                    b.quiet_since = None;
                    b.target.send_replace(Some(target));
                    continue;
                }
                match start(&sender, target, &spool).await {
                    Ok(b) => {
                        // Same iPhone under a new address: drop the old entry.
                        let old: Vec<_> = bridges.iter().filter(|(_, o)| o.name == b.name && o.quiet_since.is_some()).map(|(ip, _)| *ip).collect();
                        for ip in old {
                            bridges.remove(&ip).expect("listed above").stop().await;
                        }
                        log::info!("{} (iPhone) is now in Quick Share", b.name);
                        bridges.insert(ip, b);
                    }
                    Err(e) => log::warn!("could not bridge iPhone at {ip}: {e:#}"),
                }
            }
            Event::Lost { id } => {
                if let Some(b) = ids.remove(&id).and_then(|ip| bridges.get_mut(&ip)) {
                    log::debug!("{} (iPhone) stopped advertising; it stays in Quick Share", b.name);
                    b.quiet_since = Some(Instant::now());
                    b.target.send_replace(None);
                }
            }
        }
    }
    for (_, b) in bridges.drain() {
        b.stop().await;
    }
}

/// Starts a Quick Share receiver for `target`. iPhones answer our /Discover but usually without
/// a name, so use the name it gave when it AirDropped through this Mac, else "🐧 iPhone".
async fn start(sender: &Sender, target: Target, spool: &Path) -> Result<Bridge> {
    let told = airdrop_send::discover(sender, &target).await?;
    let ip = *target.addr.ip();
    let name = told.or_else(|| crate::airdrop::seen_name(ip.into())).unwrap_or_else(|| "🐧 iPhone".into());
    let name = crate::airdrop::sender_name(&name); // Android drops overlong names
    let dir = spool.join(&target.id);
    let mut rqs = RQS::new_with(RqsConfig {
        device_name: Some(name.clone()),
        device_type: DeviceType::Phone,
        download_path: Some(dir.clone()),
        endpoint_id: Some(endpoint_id(ip)),
        ..Default::default()
    });
    rqs.run().await?;
    let (target, rx) = watch::channel(Some(target));
    let relay = tokio::spawn(relay(rqs.message_sender.clone(), sender.clone(), rx, name.clone()));
    Ok(Bridge { name, rqs, target, relay, dir, quiet_since: None })
}

/// Stable per iPhone (from its address), so Android keeps one entry.
fn endpoint_id(ip: Ipv6Addr) -> [u8; 4] {
    let mut out = [0u8; 4];
    out.copy_from_slice(format!("{:04x}", u128::from(ip) as u16).as_bytes());
    out
}

/// The iPhone's current AirDrop target, waking it first if it has gone quiet.
async fn reachable(target: &mut watch::Receiver<Option<Target>>) -> Result<Target> {
    tokio::spawn(sharing::wake(WAKE_FOR)); // also keeps an advertising iPhone awake
    let t = tokio::time::timeout(WAKE_WAIT, target.wait_for(Option::is_some)).await;
    let t = t.ok().and_then(|t| t.ok()).context("the iPhone didn't wake up for AirDrop (is it unlocked, with AirDrop on Everyone?)")?;
    Ok(t.clone().expect("waited for Some"))
}

/// Asks the iPhone, waking it first.
async fn ask(target: &mut watch::Receiver<Option<Target>>, sender: &Sender, service: Option<String>, from: &str, offer: &Offer) -> Result<(bool, Session)> {
    let t = reachable(target).await?;
    let mut session = Session::new(sender, &t).as_service(service);
    Ok((session.ask(from, offer).await?, session))
}

/// A file transfer the iPhone accepted: the AirDrop session to upload on, and where the files land.
type Accepted = HashMap<String, (Session, Vec<PathBuf>)>;

/// Answers consent requests for one iPhone's Quick Share entry and forwards what arrives.
async fn relay(msgs: broadcast::Sender<ChannelMessage>, sender: Sender, target: watch::Receiver<Option<Target>>, iphone: String) {
    let mut rx = msgs.subscribe();
    let accepted: Arc<Mutex<Accepted>> = Arc::default();
    // One transfer per iPhone at a time: AirDrop shows one prompt, and the spool stays small.
    let busy = Arc::new(AtomicBool::new(false));
    loop {
        let m = match rx.recv().await {
            Ok(m) => m,
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(_) => return,
        };
        if m.direction != ChannelDirection::LibToFront || m.rtype != Some(TransferType::Inbound) {
            continue;
        }
        let meta = m.meta.clone().unwrap_or_default();
        let from = meta.source.as_ref().map_or("An Android device".to_string(), |s| crate::airdrop::sender_name(&s.name));
        match m.state {
            Some(State::WaitingForUserConsent) => {
                if busy.swap(true, Ordering::AcqRel) {
                    log::info!("{from} → {iphone}: declined, another transfer to it is running");
                    answer(&msgs, &m.id, false);
                    continue;
                }
                let Some(details) = meta.file_details.clone() else {
                    if meta.text_description.is_some() {
                        tokio::spawn(sharing::wake(WAKE_FOR)); // wake it while the text comes in
                        answer(&msgs, &m.id, true); // the text itself only arrives after accepting
                    } else {
                        answer(&msgs, &m.id, false);
                        busy.store(false, Ordering::Release);
                    }
                    continue;
                };
                let (msgs, accepted, busy) = (msgs.clone(), accepted.clone(), busy.clone());
                let (sender, mut target, iphone) = (sender.clone(), target.clone(), iphone.clone());
                tokio::spawn(async move {
                    let offer = Offer::Files(details.iter().map(|f| FileInfo::new(&f.name, f.size)).collect());
                    let asked = async {
                        log::info!("{from} → {iphone}: asking the iPhone about {} file(s)", details.len());
                        ask(&mut target, &sender, service(&m.id), &from, &offer).await
                    };
                    let ok = match asked.await {
                        Ok((true, session)) => {
                            let paths = details.iter().map(|f| PathBuf::from(&f.destination)).collect();
                            accepted.lock().unwrap().insert(m.id.clone(), (session, paths));
                            true
                        }
                        Ok((false, _)) => {
                            log::info!("{from} → {iphone}: declined on the iPhone");
                            false
                        }
                        Err(e) => {
                            log::warn!("{from} → {iphone}: {e:#}");
                            false
                        }
                    };
                    if !ok {
                        busy.store(false, Ordering::Release);
                    }
                    answer(&msgs, &m.id, ok);
                });
            }
            Some(State::Finished) => {
                let files = accepted.lock().unwrap().remove(&m.id);
                let (sender, mut target, iphone, busy) = (sender.clone(), target.clone(), iphone.clone(), busy.clone());
                tokio::spawn(async move {
                    let sent = async {
                        if files.is_some() {
                            return finish(files, &meta, None, &from).await;
                        }
                        finish(None, &meta, Some((&mut target, &sender, service(&m.id))), &from).await
                    };
                    match sent.await {
                        Ok(()) => log::info!("{from} → {iphone}: sent"),
                        Err(e) => log::warn!("{from} → {iphone}: {e:#}"),
                    }
                    busy.store(false, Ordering::Release);
                });
            }
            Some(State::Rejected | State::Cancelled | State::Disconnected) => {
                if let Some((_, paths)) = accepted.lock().unwrap().remove(&m.id) {
                    remove(&paths);
                }
                busy.store(false, Ordering::Release);
            }
            _ => {}
        }
    }
}

/// After Quick Share delivered to the Mac: upload accepted files, or offer the link or text.
type AskWith<'a> = (&'a mut watch::Receiver<Option<Target>>, &'a Sender, Option<String>);

async fn finish(files: Option<(Session, Vec<PathBuf>)>, meta: &TransferMetadata, asker: Option<AskWith<'_>>, from: &str) -> Result<()> {
    if let Some((mut session, paths)) = files {
        let sent = session.upload(&paths).await;
        remove(&paths);
        return sent;
    }
    let (target, sender, service) = asker.context("nothing to send")?;
    let text = meta.text_payload.clone().unwrap_or_default();
    match meta.text_type.as_ref().map(|t| format!("{t:?}")).as_deref() {
        Some("Url") => {
            if !ask(target, sender, service, from, &Offer::Links(vec![text.trim().to_string()])).await?.0 {
                bail!("link declined on the iPhone");
            }
            Ok(())
        }
        Some("Text") => {
            // AirDrop takes text as a file; the iPhone opens it in a viewer it can copy from.
            let dir = std::env::temp_dir().join(format!("dropbridge-text-{}", std::process::id()));
            tokio::fs::create_dir_all(&dir).await?;
            let path = dir.join("Text.txt");
            tokio::fs::write(&path, text).await?;
            let result = async {
                let (ok, mut session) = ask(target, sender, service, from, &Offer::Files(vec![FileInfo::from_path(&path)?])).await?;
                if !ok {
                    bail!("text declined on the iPhone");
                }
                session.upload(&[path.clone()]).await
            }
            .await;
            let _ = tokio::fs::remove_dir_all(&dir).await;
            result
        }
        other => bail!("can't forward {other:?} to an iPhone"),
    }
}

/// The Android sender's own AirDrop service on this Mac (transfer ids are "ip:port").
fn service(transfer: &str) -> Option<String> {
    let tag = crate::airdrop::tag(transfer.rsplit_once(':')?.0);
    if tag.is_none() {
        log::info!("{transfer} isn't in AirDrop on this Mac; the iPhone may refuse the transfer");
    }
    tag
}

fn remove(paths: &[PathBuf]) {
    for p in paths {
        let _ = std::fs::remove_file(p);
    }
}

fn answer(msgs: &broadcast::Sender<ChannelMessage>, id: &str, accept: bool) {
    let action = if accept { ChannelAction::AcceptTransfer } else { ChannelAction::RejectTransfer };
    let _ = msgs.send(ChannelMessage { id: id.to_string(), direction: ChannelDirection::FrontToLib, action: Some(action), ..Default::default() });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_ids() {
        assert_eq!(&endpoint_id("fe80::f041:d4ff:fe94:1694".parse().unwrap()), b"1694");
        assert_eq!(&endpoint_id("fe80::1".parse().unwrap()), b"0001");
    }
}
