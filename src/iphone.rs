//! Android → iPhone. Each iPhone this Mac can reach over AWDL also shows up in Android's Quick
//! Share, as its own receiver (an extra `RQS` under the iPhone's name). What an Android device
//! sends there goes on to the iPhone over AirDrop. For files the iPhone's AirDrop prompt decides
//! before the Quick Share transfer is accepted; links and text are only readable after accepting,
//! so those are accepted first and then offered to the iPhone.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Result};
use rqs_lib::channel::{ChannelAction, ChannelDirection, ChannelMessage, TransferType};
use rqs_lib::{DeviceType, RqsConfig, State, TransferMetadata, RQS};
use tokio::sync::{broadcast, oneshot};
use tokio::task::JoinHandle;

use crate::airdrop_send::{self, Event, FileInfo, Offer, Sender, Session, Target};

/// One iPhone shown in Quick Share.
struct Bridge {
    name: String,
    rqs: RQS,
    target: Arc<Mutex<Target>>,
    relay: JoinHandle<()>,
    dir: PathBuf,
}

impl Bridge {
    async fn stop(mut self) {
        self.relay.abort();
        self.rqs.stop().await; // unregisters it from Quick Share
        let _ = tokio::fs::remove_dir_all(&self.dir).await;
    }
}

/// Bridges iPhones until `shutdown` fires; each runs only while its iPhone is in reach.
pub async fn run(sender: Sender, spool: PathBuf, mut shutdown: oneshot::Receiver<()>) {
    let mut events = match airdrop_send::browse(|_| false) {
        Ok(events) => events,
        Err(e) => return log::warn!("not looking for iPhones: {e:#}"),
    };
    let mut bridges: HashMap<String, Bridge> = HashMap::new();
    loop {
        let event = tokio::select! {
            _ = &mut shutdown => break,
            event = events.recv() => match event {
                Some(event) => event,
                None => break,
            },
        };
        match event {
            Event::Found(target) => {
                if let Some(b) = bridges.get(&target.id) {
                    *b.target.lock().unwrap() = target; // moved: keep the Quick Share entry
                    continue;
                }
                match start(&sender, target.clone(), &spool).await {
                    Ok(Some(b)) => {
                        log::info!("{} (iPhone) is now in Quick Share", b.name);
                        bridges.insert(target.id, b);
                    }
                    Ok(None) => log::debug!("AirDrop receiver {} gave no name; not bridging it", target.id),
                    Err(e) => log::warn!("could not bridge iPhone {}: {e:#}", target.id),
                }
            }
            Event::Lost { id } => {
                if let Some(b) = bridges.remove(&id) {
                    log::info!("{} (iPhone) left", b.name);
                    b.stop().await;
                }
            }
        }
    }
    for (_, b) in bridges.drain() {
        b.stop().await;
    }
}

/// Starts a Quick Share receiver for `target`. iPhones answer our /Discover but usually without
/// a name, so use the name it gave when it AirDropped through this Mac, else "iPhone".
async fn start(sender: &Sender, target: Target, spool: &Path) -> Result<Option<Bridge>> {
    let told = airdrop_send::discover(sender, &target).await?;
    let name = told.or_else(|| crate::airdrop::seen_name((*target.addr.ip()).into())).unwrap_or_else(|| "iPhone".into());
    let name = crate::airdrop::sender_name(&name); // Android drops overlong names
    let dir = spool.join(&target.id);
    let mut rqs = RQS::new_with(RqsConfig {
        device_name: Some(name.clone()),
        device_type: DeviceType::Phone,
        download_path: Some(dir.clone()),
        endpoint_id: Some(endpoint_id(&target.id)),
        ..Default::default()
    });
    rqs.run().await?;
    let target = Arc::new(Mutex::new(target));
    let relay = tokio::spawn(relay(rqs.message_sender.clone(), sender.clone(), target.clone(), name.clone()));
    Ok(Some(Bridge { name, rqs, target, relay, dir }))
}

/// Stable per iPhone, so Android keeps one entry across restarts.
fn endpoint_id(id: &str) -> [u8; 4] {
    let mut out = *b"iPh0";
    for (o, b) in out.iter_mut().zip(id.bytes().filter(u8::is_ascii_alphanumeric)) {
        *o = b;
    }
    out
}

/// A file transfer the iPhone accepted: the AirDrop session to upload on, and where the files land.
type Accepted = HashMap<String, (Session, Vec<PathBuf>)>;

/// Answers consent requests for one iPhone's Quick Share entry and forwards what arrives.
async fn relay(msgs: broadcast::Sender<ChannelMessage>, sender: Sender, target: Arc<Mutex<Target>>, iphone: String) {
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
                        answer(&msgs, &m.id, true); // the text itself only arrives after accepting
                    } else {
                        answer(&msgs, &m.id, false);
                        busy.store(false, Ordering::Release);
                    }
                    continue;
                };
                let (msgs, accepted, busy) = (msgs.clone(), accepted.clone(), busy.clone());
                let (sender, target, iphone) = (sender.clone(), target.lock().unwrap().clone(), iphone.clone());
                tokio::spawn(async move {
                    let offer = Offer::Files(details.iter().map(|f| FileInfo::new(&f.name, f.size)).collect());
                    let mut session = Session::new(&sender, &target).as_service(service(&m.id));
                    log::info!("{from} → {iphone}: asking the iPhone about {} file(s)", details.len());
                    let ok = match session.ask(&from, &offer).await {
                        Ok(ok) => ok,
                        Err(e) => {
                            log::warn!("{from} → {iphone}: AirDrop ask failed: {e:#}");
                            false
                        }
                    };
                    if ok {
                        let paths = details.iter().map(|f| PathBuf::from(&f.destination)).collect();
                        accepted.lock().unwrap().insert(m.id.clone(), (session, paths));
                    } else {
                        log::info!("{from} → {iphone}: declined on the iPhone");
                        busy.store(false, Ordering::Release);
                    }
                    answer(&msgs, &m.id, ok);
                });
            }
            Some(State::Finished) => {
                let files = accepted.lock().unwrap().remove(&m.id);
                let (sender, target, iphone, busy) = (sender.clone(), target.lock().unwrap().clone(), iphone.clone(), busy.clone());
                tokio::spawn(async move {
                    if let Err(e) = finish(files, &meta, Session::new(&sender, &target).as_service(service(&m.id)), &from).await {
                        log::warn!("{from} → {iphone}: {e:#}");
                    } else {
                        log::info!("{from} → {iphone}: sent");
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
async fn finish(files: Option<(Session, Vec<PathBuf>)>, meta: &TransferMetadata, mut session: Session, from: &str) -> Result<()> {
    if let Some((mut session, paths)) = files {
        let sent = session.upload(&paths).await;
        remove(&paths);
        return sent;
    }
    let text = meta.text_payload.clone().unwrap_or_default();
    match meta.text_type.as_ref().map(|t| format!("{t:?}")).as_deref() {
        Some("Url") => {
            if !session.ask(from, &Offer::Links(vec![text.trim().to_string()])).await? {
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
                if !session.ask(from, &Offer::Files(vec![FileInfo::from_path(&path)?])).await? {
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
        assert_eq!(&endpoint_id("02dcd83a7595"), b"02dc");
        assert_eq!(&endpoint_id("ab"), b"abh0");
        assert_eq!(&endpoint_id("-_-"), b"iPh0");
    }
}
