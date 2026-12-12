# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

DropBridge is a single macOS-only Rust binary (macOS 26+). It makes Android phones show up in Finder's AirDrop and makes the Mac show up in Android's Quick Share, over the same Wi-Fi.

## Commands

`protoc` is required to build: `rqs_lib` generates its protocol code with it (`brew install protobuf`).

```sh
cargo test --locked                          # what CI runs, plus cargo build --release --locked
cargo test archive::tests::<name>            # one test; unit tests live only in airdrop.rs, airdrop_send.rs, archive.rs, discovery.rs, inbound.rs, iphone.rs, qr.rs and update.rs
cargo run --release -- --test-peer           # adds a "dropbridge test" AirDrop device; checks the Mac half without a phone
RUST_LOG=dropbridge=debug cargo run --release
cargo run --release -- doctor                # setup checks + lists Quick Share devices in reach
```

Changes that touch AirDrop or Quick Share behaviour need a real Mac and Android phone on the same Wi-Fi; the PR should say what was tested on.

## Architecture

`main.rs` owns the event loop and wires two independent directions together.

**Mac → Android (AirDrop side, written here):**
1. `discovery.rs` browses mDNS for Quick Share (`_FC9F5ED42C8A._tcp`). Devices are keyed by **IPv4**, because the Quick Share endpoint id rotates every few minutes. Removal waits `LOST_GRACE` so the Finder entry does not flicker. Phones in Everyone mode usually advertise the *hidden* form, so `Event::Found.name` is often `None`, unless the phone scanned the `dropbridge qr` code: `qr.rs` derives keys from `qr.key` and decrypts the name from the endpoint info's QR TLV record (`Event::Found.qr` = the phone scanned our code). `dropbridge qr <file>...` runs its own invisible `RQS` and sends to that phone itself, because the phone waits for the sender to connect.
2. `main::on_discovery` maps each device to a `Peer`. Same IP and name: update the shared `addr` in place. Name changed: re-advertise. Missing names fall back to `names.rs` (`~/Library/Application Support/dropbridge/names.tsv`), learned from inbound transfers.
3. `advertise_peer` gives each peer its own TLS listener on AWDL (`airdrop::bind` sets `SO_RECV_ANYIF`). It also registers `_airdrop._tcp` through the dns_sd FFI in `bonjour.rs`. Each peer gets its **own hostname** (AAAA record → this Mac's `awdl0` address), because sharingd ignores peers announced under the Mac's own hostname. The service tag is a hash of (ip, name, this Mac's hostname), so Finder keeps one entry across restarts and two Macs bridging one phone do not claim the same hostname.
4. `airdrop.rs` is a fake AirDrop receiver speaking sharingd's HTTPS protocol: `POST /Discover`, `/Ask`, `/Upload`. Connections from this Mac (its `awdl0` address or loopback) are served as before. Nearby iPhones/Macs reach it over AWDL too: with `--no-nearby` they are dropped; by default (`Receiver.nearby`) they are forwarded like this Mac's and the phone's Quick Share prompt decides. `Nearby::claim` allows one nearby transfer (upload or link) per phone at a time. The name from a nearby device's Ask is remembered per address and passed to `Forward`; `send` sends it as `SendInfo.sender_name`, so the phone doesn't show it as this Mac. Keep it within `MAX_SENDER_BYTES` (22): a Galaxy Tab drops the connection during the handshake, with no prompt, when the name is longer (36 bytes failed). rqs_lib connects under such a name with a fresh endpoint id. `archive.rs` streams the upload (dvzip frames → zlib → odc cpio) into the spool dir (`~/Library/Caches/dropbridge/<tag>`). It rejects unsafe paths. Quick Share has no folders, so `archive::zip_folders` turns each top-level folder into a stored `<folder>.zip` (loose files stay; Zip64-sized folders fall back to loose files). A link comes as an `/Ask` with `Items` and no `/Upload`, as long as the TXT flags include SUPPORTS_URL (`AIRDROP_FLAGS`, 0x01; without it the sender announces a `.webloc` file it never uploads). `send_links` forwards it as `Payload::Links`, which `main::outbound` turns into rqs_lib's `OutboundPayload::Url` (one link; the phone offers to open it) or `Text` (several), and the Ask is answered after the phone decides. With `RUST_LOG=dropbridge=debug`, `outline` logs each Ask's plist shape.
5. The peer's `Forward` closure calls `send`, which sends via `rqs_lib` and waits on its broadcast channel for Finished/Rejected/etc. Finder gets its HTTP response only after the phone accepts or declines (`SEND_TIMEOUT`).

**Android → Mac (Quick Share side, via `rqs_lib`):** `RQS` runs the receiver. `inbound.rs` watches the channel and asks through an `osascript` dialog (unless `--auto-accept`); it rejects unsafe file names, because rqs_lib joins them onto the download folder unchecked. rqs_lib only says whether text is a link, text or Wi-Fi at `Finished` (`text_type`/`text_payload`); at consent there is just `text_description`. On finish it notifies, copies text/links/Wi-Fi passwords with `pbcopy`, and opens http(s) links or reveals files only if the user picked Open / Accept & Show. Sender names flow back to `names.rs` via the `learn` channel.

**Android → iPhone (`iphone.rs`, `airdrop_send.rs`):** `airdrop_send::browse` finds AirDrop receivers on AWDL (`bonjour.rs` browse/resolve with the AWDL flag; skips this Mac's own address). iPhones only advertise while an Apple device nearby is looking and in "Everyone for 10 Minutes"; `sharing::wake` makes sharingd look with no window, through the private Sharing.framework `SFBrowser` (dlopen'd; a no-op if missing). `iphone::run` wakes for `WAKE_FOR` every `WAKE_EVERY` and when a nearby device AirDrops through the Mac (`airdrop::NEARBY_SEEN`), and each transfer wakes again and waits for the iPhone (`reachable`). Bridges are keyed by the iPhone's AWDL address (its AirDrop id rotates every few minutes) and stay in Quick Share for `FORGET` after it stops advertising. For each one, `iphone::run` starts an extra `RQS` (`RqsConfig`: device name, type Phone, own spool dir), so it appears in Android's Quick Share. It stops when the iPhone leaves. On a file consent, it AirDrops an Ask to the iPhone and accepts the Quick Share transfer only if the iPhone accepts; on `Finished` it uploads. Links and text are accepted first (rqs_lib only has their content after accepting), then offered. AirDrop facts learned from sharingd's log (`/usr/bin/log stream --predicate 'process == "sharingd" AND category BEGINSWITH "AirDrop"'`; in zsh `log` is a builtin):
- No TLS client cert: iPhones reject self-signed ones (CertificateUnknown); the cert is optional.
- sharingd closes the connection after answering `/Discover`, so the Ask needs a new one. iPhones answer Discover without a name for strangers, so the name comes from `airdrop::seen_name` (what that address called itself when it AirDropped here), else "iPhone".
- The Ask's `SenderID` must be an `_airdrop._tcp` service the receiver can see ("Unable to match sender with existing connectable endpoints" otherwise, and the transfer fails after Accept). So the Ask goes out as the Android sender's own peer service (`airdrop::tag`, set in `advertise_peer`).
- `/Upload` needs `TotalBytes` and the Ask's `TransferID` as headers. Gzipped `application/x-cpio` is accepted.

`update.rs` checks the GitHub `releases/latest` redirect with `/usr/bin/curl` a minute after start and then daily, and notifies once per version (remembered in `update-notified`). It only works for releases whose tag matches `version` and has no `-suffix`.

`tls.rs` creates a self-signed RSA cert in `~/Library/Application Support/dropbridge` with `/usr/bin/openssl`. `-addext` is required: without it LibreSSL makes an X.509 v1 cert, which rustls rejects.

## Dependency pins

- `rqs_lib` is pinned to a git rev of Master-Gamer-glitch/rquickshare (branch `dropbridge-sender-name`) with `default-features = false`: Martichou/rquickshare at 378d8ae plus commits adding `SendInfo.sender_name`, `OutboundPayload::Url`/`Text`, a Disconnected state when connecting fails, `RqsConfig`/`RQS::new_with` (several receivers per process with their own name and type), and per-file `file_details` at consent. Drop the fork once that lands upstream.
- `mdns-sd` must stay on the same Martichou fork/branch that `rqs_lib` uses, so only one copy builds. Bump both together.

## Release and packaging

- Every change adds a changelog entry in README.md's **Changelog** section, under `### vX.Y.Z`. Each entry starts with `Breaking:`, `Feature:`, `Enhancement:`, `Fix:`, `Security:` or `Docs:`. `.github/release-notes.sh` turns them into release notes and fails the release on an untyped entry.
- To release: set `version` in `Cargo.toml`, then push tag `vX.Y.Z`. The tag must match the version. A `-suffix` tag becomes a pre-release. `release.yml` builds a universal (arm64 + x86_64) binary.
- `packaging/dropbridge.rb` is the source of truth for the formula in the separate `Aayushkalikote/homebrew-tap` repo. It installs the prebuilt universal binary from the release. For each non-pre-release tag, `release.yml` fills in `url`/`sha256` from `checksums.txt` and pushes it to the tap; this needs the `HOMEBREW_TAP_TOKEN` secret (fine-grained token, Contents read/write on the tap only). Edit the formula here, never in the tap. Homebrew is the only supported install path; the binary is unsigned.
