<p align="center"><img src="assets/icon.png" width="96" alt="DropBridge logo"></p>

# DropBridge (fork)

**AirDrop ↔ Quick Share for Mac and Android**, over your Wi-Fi. No app on the phone, no pairing, no cloud.

Fork of [DropBridge](https://github.com/Aayushkalikote/DropBridge) by **[Aayush Kalikote](https://github.com/Aayushkalikote)**, who built the whole bridge this fork stands on. Thank you! 🙏 This fork adds:
- Links and text both ways (an AirDropped link opens on the phone; links from Android are copied to the Mac's clipboard).
- iPhones near the Mac can AirDrop to the Android phone, through the Mac. The phone's prompt shows who's really sending.
- And back: those iPhones show up in Android's Quick Share. What you send there arrives on the iPhone over AirDrop.
- "Accept & Show" on the Mac, and notifications that name the file.
- Folders AirDropped to the phone arrive as one zip.

## Run

Homebrew installs the original DropBridge, without these changes. Download this fork from [Releases](https://github.com/Master-Gamer-glitch/DropBridge/releases) instead, and unpack it:

```sh
tar -xzf dropbridge-v*-macos-universal.tar.gz
xattr -d com.apple.quarantine dropbridge   # unsigned: macOS blocks downloaded binaries otherwise
./dropbridge                     # keep it running; allow "Local Network" when macOS asks
```

Or build it:

```sh
brew install protobuf            # needed to build
cargo build --release
./target/release/dropbridge      # keep it running; allow "Local Network" when macOS asks
```

On the phone: **same Wi-Fi** as the Mac, and Quick Share → *Who can share with you* → **Everyone**. Keep it unlocked.

## Use

| From → To | How |
| --- | --- |
| Mac → Android | Finder or Share → **AirDrop** → "🐧 phone name" → accept on the phone |
| Android → Mac | Share → **Quick Share** → the Mac → **Accept** on the Mac (saved to `~/Downloads`) |
| iPhone → Android | Near the Mac: **AirDrop** → "🐧 phone name" → accept on the phone |
| Android → iPhone | Share → **Quick Share** → the iPhone → accept the AirDrop on the iPhone |

For Android → iPhone, the iPhone must be near the Mac and unlocked, and visible to the Mac in AirDrop: with AirDrop on **Everyone for 10 Minutes**, or on Contacts Only when it uses the same Apple Account as the Mac. If the Mac's AirDrop can see it, the Android phone can too. DropBridge finds it within 2 minutes (right away once it has AirDropped through the Mac) and keeps it listed, then wakes it for AirDrop when you send. It shows as "🐧 iPhone" until it tells the Mac its name (in Everyone mode, or after it AirDrops through the Mac).

## Options

| Command / flag | Does |
| --- | --- |
| `dropbridge doctor` | Checks Wi-Fi, AirDrop and the service; lists phones in reach. |
| `dropbridge qr [file...]` | QR code for a phone that doesn't show up; scanning it sends the files. |
| `--auto-accept` | Accept incoming files without asking (anyone on the Wi-Fi can send). |
| `--download-dir <path>` | Where incoming files go. |
| `--no-nearby` | Don't bridge nearby iPhones and Macs, in either direction. |
| `--test-peer` | Adds a "dropbridge test" AirDrop device, to test without a phone. |

## If something's off

- **Phone missing:** unlock it; check same Wi-Fi (guest networks block it); allow `dropbridge` in Privacy & Security → Local Network; run `dropbridge doctor`.
- **Shows as "Android phone 165":** the phone hides its name. Send one file from it to the Mac, and the name is remembered.
- **Limits:** same Wi-Fi only; unofficial, so an OS update can break it.

Uninstall: delete the binary and `~/Library/Application Support/dropbridge` and `~/Library/Caches/dropbridge`.

Development: `cargo test`, and `RUST_LOG=dropbridge=debug cargo run --release -- --test-peer`. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Credits

- **[Aayush Kalikote](https://github.com/Aayushkalikote)**: a special thanks for creating [DropBridge](https://github.com/Aayushkalikote/DropBridge). The AirDrop receiver, the Finder integration, the Quick Share discovery, the QR pairing and the release setup are all theirs; this fork only builds on top. If DropBridge helps you, star the original.
- [Martichou/rquickshare](https://github.com/Martichou/rquickshare): the Quick Share library (`rqs_lib`) both use.
- [seemoo-lab/OpenDrop](https://github.com/seemoo-lab/opendrop): the open AirDrop research the AirDrop sender is modelled on.

## Changelog

<details>
<summary><b>v0.2.2</b></summary>

### v0.2.2

- Docs: The README credits and thanks the original DropBridge author and the projects this fork builds on.

</details>

<details>
<summary><b>v0.2.1</b></summary>

### v0.2.1

- Feature: Folders AirDropped to a phone arrive as one zip each (for example "Trip.zip"), with their structure kept, instead of as loose files. Loose files still arrive one by one.
- Enhancement: Phones show up in AirDrop as "🐧 <phone name>", and an iPhone whose name the Mac doesn't know shows up in Quick Share as "🐧 iPhone".
- Enhancement: iPhones show up in Android's Quick Share within 2 minutes, and right after they AirDrop through the Mac.
- Docs: The README says that an iPhone on the Mac's Apple Account can receive from Android in Contacts Only mode too.

</details>

<details>
<summary><b>v0.2.0</b></summary>

### v0.2.0

- Feature: Links, text and Wi-Fi networks shared from Android are no longer lost. They are copied to the clipboard, and the dialog can open a link (web links only).
- Feature: Links AirDropped to a phone (for example Safari → Share → AirDrop) reach it as a link the phone offers to open, instead of being dropped.
- Feature: The Quick Share dialog has an "Accept & Show" button that shows the received file in Finder when it arrives.
- Enhancement: The "received" notification names the file, for example "photo.jpg and 2 more from Pixel 8".
- Enhancement: The Quick Share dialog says whether the phone is sending files, a link or text, and keeps long text and file lists short.
- Feature: iPhones, iPads and other Macs near this Mac can AirDrop to your Android phones through it. The phone's Quick Share prompt shows who is really sending ("Sam's iPhone wants to share") and accepts or declines, as for any share; `--no-nearby` turns this off.
- Fix: When the phone can't be reached, the Mac shows the transfer failed at once, instead of waiting up to 10 minutes.
- Security: Incoming files whose names could leave the download folder (such as "../file") are declined, also with `--auto-accept`.
- Feature: iPhones near this Mac show up in Android's Quick Share. Files, links and text sent there go to the iPhone over AirDrop. For files the iPhone's AirDrop prompt decides before the phone sends anything. DropBridge finds iPhones and wakes them for AirDrop itself, with no Finder window; an iPhone stays listed for an hour after it was last seen. `--no-nearby` turns this off too.
- Enhancement: DropBridge runs on two worker threads instead of one per CPU core. It uses about 3 MB of memory.
- Enhancement: AirDrop uploads compressed with gzip are accepted.
- Enhancement: Update notifications follow this fork's releases.
- Docs: The README is shorter and explains how to download, build and run this fork.

</details>

<details>
<summary><b>v0.1.2</b></summary>

### v0.1.2

- Fix: Phones show up in Finder's AirDrop as "🌉 <phone name>" instead of "DropBridge - <phone name>". The long prefix made Finder cut the phone name off ("DropBridge - Andro…ne 58"); typical phone names now fit in full.

</details>

<details>
<summary><b>v0.1.1</b> — 2026-10-28 </summary>

### v0.1.1

- Fix: Two Macs running DropBridge near the same phone no longer share one AirDrop entry. Each Mac now shows its own entry for the phone.
- Security: DropBridge only accepts AirDrop from the Mac it runs on. Before, nearby Macs saw its phones in their AirDrop list too, and files sent that way passed through this Mac.
- Fix: Names of Macs that send over Quick Share are no longer remembered, so a phone that later gets the same IP no longer shows a Mac's name.
- Feature: DropBridge checks GitHub once a day for a newer release and shows a macOS notification, once per version. `dropbridge doctor` shows it too.
- Feature: `dropbridge qr <file>...` prints a Quick Share QR code and sends the files to the phone that scans it, even when the phone hides its name or is not found on its own. Without files, the phone shows up in AirDrop under its real name.
- Enhancement: A phone whose name is not known yet shows as "Android phone" plus the last number of its IP (for example "Android phone 165"), so several such phones can be told apart.
- Enhancement: `brew install` and `brew upgrade` list what changed in the new version.

</details>

<details>
<summary><b>v0.1.0</b> — 2026-10-16</summary>

### v0.1.0

- Feature: Android phones on the same Wi-Fi show up in Finder's AirDrop window. Dropped files go to the phone over Quick Share.
- Feature: The Mac shows up in Android's Quick Share sheet. Incoming files ask Accept/Decline with a PIN and land in `~/Downloads`.
- Feature: `dropbridge doctor` checks Wi-Fi, AirDrop and the background service, and lists the phones in reach.
- Feature: Homebrew formula with a `brew services` background service.
- Enhancement: Phones that keep their Quick Share name hidden still work. DropBridge learns a phone's name from its first share and remembers it.

</details>

## License

GPL-3.0-only. AirDrop is a trademark of Apple Inc. Quick Share is a trademark of Google LLC and Samsung Electronics. DropBridge isn't affiliated with any of them.
