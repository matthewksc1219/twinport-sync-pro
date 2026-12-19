# TwinPort Sync Pro User Manual

## Quick start (Simple mode)
Pick one of four big cards: back up to another folder / keep both sides the same /
upload to your website / download website files. Three steps: source, destination,
preview and confirm. Deleted or overwritten files go to the version folder first.

## Advanced mode
Tabs: sync jobs (two-way / mirror / update / custom; time+size / hash / size compare;
filters), FTP transfer (site manager, dual pane, synchronised browsing, directory
compare), transfer queue (pause / resume / cancel / retry / priority / resume
transfer / speed limit), schedule & watch, history & reports, settings / AI.
Shortcuts: Ctrl+P preview, Ctrl+Enter run, Ctrl+M switch mode, F5 refresh history.

## Using on iPad
### Add to Home Screen
Open the WebApp in Safari, tap Share, choose Add to Home Screen, tap Add.
First open needs network; afterwards it works offline.
### What iPad can do directly
Pick files via the Files app and compare two sets (time / size / SHA-256),
duplicate detection, checksum manifests, plan/report export, job and site
import/export (passwords stripped), WebDAV browse/upload/download.
### What needs the desktop app
FTP/FTPS/SFTP (browsers have no raw sockets), background sync, folder watching,
schedules. iPad Safari has no folder picker.
### Pair with the desktop console
Run `python3 twinport.py console --lan --jobs jobs.json` on desktop, open the
shown URL on iPad (same Wi-Fi), enter the 6-digit pairing code to preview and
run saved jobs. LAN HTTP is unencrypted: trusted networks only, close when done.

## Security guide
- Passwords live in the session by default. Remembering requires the OS
  credential store or the master-password vault; otherwise it is disabled.
  Never stored in plaintext. A lost master password cannot be recovered.
- Plain FTP/HTTP sends passwords in clear text. Prefer FTPS/SFTP/HTTPS.
- Verify the SFTP host fingerprint on first connect; stop if it changes.
- Read the preview delete list. Mass delete/overwrite and empty-source checks
  stop and ask for confirmation.
- Practise restoring from the version folder regularly.
- SSD deletion is not guaranteed physical erasure; use full-disk encryption.

## AI assistant (optional)
Up to 5 agents; local first (Ollama etc.), then free cloud, paid optional.
Only metadata summaries are sent, never file contents or passwords.
All core features work without a key.

## FAQ
- Cannot connect: check protocol/host/port/passive mode; FTPS and SFTP differ.
- WebDAV blocked: server CORS may block browsers; use the desktop app.
- Slow sync: hash compare is most accurate but slower; use time+size daily.
