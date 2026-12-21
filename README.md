[한국어](README.ko.md) | **English** — **ReteGet v0.7.0** — [Pages](https://rubidus-api.github.io/reteget_apk/) — [APK(Android 2.3+)](https://github.com/rubidus-api/reteget_apk/releases/download/v0.7.0/reteget-0.7.0.apk) · [Manual](https://rubidus-api.github.io/reteget_apk/en/manual/)

# ReteGet

<img src="docs/assets/icon.svg" alt="ReteGet icon" width="128" height="128" align="right"> **A simple HTTPS file downloader for older Android devices.** Download files over HTTPS even on old Android phones, from Android 2.3 on, and install APKs the easy way: ReteGet finds the newest release, checks it, and hands it to the installer. No computer, no ADB, no app store.

[Homepage](https://rubidus-api.github.io/reteget_apk/en/) · [User manual](https://rubidus-api.github.io/reteget_apk/en/manual/) · [PDF](https://rubidus-api.github.io/reteget_apk/manual/reteget-manual-en.pdf) · [F-Droid](https://f-droid.org/packages/com.reteget/)

<p align="center">
  <img src="docs/screenshots/screenshot_queue-0.3.1.png" alt="ReteGet download queue on Android 2.3: one download in progress, a failed one with Retry, and a finished one" width="200">
  &nbsp;
  <img src="docs/screenshots/screenshot_template-0.4.0.png" alt="ReteGet URL template with the version field, the resolved URL and the options on Android 2.3" width="200">
  &nbsp;
  <img src="docs/screenshots/screenshot_presets-0.4.0.png" alt="ReteGet built-in rete presets with Latest, their index pages, checksums and signers on Android 2.3" width="200">
  &nbsp;
  <img src="docs/screenshots/screenshot_edit-0.4.0.png" alt="Editing a ReteGet preset on Android 2.3: name, URL pattern and index page" width="200">
  <br>
  <sub>On Android 2.3 Gingerbread</sub>
</p>

## Background

Phones on Android 2.3 and 4.x can no longer reach much of today's web. Their root certificates expired years ago, and their browsers, Chrome included, no longer get updates. Most sites refuse them, GitHub above all, and so do Google Play and even third-party stores such as F-Droid. **ReteGet carries its own way in.** It downloads files over the internet again on these phones. It can also recognise a download address pattern, then find the newest package on GitHub or elsewhere, fetch it and install it.

## Why ReteGet

- **HTTPS that works on Android 2.3.** Its own TLS 1.3 and 1.2 engine in plain Java, with X25519, AES-GCM, ECDSA, RSA-PSS and its own certificate validation, matched byte for byte against RFC 8448 and verified by downloading from GitHub on Android 2.3.7. It never skips the certificate or host-name check. [More](https://rubidus-api.github.io/reteget_apk/en/manual/reference-tls.html)
- **Updates in one tap.** Write an address once with `{1}` where the version goes. **Latest** reads the release list, sorts versions properly (0.3.10 after 0.3.9) and queues the newest. ReteGet, ReteClock, ReteKey and ReteSpice are built in. [More](https://rubidus-api.github.io/reteget_apk/en/manual/download-latest.html)
- **Checked before it installs.** It verifies SHA-256, SHA-1, MD5 or SHA-512 however you paste them, and compares the APK's signing key with the installed app and with earlier downloads. You always confirm on Android's own install screen. [More](https://rubidus-api.github.io/reteget_apk/en/manual/reference-checks.html)
- **Your own servers too.** SFTP through its own SSH-2 client, with keys you can make on the phone, plus FTPS with pinned certificates, FTP and WebDAV. Browse a folder and download it with all its subfolders. [More](https://rubidus-api.github.io/reteget_apk/en/manual/servers-sftp.html)
- **Patient on bad networks.** Downloads go one at a time through a queue that survives closing the app. A broken download resumes where it stopped, and if the file changed on the server it starts over rather than splicing two versions together. [More](https://rubidus-api.github.io/reteget_apk/en/manual/download-resume.html)
- **Small and transparent.** The APK is under 300 KB: one dex, no third-party libraries, built without Gradle. The build is reproducible, so F-Droid ships the very APK published here. [More](https://rubidus-api.github.io/reteget_apk/en/manual/reference-build.html)

It also asks before an `https://` download drops to plain `http://`, and only sends passwords to the server they were written for. Settings move between phones as a plain text file.

## Get it

- [**F-Droid**](https://f-droid.org/packages/com.reteget/), or [**GitHub Releases**](https://github.com/rubidus-api/reteget_apk/releases/latest): one APK serves every Android from 2.3 on.
- If the phone cannot download it yet, copy it across once. After that ReteGet updates itself.
- Coming from 0.3.3 or older (`org.reteget.apk`)? See [moving to `com.reteget`](https://rubidus-api.github.io/reteget_apk/en/manual/start-install.html#the-application-id-changed-in-034).

## Documentation

The **[user manual](https://rubidus-api.github.io/reteget_apk/en/manual/)** covers the details in 19 chapters: the queue, templates and presets, Latest, browsing folders, HTTP, FTP(S) and SFTP, secure connections, checksums and signing keys, installing, and settings. It is also available as a [PDF](https://rubidus-api.github.io/reteget_apk/manual/reteget-manual-en.pdf) and an [offline ZIP](https://rubidus-api.github.io/reteget_apk/manual/reteget-manual-en-html.zip).

To build it yourself: `scripts/build.sh` (Android SDK command-line tools, no Gradle), `scripts/test.sh` for the tests. See [Building from source](https://rubidus-api.github.io/reteget_apk/en/manual/reference-build.html) and the [F-Droid notes](docs/fdroid/README.md).

## The name

*rete* is Latin for *net*; *-get* fetches, as in `wget`. Say **RAY-teh-get**, or **REE-tee-get** if you prefer ([more](https://rubidus-api.github.io/reteget_apk/en/manual/reference-name.html)). ReteGet is part of the rete family with [ReteClock](https://github.com/rubidus-api/reteclock_apk), [ReteKey](https://github.com/rubidus-api/retekey_apk) and [ReteSpice](https://github.com/rubidus-api/retespice_apk).

## Copyright and license

Copyright (c) 2026 rubidus <rubidus [at] gmail.com>.
MIT. See `LICENSE`.
