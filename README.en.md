# Kapan

An open source Windows program that catches remote access trojans (RATs) and account stealers (Discord tokens, browser passwords, Minecraft), written for everyday users. *Kapan* is Turkish for "trap".

[Türkçe](README.md)

![The Kapan window with sample data](docs/durum.png)

Kapan checks running programs every few seconds. When one behaves like a RAT, it tells you and explains why in plain language. If you agree, it stops the program, keeps it from starting with Windows and quarantines it.

- **Asks first.** It never closes or deletes a program on its own.
- **Reversible.** Anything you stop can be restored in one click, startup entries included.
- **Sends nothing.** No account, telemetry or cloud.

## What it catches

| Behaviour | Example |
| --- | --- |
| Programs in disguise | `invoice.pdf.exe`, a fake `svchost.exe` in `AppData`, `scvhost.exe` |
| Quiet persistence | Registry, scheduled tasks, services, startup folder, Winlogon |
| Constant outside contact | An unknown program that never leaves, or keeps retrying, one address |
| Hiding inside Windows tools | `RegAsm.exe` going online, Word starting PowerShell |
| Camera and microphone use | An unknown program using your camera right now |
| Files that steal accounts | A mod sending your Discord token to a webhook, an `.exe` reading saved browser passwords |
| Thieves that take the bait | A program opening a fake browser, Discord or wallet file placed by Kapan |
| Snooping on account files | Another program opening the key file of Discord, Chrome or Firefox |
| Code added to Discord | Malware placed in Discord's `index.js` that runs every time Discord opens |
| Remote access programs | AnyDesk, TeamViewer and similar. Not malware, but phone scammers have people install them |

Signs that can be innocent score low and only add up to a warning together. Every score is in [`src/rules.rs`](src/rules.rs).

### How it looks inside files

Kapan opens jar, zip, exe and script files **without running them**. It also looks inside nested jars, programs packed with PyInstaller, and text hidden by reversing or base64. Downloads, Desktop, Documents, temporary files and the `mods` folders of known Minecraft launchers are scanned automatically.

To check any other file, use **Check a file** or drop it on the window. Do this before you open it.

Kapan never reads your Discord token or passwords itself; it only looks for code that does.

### Bait files

A stealer can encrypt its text to hide, but to steal your accounts it **has to open** the files that hold them. Kapan places fake files in the `AppData` folders of a few abandoned browsers, a Discord client and wallets. Stealers still list these programs, while normal programs have little reason to look at them. When something opens one, Kapan finds out which program it was and tells you, even if it has already closed.

- The set of bait files is picked at random each time Kapan starts.
- If you already have a folder with that name, Kapan leaves it alone.
- The files are removed when you quit Kapan or turn them off in **Settings**.

### Watching real account files

Discord and browsers keep the key to saved tokens and passwords in a known file. A program that steals them from disk has to open it. Kapan watches these files and tells you when an unsigned program other than the app itself opens one. Watched: Discord, Chrome, Edge, Brave, Vivaldi, Yandex, Opera and Firefox.

- Kapan does not read these files; it does not even ask Windows for permission to read them. To find out who opened one, it looks at which file each program waiting to open something has asked for.
- Tools that take cookies from your browser, such as `yt-dlp`, can cause a warning. If you use one, choose "I trust it".
- You can turn this off in **Settings**.

## What it cannot do

- **It does not replace your antivirus.** Keep Windows Defender on.
- **It cannot catch every RAT.** It can miss kernel malware, malware with a valid signature, and malicious DLLs loaded by a clean program.
- **It can miss stealers whose text is well encrypted.** "No known signs" does not mean a file is safe. It cannot look inside `.rar` or password-protected archives.
- **Bait and file watching do not catch every thief.** Kapan cannot identify a program running as administrator unless Kapan is too. It does not warn about most signed programs. It cannot see a stealer that takes data from the memory of a running Discord or browser, or from inside it.
- **It does not block programs from running.** Looking at a new file can take a minute or two; noticing a running program takes a few seconds.
- **It can be wrong.** Small unsigned programs may look "Suspicious". If you know one, choose "I trust it".

If something was found, change your passwords **from another device** and run a full Defender scan: the program may have stolen data before it was stopped.

## Download

1. Download **[kapan.exe](https://github.com/bernartX3/kapan/releases/latest/download/kapan.exe)**.
2. Open it. There is no installer. Windows 10 or 11 (64-bit) is enough.

Kapan is not signed with a paid certificate, so Windows may show a warning. If you downloaded it from the link above, choose "More info" → "Run anyway". All versions and their SHA-256 hashes are on the [Releases](https://github.com/bernartX3/kapan/releases) page.

Closing the window keeps protection on. To turn it off, right-click the icon next to the clock. The language is under **Settings**.

`kapan.exe --demo` opens the interface with made-up data. `kapan-cli.exe` runs a single read-only scan; `kapan-cli.exe mod.jar` checks just that file. `--json` is optional.

## Development

You need [Rust](https://rustup.rs) 1.95 or later. Run `cargo test` to test and `cargo build --release` to build. The tests use real processes, files and registry keys; the "malware" is a copy of the test program that only sleeps or reads the fake files.

`src/rules.rs` holds the detection rules and makes no Windows calls. `src/content.rs` holds the signs searched for inside files. `src/win/` reads the system, and `remedy.rs` is the only file there that touches other programs; bait files live in `bait.rs`. `src/app/` is the interface.

For each new rule, write two tests: a case it must catch and the closest innocent case it must leave alone. **Do not** add malware samples to the repository.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE)
