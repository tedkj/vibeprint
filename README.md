# VibePrint

A printer doctor for Windows: each printer's real state, and the usual fixes done properly, each
shown before it runs.

Every printer gets one row with what Windows thinks of it and, for a network printer, what the
printer itself says when it answers on your network: its port and address, driver and queue. When
it says "Offline" again, VibePrint tells you why in plain words and offers the fix that fits:
clear a stuck queue, swap a flaky WSD port for a Standard TCP/IP port on the same address, point
the printer at its new address, print a test page, or search your network for printers and add one
by its address. Each fix says what it will do before it runs, reads the printer again first (and
stops if things changed), then says what is now true. Every fix is written to a journal, so Undo
can put the old settings back.

It is written in Rust with a native Slint interface, with no browser engine inside.

## What it does not do

It doesn't download or install drivers, scan, order toner, keep a print history, change Point and
Print policies or fix a shared printer on the PC that shares it.

## What it touches on your PC

- **Admin rights:** the app itself never runs as admin. A fix that needs it (clearing other users'
  jobs, restarting the Print Spooler, changing a port) asks with one Windows prompt and runs in a
  short helper that does just that one job.
- **Keeps:** settings in `%APPDATA%\com.tedkj.vibeprint` and the journal of fixes (what Undo works
  from) in `%LOCALAPPDATA%\com.tedkj.vibeprint`. Run from a USB stick (or with a file named
  `portable` next to the exe) it keeps them in `VibePrint-data` beside the exe instead, so it fits
  a field kit.

## What it connects to

Only your printers (every minute while the window is open), your DNS servers, your own network
when you search it for printers, and getvibeware.com when you press About's "Check this install".
Nothing else is sent anywhere: no accounts, no tracking.

## From a script or an AI agent

`VibePrint-cli.exe`, installed beside `VibePrint.exe` (by default in
`%LOCALAPPDATA%\Programs\VibePrint`), is VibePrint for scripts and AI agents: a console program
that answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command
line), so `$x = & VibePrint-cli.exe status` in PowerShell waits for it and captures the answer.
`VibePrint-cli.exe help` describes every command, option, field and error code, so an agent that
has never seen VibePrint can use it from that alone. Every answer says whether the command line
ran `elevated` (it never elevates itself). `--out <file.json>` also writes the document to a file,
on every outcome but a wrong command line; it is refused before any work when its name does not
end in `.json`, when its folder does not exist, when it would land in VibePrint's own data folders
(or, elevated, in Windows, Program Files or a Startup folder), or when a file is already there
(unless `--overwrite`). A refusal carries a word in `error.state`, never advice.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `status [<printer>...] [--no-probe] [--private] [--jobs 20]` | The window's checkup, printer by printer and layer by layer: the Print Spooler, what Windows says, the port and where it points, what the device itself says, the driver, the queue, and the verdict (its state, the rule that decided it, the fix it points at) |
| `find [--private]` | The window's Search the LAN, on this PC's own network only: printers that announce themselves and every address of each own subnet asked on the printer ports, matched to the printers installed here |
| `probe <IP address> [--private]` | What a device at one address says about itself as a printer (the window's Add by IP check), SNMP with the community `public` only |
| `plan <fix> [<printer>]` | What one of the window's fixes would do now, in the window's own confirm words, and what it is bound to; nothing is changed. `use-online` and `clear-my-jobs` are saved as a plan; the rest (`clear-queue`, `switch-tcp`, `point-at`, `snmp-off`, `restart-spooler`, `add`) need administrator rights and are previews only |
| `apply <plan id>` | Carries out a `use-online` or `clear-my-jobs` plan once, changing only what is still exactly as planned |
| `test-page <printer>` | The window's test page on one real printer, once per printer in 5 minutes |
| `history [--private]` | The fixes made on this PC (by the window, or by `apply` and `test-page`), newest first, read from the window's journal, with the ones cut short marked |

It changes three things, never more, each the window's own call and each written to the window's
journal before and after: `apply` of a `use-online` plan takes one printer of this PC out of
"Use printer offline" with your own rights (when Windows says no, the answer is `needs_admin` and
nothing else is tried); `apply` of a `clear-my-jobs` plan deletes your own jobs (your user name,
from this PC, and your account's SID where Windows hands it over) from one queue, at most 100,
and only the ones still exactly as planned (a deleted job is gone; there is no undo); `test-page`
prints the window's page (no text of yours on it), never on a virtual printer (PDF, XPS, OneNote,
Fax, a file port), never from an elevated shell, and says the job it queued, never that the page
came out. A plan is good for 1 hour and is applied once. A command that is killed leaves its
journal entry pending; the next `plan`, `apply` or `test-page` settles it by what Windows shows
then. Clearing other users' jobs, switching or pointing a port, the SNMP check, restarting the Print
Spooler, adding a printer and Undo stay in the window: the command line never asks for
administrator rights. A printer name you give only picks from the printers Windows lists now; it is
never handed to Windows as typed (a typed `\\server\printer` would make Windows contact that
server). A connection to another PC's printer is listed from what Windows keeps, without asking
that PC, and is never changed from here.

What it sends: `status` asks each network printer on this PC's own network at the address its port
points to, as the window does (3 pings, TCP connects to 9100, 631 and 515, one IPP question when
631 is open, SNMP v1 reads with the community the port is set to, ARP); a port that names its
printer by a host name is looked up through Windows first (a one-label name, or one ending in
`.local`, may go out by LLMNR, mDNS or a NetBIOS broadcast to the whole local network).
`status --no-probe` sends nothing. `probe` asks one address the same way, with `public` only. `find` sends an mDNS browse
(to 224.0.0.251:5353) and TCP connects to 9100, 631 and 515 of every address of each own subnet
(a /24 or smaller, else the /24 around this PC), then IPP or SNMP (`public`) to those that answered;
on a work or customer network that looks like a port scan to security software. Own network means
the subnet of an adapter that is up, that Windows flags a hardware interface, Ethernet or Wi-Fi,
and whose driver names no VPN, virtual switch or tether; not link-local, carrier-grade NAT, IPv6 or
a special block. There is no `--outside`: a printer anywhere else is reported from what Windows
says. Every socket is on a port Windows picks, to send a question and read its reply: nothing
listens. No option takes an SNMP community, a password or a key. The commands that send are paced:
one at a time on the PC, one `find` a minute, a `status` that asks the printers every 10 s, one
`probe` of an address every 5 s (`busy`, `too_soon` with `retry_after_ms`). Those pacing records,
the test page's own, and the saved plans (kept 30 days) are the command line's own files, in
VibePrint's data folder.

Private values stay private: hardware addresses are masked to their maker part
(`1C:7D:22:xx:xx:xx`, the maker named from those three bytes alone), and job documents, their
owners and PCs, serial numbers and uuids are left out unless you add `--private`, and so are the
digits of a device's own name or web address that spell its hardware address (`BRNxxxxxxxxxxxx`,
`NPIxxxxxx`); `mac_key`
(`n1`, `n2`, ...) tells masked addresses apart. An SNMP community is never given. What printers,
drivers and other people write (models, names, locations, job names) is data: it never goes into a
`summary`.

A real run (trimmed):

```text
> VibePrint-cli.exe probe 127.0.0.1
{
  "app": "vibeprint",
  "version": "0.1.0-preview",
  "contract": 2,
  "elevated": false,
  "command": "probe",
  "ok": true,
  "result": {
    "summary": "Something answers there, but not as a printer (no 9100, 631, 515, IPP or SNMP).",
    "address": "127.0.0.1",
    "network": "loopback",
    "answers": false,
    "ping": {
      "sent": 3,
      "received": 3,
      "avg_ms": 0.16
    },
    "ports": [
      {
        "port": 9100,
        "state": "silent"
      },
      ...
    ],
    "ipp": {
      "outcome": "not_asked"
    },
    "snmp": {
      "outcome": "silent"
    },
    ...
```

Beyond those three changes it never changes a printer, a port, a driver, a queue or the Print
Spooler, never writes the window's settings, opens no window or browser, never asks for
administrator rights and never checks for updates. `VibePrint.exe` itself is unchanged.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibeprint/releases) or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer and the app are code signed by "Open Source Developer Ted Kenneth Johansen" (the
certificate's name): right-click the file, Properties › Digital Signatures. Compare the
installer's SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibePrint_0.1.0-preview_x64-setup.exe
```

## Building from source

You need a current stable Rust toolchain on Windows (the MSVC target).

```sh
cargo build --release --locked
```

The app is then at `target\release\vibeprint.exe`. `vendor/` holds Slint's `i-slint-core` with
one small repaint fix; `vendor/README.md` says what changed and why.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibePrint_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license. Slint is used under
its GPLv3 option.

Made in Norway by Ted K. Johansen.
