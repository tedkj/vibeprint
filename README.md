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
  short helper that does just that one job. The helper is this same program, started again with
  administrator rights. The Windows prompt shows its publisher. Check it before you agree. It
  also works when a standard user types an administrator's name and password (or PIN) at the
  Windows prompt.
- **Keeps:** settings in `%APPDATA%\com.tedkj.vibeprint` and the journal of fixes (what Undo works
  from) in `%LOCALAPPDATA%\com.tedkj.vibeprint`. The journal keeps each PC's fixes apart by the
  PC's machine ID, which stays in that file and is never sent anywhere. Run from a USB stick (or with a file named
  `portable` next to the exe) it keeps them in `VibePrint-data` beside the exe instead, so it fits
  a field kit. A copy on the drive that holds Windows or your AppData folder is never taken for a
  stick: only a file named portable makes it portable.

## What it connects to

Only your printers (every minute while the window is open), your DNS servers, your own network
when you search it for printers, and getvibeware.com when you press About's "Check this install".
Nothing else is sent anywhere: no accounts, no tracking.

The check of this copy's own files stays offline, so it does not ask whether the signing
certificate was revoked. It compares each file with the signed release list instead. An old copy
of that list can hide that a newer version exists. It cannot make a changed file pass.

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
| `probe <IP address> [--private]` | What a device at one address says about itself as a printer (the window's Add by IP check, any unicast IPv4 address it takes), SNMP with the community `public` only, and the installed driver the window would pick for it |
| `drivers` | The printer drivers installed on this PC, as the Add by IP dialog lists them |
| `plan <fix> [<printer>]` | What one of the window's fixes would do now, in the window's own confirm words, checked as the window checks it (a typed address is asked first and must answer as a printer, not another device than the one Windows knows); nothing is changed. A ready fix is saved as a plan. `use-online` and `clear-my-jobs` need no administrator rights; `clear-queue`, `switch-tcp`, `point-at`, `snmp-off`, `restart-spooler` and `add` are ready only in a shell that is already elevated |
| `apply <plan id>` | Carries out a plan once, changing only what still matches; the administrator fixes through the window's own run with the helper's own job function |
| `undo <entry id>` | The window's Journal Undo for a port change, the SNMP check or an added printer this command line made, while what it set is still what Windows has; needs an elevated shell |
| `test-page <printer>` | The window's test page on one real printer (each call prints a sheet; at most 12 a day per printer and per port) |
| `history [--private]` | The fixes made on this PC (by the window, or by `apply`, `undo` and `test-page`), newest first, read from the window's journal, with the ones cut short and the ones that can be undone now marked |

It does what the window does, each change the window's own call, planned first and written to the
window's journal before and after. Without administrator rights: `use-online` takes a printer out
of "Use printer offline" (when Windows says no, the answer is `needs_admin`); `clear-my-jobs`
deletes your own jobs (your user name, from this PC, and your account's SID where Windows hands it
over) from one queue, a shared printer's too, at most 100, only the ones still as planned (a deleted
job is gone); `test-page` prints the window's page (no text of yours on it), never on a virtual
printer (PDF, XPS, OneNote, Fax, a file port: their dialogs would wait for nobody). From a shell
you already elevated, the window's administrator fixes run as the window's helper runs them,
without a prompt (the shell's elevation was your yes; a window started elevated works the same):
clearing a whole queue, switching a WSD printer to a TCP/IP port, pointing a port at a new
address, the SNMP check off, restarting (or starting) the Print Spooler, adding a printer by its
address, and Undo. Unelevated those answer `needs_admin`: VibePrint-cli.exe never asks for
administrator rights, starts no helper and opens no pipe to it. Restarting the spooler and the
purge step of clearing a queue stop the Print Spooler, so they run in a detached copy of
VibePrint-cli.exe that `apply` waits for: a command that is killed or times out never leaves the
spooler stopped. A plan is good for 1 hour and is applied once. A command that is killed leaves
its journal entry pending; the next `plan`, `apply`, `undo` or `test-page` settles it by what
Windows shows then.

From an elevated shell nothing rests on a file in VibePrint's data folder alone (any program of
your account can write those): a plan made there is bound by the SHA-256 of its exact file in the
administrator-only registry key `HKLM\SOFTWARE\VibePrint\Companion` (value `plan-<id>`), and an
elevated `apply` needs that record and uses it up (`plan_unbound` otherwise: a plan made
unelevated never runs with the elevated token); an administrator fix it made is recorded there by
the SHA-256 of its journal entry (value `fix-<entry id>`), and `undo` needs that record
(`no_record`), never the journal's word alone, so the window's own fixes are undone in the window.
Only those hashes and times are kept there. An elevated use leaves that small admin-only
registry key behind, which the per-user uninstaller cannot remove. An administrator can delete it
with `reg delete "HKLM\SOFTWARE\VibePrint" /f`.

A printer name you give only picks from the printers Windows lists now; it is never handed to
Windows as typed (a typed `\\server\printer` would make Windows contact that server). A connection
to another PC's printer is read as the window reads it (Windows asks the PC sharing it for its
state and queue, with your sign-in); of the writers only `clear-my-jobs` reaches it.

What it sends: `status` asks each network printer at the address its port points to, on this PC's
subnet or another one (a printer VLAN, a VPN), as the window does (3 pings, TCP connects to 9100,
631 and 515, one IPP question when 631 is open, SNMP v1 reads with the community the port is set
to, ARP); a port that names its printer by a host name is looked up through Windows first (a
one-label name, or one ending in `.local`, may go out by LLMNR, mDNS or a NetBIOS broadcast to the
whole local network). Only an unspecified, multicast or broadcast address is never asked.
`status --no-probe` sends nothing. `probe`, and a `plan` of `switch-tcp`, `point-at` or `add`, ask
one address the same way, with `public` only. `find` sends an mDNS browse
(to 224.0.0.251:5353) and TCP connects to 9100, 631 and 515 of every address of each own subnet
(a /24 or smaller, else the /24 around this PC), then IPP or SNMP (`public`) to those that answered;
on a work or customer network that looks like a port scan to security software. `find`'s own
network means the subnet of an adapter that is up, that Windows flags a hardware interface,
Ethernet or Wi-Fi, and whose driver names no VPN, virtual switch or tether; not link-local,
carrier-grade NAT or a special block. Every socket is on a port Windows picks, to send a question and read its reply: nothing
listens. No option takes an SNMP community, a password or a key. The commands that send are paced:
one at a time on the PC, one `find` a minute, a `status` that asks the printers every 10 s, one
`probe` of an address every 5 s (`busy`, `too_soon` with `retry_after_ms`). Those pacing records,
the test page's own, the saved plans (kept 30 days) and the background copies' run files (`runs`,
kept 30 days) are the command line's own files, in VibePrint's data folder (Local AppData; the
command line never reads the settings folder in Roaming AppData, so Roaming redirected to a server
alone changes nothing). When the data folder is kept on a server, it is never opened:
`status --no-probe` still answers, without the window's journal (`journal_state` `not_read`), and
so does `drivers`; the commands that read the journal or keep a record there answer
`profile_off_pc` (a `status` that asks the network names `--no-probe` in `error.items`).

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
  "version": "0.8.0",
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

Beyond the window's own fixes it changes nothing: it never installs or deletes a driver, never
writes the window's settings, opens no window or browser, never asks for administrator rights and
never checks for updates. `VibePrint.exe` itself is unchanged.

The command line's shared plumbing (`cli_guard`, `cli_core` and `cli_runs`) is the
[`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every VibeWare app. Not every app uses every part of it.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibeprint/releases) or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibePrint.exe, VibePrint-cli.exe and the uninstaller are code signed by "Open
Source Developer Ted Kenneth Johansen" (the certificate's name): right-click the file, Properties ›
Digital Signatures. Compare the installer's SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibePrint_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibePrint_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibePrint.exe`; it keeps what it saves in `VibePrint-data` next to the exe. Its SHA-256 is in
`SHA256SUMS.txt` as well.

The uninstaller removes both exes, the uninstaller itself, the licence files, the Start menu
shortcut, the install folder when nothing else is left in it, and the uninstall entry in the
registry (`HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\VibePrint`). It leaves your
settings in `%APPDATA%\com.tedkj.vibeprint` and the journal of fixes and the command line's files
in `%LOCALAPPDATA%\com.tedkj.vibeprint`. Delete those yourself to remove everything (without the
journal, no fix can be undone). The `HKLM\SOFTWARE\VibePrint` key an elevated command line may
have made stays too, as said above.

## Building from source

You need Rust on Windows (the MSVC target). `rust-toolchain.toml` pins Rust 1.99.1, and rustup
picks it up by itself.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibeprint.exe`, its command line at
`target\release\vibeprint-cli.exe`.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published.

`cargo audit` reports 0 vulnerabilities, and a handful of "unmaintained" notices for crates that
the UI toolkit (Slint) pulls in. Those have no fixed version upstream yet.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app, its command line and their installer,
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
