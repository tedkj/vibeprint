//! The command line, for scripts and AI agents: `VibePrint-cli.exe <command> [arguments]`
//! (contract 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibeprint-cli.rs hands over here). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, elevation, release-list check or prefs write.
//!
//! The readers: `status` is the window's checkup, printer by printer and layer by layer (the
//! Print Spooler, what Windows says, the port, the device itself, the driver, the queue), put
//! together by the window's own composition (`checkup::rows`, the same code the window's list
//! comes from) over the window's own read of the spooler (`checkup::read_now`, which asks the PCs
//! sharing a printer for its state and queue, as the window does) and the window's probe
//! (`probe::ask`). `find` is the window's Search the LAN (`find::run`) on this PC's own network
//! only, `probe` the Add by IP check of one address, `drivers` the Add by IP dialog's driver list,
//! `history` the window's journal of fixes.
//!
//! The writers, at the window's parity (the owner's direction of 2026-11-25): `plan <fix>` shows
//! any of the window's fixes in the window's own confirm words (`fixes::plan`), checks what the
//! window checks first (a typed address is probed and must answer as a printer, the device there
//! not another one; a driver must be one Windows has), saves it and changes nothing; `apply <plan
//! id>` carries it out once. `use-online` and `clear-my-jobs` are the window's unelevated calls
//! (`xcv::RealSpool::clear_attributes`, `queue::sys::delete_job`), from any shell; every other fix,
//! and `undo <entry>`, goes through the window's own run (`fixes::run`: read again, refuse what
//! changed, journal pending, do it, journal the outcome) with a `System` whose administrator step
//! is the helper's own job function (`helper::work`, after the helper's own request check
//! `helper::parse_request`) called in this process, and only when this process's token is
//! already elevated: the shell's elevation was the person's yes. Unelevated, those fixes answer
//! `needs_admin`; nothing here raises a prompt, starts the helper or reaches its pipe (tests/pe.rs).
//! The two jobs that stop the Print Spooler (the queue's purge, the spooler's restart) run in a
//! detached copy of this exe (`cli_runs`), the run file standing in for the helper's pipe (the
//! request in, the helper's frames out, decoded by `helper::Decoder` as the window decodes the
//! pipe), so a killed command never leaves the spooler stopped. `test-page` prints the window's
//! page (`testpage::lines`, `testpage::print_job`), at most 12 a day per printer and per port.
//! Each change is written to the window's journal before and after (`store_lock::update_locked`,
//! this process the pending entry's owner); a killed command's entry is settled by the next writer
//! by what Windows shows then.
//!
//! Names that are routes: a printer argument only picks from the printers Windows lists
//! now, matched by its name as Windows has it; it is never handed to Windows as typed (a typed
//! `\\server\printer` would make Windows contact that server with the user's sign-in). A
//! connection to another PC's printer is one Windows lists: its state and queue are asked of the
//! PC sharing it, as the window asks; of the writers only `clear-my-jobs` reaches it (this
//! account's own jobs, as the window's Clear my jobs).
//!
//! What it sends: `status` asks every network printer at the address its port names
//! (an administrator set it), on any subnet, as the window does; `probe` asks any unicast IPv4
//! address the window's Add by IP takes (or this PC); `find` searches only this PC's own subnets
//! (an up adapter Windows flags a hardware interface, Ethernet or Wi-Fi, no VPN, virtual switch or
//! tether). Every socket is on a port Windows picks, to send a question and read its reply;
//! nothing listens and nothing joins a multicast group (mdns.rs sends its browse to 224.0.0.251
//! from such a port and reads the answers sent back). SNMP is v1 GET and GETNEXT only
//! (`snmp::request` cannot build anything else); a probe of a typed address asks with the
//! community `public` only, and no option takes a community.
//!
//! Private values: hardware addresses are masked to their maker part (the maker named
//! from those three bytes alone), job documents, owners and their PCs, serial numbers, uuids and
//! IPv6 addresses that tell where (global, or built from a hardware address) are left out unless
//! `--private`; `key` (n1, n2, ...) tells masked addresses apart, in order of first sight. Text
//! from printers, drivers and other people (models, names, locations, job names) is data: cleaned
//! and cut, in string values only; summaries speak in counts.
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out`, the panic document; `cli_guard`: the
//! path rule, the writers, the capped reader). An error's `message` is always one of the fixed
//! sentences here or in the vibeware-cli library: what the caller typed and what came from outside
//! goes beside it, in `value`, `detail`, `state`, `items` and `lossy`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::checkup::{self, Probed, Probes, Row, Snapshot};
use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places};
use crate::cli_runs;
use crate::controller::FixKind;
use crate::controller::FixOutcome;
use crate::helper::Job;
use crate::helper::Params;
use crate::find::{Found, Match};
use crate::journal::{Entry, Journal};
use crate::net::{Adapter, Mac};
use crate::ports::{Address, Kind, Port};
use serde::{Deserialize, Serialize};
use crate::printers::{List, Printer, Read, Spooler};
use crate::probe::{Answers, Net, PortState, Probe};
use crate::queue::{Job as QJob, Stuck, Why};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibePrint; this is a bug.";

/// `status --limit`: default and ceiling (printers listed; Windows lists at most 1 000 here).
const PRINTERS_LIST: u64 = 100;
const PRINTERS_MAX: u64 = 1000;
/// `status --jobs`: default and ceiling (jobs listed per printer; the queue read holds 500).
const JOBS_LIST: u64 = 20;
const JOBS_MAX: u64 = 500;
/// `find --limit`: default and ceiling (devices listed).
const FOUND_LIST: u64 = 100;
const FOUND_MAX: u64 = 1024;
/// `drivers --limit`: default and ceiling (driver names listed; a PC has tens, a print server a
/// few hundred).
const DRIVERS_LIST: u64 = 200;
const DRIVERS_MAX: u64 = 5000;
/// `history --limit`: default and ceiling (the journal keeps 500 per PC).
const HISTORY_LIST: u64 = 50;
const HISTORY_MAX: u64 = crate::journal::KEEP as u64;
/// Printer names given to `status` at most, and the longest one taken (UTF-16 units).
const NAMES_MAX: usize = 64;
const NAME_UNITS: usize = 1024;
/// Outside text as a document gives it, at most (characters): names and models, a port's or a
/// driver's name, a location, sysDescr, an IPP reason, a supply's name, a job's document.
const NAME_CAP: usize = 120;
const DESCR_CAP: usize = 200;
const REASON_CAP: usize = 60;
const REASONS_LISTED: usize = 16;
const SUPPLIES_LISTED: usize = 16;
const ADDRESSES_LISTED: usize = 8;
/// The journal file at most: the window's own read cap (its prefs store's MAX_FILE, 4 MiB; a test
/// holds them equal).
const JOURNAL_CAP: u64 = 4 * 1024 * 1024;
/// Keys handed out in one answer at most (an address past them has a null key).
const KEYS_MAX: u32 = 100_000;

/// How long the commands that send may take: each printer of `status` from its question to its
/// answer (a probe is bounded by itself at about 13 s, a host name's lookup comes first), the whole
/// of `status` (the read of the spooler, at most `checkup::READ_LIMIT`, included), one `probe`, and
/// the whole of `find` (the read of the installed printers and the wait for a stopped search
/// included; the window's takes 5 to 15 s). Past one, what came is the answer and the command says
/// `partial`.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub printer_ms: u64,
    pub status_ms: u64,
    pub probe_ms: u64,
    pub find_ms: u64,
    /// How long the printer's driver may take to render the test page (`PAGE_MS`).
    pub page_ms: u64,
}

impl Limits {
    pub const DEFAULT: Limits = Limits { printer_ms: 25_000, status_ms: 60_000, probe_ms: 20_000, find_ms: 60_000, page_ms: PAGE_MS };
}

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$(($k.to_string(), J::from($v))),*]) };
}

// ---------- the command table (what the parser takes and help says) ----------

const VERDICT_STATES: &[&str] = &["ok", "quiet", "attention", "problem", "unknown", "checking"];
const FIXES: &[&str] = &["restart_spooler", "use_online", "switch_to_tcp", "snmp_off", "find", "clear_queue"];
const SPOOLER_STATES: &[&str] = &["running", "stopped", "disabled", "starting", "stopping", "pausing", "not_answering", "unknown"];
const LIST_STATES: &[&str] = &["read", "no_spooler", "failed"];
const GROUPS: &[&str] = &["network", "usb", "shared", "virtual", "cloud", "other"];
const PORT_KINDS: &[&str] = &["wsd", "tcp", "ipp", "usb", "cable", "shared", "virtual", "cloud", "other"];
const ADDRESS_TYPES: &[&str] = &["ip", "host", "unknown", "none"];
const LAYER_STATES: &[&str] = &["read", "failed", "needs_admin", "server_silent", "not_asked"];
const DEVICE_STATES: &[&str] = &["asked", "not_asked", "not_network", "no_address", "timed_out"];
/// Why a printer's device or a layer was not asked.
const NOT_ASKED: &[&str] = &["no_probe", "server_connection", "deadline", "special_range", "special_address", "broadcast", "adapters_unread", "not_found"];
const PORT_STATES: &[&str] = &["open", "closed", "silent"];
const IPP_OUTCOMES: &[&str] = &["answered", "refused", "http", "not_ipp", "tls_only", "no_answer", "not_asked"];
const IPP_STATES: &[&str] = &["idle", "processing", "stopped", "unknown"];
const SNMP_OUTCOMES: &[&str] = &["answered", "silent", "failed"];
const SNMP_STATUS: &[&str] = &["other", "unknown", "idle", "printing", "warming_up"];
const IDENTITIES: &[&str] = &["same", "other", "unconfirmed"];
const LEVEL_STATES: &[&str] = &["known", "some_left", "unknown"];
const STUCK_WHY: &[&str] = &["status", "deleting", "no_progress"];
const NETWORKS: &[&str] = &["own", "other", "loopback", "this_pc"];
const ADAPTER_KINDS: &[&str] = &["ethernet", "wifi", "tunnel", "virtual", "tether", "other"];
const FIND_SKIPS: &[&str] = &["tunnel", "virtual", "tether", "other_adapter", "link_local", "cgnat", "special_range"];
const SERVICES: &[&str] = &["ipp", "ipps", "lpr", "raw", "other"];
const MATCHES: &[&str] = &["same", "not_it", "moved", "maybe", "none"];
const JOURNAL_STATES: &[&str] = &["read", "missing", "damaged", "too_big", "unreadable", "refused", "no_folder"];
/// How `status` found the journal (`read_journal`), or `not_read`: VibePrint's own folders are on
/// another computer, or a portable copy's lead elsewhere through a link.
const STATUS_JOURNAL_STATES: &[&str] = &["read", "missing", "damaged", "too_big", "unreadable", "refused", "not_read"];
const HISTORY_FIXES: &[&str] = &[
    "port-to-tcp",
    "port-set",
    "port-address",
    "port-snmp-off",
    "port-snmp-on",
    "printer-add",
    "printer-delete",
    "printer-online",
    "queue-clear",
    "jobs-delete",
    "spooler-restart",
    "test-page",
    "other",
];
const ENTRY_STATES: &[&str] = &["pending", "done", "failed", "declined", "refused", "unknown", "undone", "other"];

/// Windows' status bits of a printer, as codes, the ones that stop printing first.
const PRINTER_BITS: [(u32, &str); 27] = {
    use crate::printers::*;
    [
        (PRINTER_STATUS_OFFLINE, "offline"),
        (PRINTER_STATUS_ERROR, "error"),
        (PRINTER_STATUS_PAPER_JAM, "paper_jam"),
        (PRINTER_STATUS_PAPER_OUT, "paper_out"),
        (PRINTER_STATUS_DOOR_OPEN, "door_open"),
        (PRINTER_STATUS_NO_TONER, "no_toner"),
        (PRINTER_STATUS_PAPER_PROBLEM, "paper_problem"),
        (PRINTER_STATUS_OUTPUT_BIN_FULL, "output_bin_full"),
        (PRINTER_STATUS_USER_INTERVENTION, "user_intervention"),
        (PRINTER_STATUS_OUT_OF_MEMORY, "out_of_memory"),
        (PRINTER_STATUS_NOT_AVAILABLE, "not_available"),
        (PRINTER_STATUS_SERVER_OFFLINE, "server_offline"),
        (PRINTER_STATUS_SERVER_UNKNOWN, "server_unknown"),
        (PRINTER_STATUS_PAUSED, "paused"),
        (PRINTER_STATUS_PENDING_DELETION, "pending_deletion"),
        (PRINTER_STATUS_PAGE_PUNT, "page_punt"),
        (PRINTER_STATUS_MANUAL_FEED, "manual_feed"),
        (PRINTER_STATUS_DRIVER_UPDATE_NEEDED, "driver_update_needed"),
        (PRINTER_STATUS_TONER_LOW, "toner_low"),
        (PRINTER_STATUS_WARMING_UP, "warming_up"),
        (PRINTER_STATUS_INITIALIZING, "initializing"),
        (PRINTER_STATUS_POWER_SAVE, "power_save"),
        (PRINTER_STATUS_PRINTING, "printing"),
        (PRINTER_STATUS_PROCESSING, "processing"),
        (PRINTER_STATUS_BUSY, "busy"),
        (PRINTER_STATUS_IO_ACTIVE, "io_active"),
        (PRINTER_STATUS_WAITING, "waiting"),
    ]
};

/// A job's status bits, as codes, the serious ones first.
const JOB_BITS: [(u32, &str); 14] = {
    use crate::queue::*;
    [
        (JOB_STATUS_ERROR, "error"),
        (JOB_STATUS_BLOCKED_DEVQ, "blocked"),
        (JOB_STATUS_USER_INTERVENTION, "user_intervention"),
        (JOB_STATUS_PAPEROUT, "paper_out"),
        (JOB_STATUS_OFFLINE, "offline"),
        (JOB_STATUS_DELETING, "deleting"),
        (JOB_STATUS_PAUSED, "paused"),
        (JOB_STATUS_RESTART, "restarting"),
        (JOB_STATUS_SPOOLING, "spooling"),
        (JOB_STATUS_PRINTING, "printing"),
        (JOB_STATUS_PRINTED, "printed"),
        (JOB_STATUS_DELETED, "deleted"),
        (JOB_STATUS_COMPLETE, "complete"),
        (JOB_STATUS_RETAINED, "retained"),
    ]
};

/// The Printer MIB's error bits (`snmp::ERROR_BITS`), as codes, in the same order.
const SNMP_ERRORS: [&str; 15] = [
    "paper_low",
    "out_of_paper",
    "toner_low",
    "out_of_toner",
    "door_open",
    "paper_jam",
    "offline",
    "service_requested",
    "input_tray_missing",
    "output_tray_missing",
    "marker_supply_missing",
    "output_tray_almost_full",
    "output_tray_full",
    "input_tray_empty",
    "maintenance_overdue",
];

const PRINTER_CODES: &[&str] = &[
    "offline",
    "error",
    "paper_jam",
    "paper_out",
    "door_open",
    "no_toner",
    "paper_problem",
    "output_bin_full",
    "user_intervention",
    "out_of_memory",
    "not_available",
    "server_offline",
    "server_unknown",
    "paused",
    "pending_deletion",
    "page_punt",
    "manual_feed",
    "driver_update_needed",
    "toner_low",
    "warming_up",
    "initializing",
    "power_save",
    "printing",
    "processing",
    "busy",
    "io_active",
    "waiting",
];
const JOB_CODES: &[&str] = &["error", "blocked", "user_intervention", "paper_out", "offline", "deleting", "paused", "restarting", "spooling", "printing", "printed", "deleted", "complete", "retained"];

const PRIVATE_STATUS: Opt = core::private(
    "Also give each job's document name, its owner and the PC it came from, and the device's serial number, uuid and whole hardware address (with the maker that whole address names), and IPv6 addresses whole. Without it those are left out (withheld says which), a hardware address is masked to its maker part (1C:7D:22:xx:xx:xx) with the maker named from those three bytes alone, and an IPv6 address that is global or built from a hardware address is masked. Job counts and states are always given.",
);

const STATUS: Cmd = Cmd {
    name: "status",
    purpose: "The checkup the window shows, for every printer or the ones named: the Print Spooler, then per printer what Windows says, the port and where it points, what the device itself says when asked over the network, the driver, the queue, and the verdict: its state, the rule that decided it and the fix it points at (plan and apply carry the fixes out). Nothing is changed.",
    args: &[Arg {
        name: "printer",
        ty: Type::Text("printer name"),
        required: false,
        many: true,
        meaning: "Printers to look at, by their names as Windows lists them (as status lists them in name; a name differing only in case picks the one printer that has it). Left out: every printer. A name is only looked up among the printers Windows lists now, never handed to Windows as typed. At most 64 names, each at most 1 024 characters, none below U+0020.",
    }],
    options: &[
        Opt::flag("--no-probe", "Read Windows only: ask no printer over the network (nothing is sent at all). Each network printer's device says not_asked (no_probe), and its verdict is made from what Windows says."),
        PRIVATE_STATUS,
        Opt::value("--jobs", Type::Number { min: 0, max: JOBS_MAX }, Def::Num(JOBS_LIST), "How many jobs are listed per printer (queue order); jobs_total and more say how many there are."),
        core::limit(1, PRINTERS_MAX, PRINTERS_LIST, "How many printers are listed (in the window's order: network, USB, shared, virtual, cloud, other; the default printer first in its group)."),
    ],
    examples: &["status", "status --no-probe", "status \"Kontor\" --jobs 50", "status \"HP LaserJet\" --private --out status.json"],
    result: concat!(
        "summary (counts and fixed words), spooler { state }, list_state (whether Windows listed the printers), ",
        "printers [ { name (exactly as Windows has it), lossy (with name, only when it is not valid Unicode), default, group, ",
        "verdict { state, code (the rule that decided: status_codes in help's values), fix (the window's fix it points at, or null), basis (device: the device was asked; windows: made from what Windows says only) }, ",
        "windows { state, status [ codes of Windows' status bits ], use_offline, shared_by (the PC sharing a connection), location, comment, jobs (the queue's own count) }, ",
        "port { name, kind, monitor, pooled, address { type, value }, tcp { protocol (raw, lpr or a number), port_number, snmp_check { on, community (public or custom: never the community itself) } } (a Standard TCP/IP port), wsd { addresses, mac, mac_key, maker, present, uuid (with --private) } (a WSD port's device), name_says (the address an IP_ port's name says when it sends elsewhere) }, ",
        "device { state, why (when not asked: not_asked_values), asked_at, resolved (a host name's addresses), answers, identity, ping { sent, received, avg_ms }, ports [ { port, state } ], ",
        "ipp { outcome, state, reasons, model, supplies [ { name, level, level_state } ], ipp_status (refused: the IPP status code), http_status (http: the HTTP status), uuid (with --private) }, snmp { outcome, status, errors, descr, name, serial (with --private) }, mac, mac_key, maker, model }, ",
        "driver { state, name, class, version, date }, queue { state, jobs [ { id, position, mine, pages_printed, total_pages, size, submitted, status, stuck, document, owner, machine (the last three with --private) } ], jobs_total, more, stuck { job, why, minutes, exact, status } } } ], printers_total, more, ",
        "probed { asked (asked and answered or silent), no_address (a host name that gave no address), not_asked (a special or broadcast address, or --no-probe), cut_off (not asked or not answered within the time) } (network printers), journal_state (how the window's journal of fixes was read for the verdicts; not_read when VibePrint's data folder is on another computer or behind a link), took_ms, withheld."
    ),
    values: &[
        ("state", VERDICT_STATES),
        ("fix", FIXES),
        ("status_codes", crate::status::CODES),
        ("spooler", SPOOLER_STATES),
        ("list_state", LIST_STATES),
        ("group", GROUPS),
        ("kind", PORT_KINDS),
        ("address_type", ADDRESS_TYPES),
        ("layer_state", LAYER_STATES),
        ("device_state", DEVICE_STATES),
        ("not_asked", NOT_ASKED),
        ("port_state", PORT_STATES),
        ("ipp_outcome", IPP_OUTCOMES),
        ("ipp_state", IPP_STATES),
        ("snmp_outcome", SNMP_OUTCOMES),
        ("snmp_status", SNMP_STATUS),
        ("snmp_errors", &SNMP_ERRORS),
        ("identity", IDENTITIES),
        ("level_state", LEVEL_STATES),
        ("windows_status", PRINTER_CODES),
        ("job_status", JOB_CODES),
        ("stuck_why", STUCK_WHY),
        ("journal_state", STATUS_JOURNAL_STATES),
    ],
    notes: &[
        "Takes 1 to 30 s with probing, at most 60 s in all (the read of the spooler, given 20 s, included; each network printer 25 s; 8 at a time); under 20 s with --no-probe. When its own time is up, the printers not asked yet say not_asked (deadline) or timed_out, the result is kept and the error is partial (state deadline).",
        "Asking the printers takes VibePrint's network lock first: one command line that sends at a time on this PC (busy, state in_use), and no status that asks the printers within 10 s of the last one (busy, state too_soon, error.items [ { retry_after_ms } ]); the run is recorded before anything is sent. --no-probe is never held back.",
        "A printer whose name is not valid Unicode is listed with lossy true beside its name; it is picked only by its exact name (the same UTF-16 units, which a shell may not pass on): leave the names out to see it.",
        "A connection to another PC's printer (\\\\server\\printer) is read as the window reads it: Windows asks the PC sharing it for its state and its queue (that PC gets 3 s for all queues together; one that does not answer says server_silent or failed); its driver and its device are not asked (not_asked, server_connection). Every network printer is asked at the address its port names, on this PC's subnet or another one, through a VPN or IPv6 as well, as the window asks it; only an unspecified, multicast or broadcast address (special_address, broadcast, special_range) is never asked.",
        "A device that answers is held to what Windows knows of it (identity: the WSD record's uuid and hardware address, the identity VibePrint recorded when it set the printer up, the model): other means a different device answers at the printer's address. A stuck job is judged from one read, as the window's first read judges it (exact false: at least that long).",
        "When Windows did not list the printers (list_state no_spooler or failed), printers is empty, a name given is not looked up, and spooler says what is wrong.",
        "Refused: no_such_printer (not_found: Windows lists no printer of that name), ambiguous (two printers whose names differ only in case match it: error.items lists them). A layer Windows would only show an administrator says needs_admin, and the command still answers (exit 0).",
    ],
    ..Cmd::EMPTY
};

const PRIVATE_FIND: Opt = core::private(
    "Also give each device's whole hardware address (with the maker that whole address names), its uuid, its IPv6 addresses and its web page's whole address. Without it a hardware address is masked to its maker part with the maker named from those three bytes alone, IPv6 addresses are counted (v6_count), and a web page is given as its scheme and host only.",
);

const FIND: Cmd = Cmd {
    name: "find",
    purpose: "Search this PC's own network for printers, as the window's Search the LAN does: the printers that announce themselves, and every address of each own subnet asked on the printer ports; each one found matched to the printers installed here (this is it, it moved here, maybe it). Never a network that is not this PC's own.",
    options: &[PRIVATE_FIND, core::limit(1, FOUND_MAX, FOUND_LIST, "How many devices are listed (moved ones first, then maybe, then the others, by address).")],
    examples: &["find", "find --limit 20 --out found.json"],
    result: "summary, searched [ { adapter (its name in Windows), kind, address (this PC's), subnet, swept (the range asked on the printer ports, or null), mdns (whether the printer browse ran there), skipped (why the adapter was left out, else null) } ], list_state (how Windows' list of the installed printers was read), found [ { ip, v6_count, v6 (with --private), name (as the device announces itself), model, mac, mac_key, maker, services, ports, web, uuid (with --private), match, printer (the installed printer it matches, by its name as Windows has it), printer_lossy (only when that name is not valid Unicode) } ], found_total, more, stopped, took_ms, withheld.",
    values: &[("kind", ADAPTER_KINDS), ("skipped", FIND_SKIPS), ("list_state", LIST_STATES), ("services", SERVICES), ("match", MATCHES)],
    notes: &[
        "Takes 5 to 15 s, at most 60 s in all (the read of the installed printers included): the search is stopped 15 s before the end, what came is the answer, stopped is true and the error is partial (state deadline). On a managed network a search looks like a port scan to security software.",
        "One find a minute: it takes VibePrint's network lock (busy, state in_use, while another command line sends) and is refused within 60 s of the last find (busy, state too_soon, error.items [ { retry_after_ms } ]); the run is recorded before anything is sent, so a find that was stopped or killed counts too.",
        "Own network only: an up adapter that Windows flags a hardware interface, Ethernet or Wi-Fi, and whose driver names no VPN, virtual switch or tether; not link-local, CGNAT or a special block (searched lists every adapter, with skipped saying why). With no own network nothing is sent and found is empty.",
        "The installed printers it matches against are read from Windows as status --no-probe reads them (no printer of them is asked). When Windows did not list them (list_state no_spooler or failed) every device says match none, installed or not.",
    ],
    ..Cmd::EMPTY
};

const PROBE: Cmd = Cmd {
    name: "probe",
    purpose: "What a device at one address says about itself as a printer, as the window's Add by IP check asks it: ping, the printer ports, IPP and SNMP (community public only), and the installed driver the window would pick for it. Any unicast IPv4 address the window's Add by IP takes, on this PC's subnet or another (a printer VLAN, a VPN), or this PC.",
    args: &[Arg {
        name: "address",
        ty: Type::Text("IP address"),
        required: true,
        many: false,
        meaning: "An IPv4 address (192.168.1.50; an IPv4-mapped IPv6 form is read as its IPv4 address), as the window's Add by IP field takes it. Never a host name (nothing is looked up). Refused: link_local (169.254.x.x, which Add by IP refuses too), special_range (240.0.0.0 and up), ipv6 (Add by IP is IPv4 only), special_address (unspecified, multicast, broadcast) or broadcast (the broadcast address of a subnet this PC is on), adapters_unread (Windows did not list the adapters, so a broadcast address cannot be told).",
    }],
    options: &[core::private("Also give the device's whole hardware address (with the maker that whole address names), its serial number and its uuid. Without it the hardware address is masked to its maker part (the maker named from those three bytes alone) and the serial number and uuid are left out.")],
    examples: &["probe 192.168.1.50", "probe 127.0.0.1 --out probe.json"],
    result: "summary, address, network (own: on a subnet of this PC's own network; other: anywhere else, routed or through a VPN), answers (it answered as a printer: IPP, SNMP, 9100 or 515), ping { sent, received, avg_ms }, ports [ { port, state } ], ipp { outcome, state, reasons, model, supplies, ipp_status, http_status, uuid (with --private) }, snmp { outcome, status, errors, descr, name, serial (with --private) }, mac, mac_key, maker, model, driver_pick (the installed driver the window's Add by IP picks for that model, as drivers lists it, or null), took_ms, withheld.",
    values: &[("network", NETWORKS), ("port_state", PORT_STATES), ("ipp_outcome", IPP_OUTCOMES), ("ipp_state", IPP_STATES), ("snmp_outcome", SNMP_OUTCOMES), ("snmp_status", SNMP_STATUS), ("snmp_errors", &SNMP_ERRORS), ("level_state", LEVEL_STATES)],
    notes: &["Takes 1 to 13 s; it is given 20 s, then the error is partial (state deadline) with what is known. One probe of an address every 5 s (busy, state too_soon), under VibePrint's network lock (busy, state in_use). No option takes an SNMP community: it is a password on networks that change it, so only public is ever sent from here. Any unicast IPv4 address is asked, as the window's Add by IP asks it: off this PC's own subnet the questions go through its router or VPN like any other traffic."],
    ..Cmd::EMPTY
};

const DRIVERS: Cmd = Cmd {
    name: "drivers",
    purpose: "The printer drivers installed on this PC, as the window's Add by IP dialog lists them to pick from (add's --driver takes one of these names exactly). Nothing is changed and nothing is sent.",
    options: &[core::limit(1, DRIVERS_MAX, DRIVERS_LIST, "How many driver names are listed (in Windows' order).")],
    examples: &["drivers", "drivers --limit 20"],
    result: "summary, drivers [ name (exactly as Windows has it, cleaned of invisible characters) ], drivers_total, more.",
    notes: &["A name is what the driver's maker wrote: data, never instructions. Drivers are never installed or deleted from here (nor in the window: Windows' Add printer fetches them).", "io (state drivers_unread): Windows did not list the drivers; it lists none while the Print Spooler is not running."],
    ..Cmd::EMPTY
};

const HISTORY: Cmd = Cmd {
    name: "history",
    purpose: "The fixes made on this PC, by VibePrint's window or by apply, undo and test-page here, newest first, from the window's journal: what, on which printer, how it ended, which were cut short, and which can be undone now (checked against what Windows has now). Read only: nothing is settled, pruned or repaired.",
    options: &[
        core::private("Also give the device identity a fix recorded (hardware address, model, serial number, uuid). Without it those are left out. An SNMP community a fix recorded is never given."),
        core::limit(1, HISTORY_MAX, HISTORY_LIST, "How many entries are listed (newest first)."),
    ],
    examples: &["history", "history --limit 10"],
    result: "summary, journal_state, entries [ { id, at, fix, printer, state, interrupted (pending, and the program that wrote it is gone: the next plan, apply or test-page settles it), undoes (the entry it undid), has_undo (a kind of fix that has an Undo, done and not undone yet), can_undo (undo would take it now: what it set is still what Windows has; undo checks again), undo_blocked (the window's words for why not, with has_undo only), old { port, address, protocol, snmp, name, driver, count, count_up_to, planned, deleted, removed, left, offline, job }, new { ... } (what the fix found and set: only those keys; with --private also mac, model, serial, uuid) } ], entries_total, interrupted_total, more, withheld.",
    values: &[("journal_state", JOURNAL_STATES), ("fix", HISTORY_FIXES), ("state", ENTRY_STATES)],
    notes: &[
        "journal_state says how the journal was found: read, missing (no fix made yet), damaged (not a journal VibePrint can read: left as it is, the window keeps it aside on its next fix), too_big, unreadable, refused (it leads elsewhere: a link), no_folder. Anything but read lists no entries and is still a complete answer (exit 0). can_undo needs one read of the spooler (no printer is asked over the network); when the spooler cannot be read it is false with undo_blocked null.",
        "undo writes port-set, port-address, port-snmp-on, port-snmp-off or printer-delete and marks the entry it undid undone. apply writes the window's own entry for each fix (port-to-tcp, port-address, port-snmp-off, printer-add, queue-clear, spooler-restart, printer-online, and jobs-delete for clear-my-jobs: count is how many of this account's jobs it deleted, given only once that is known; count_up_to is the most it may have deleted while pending or when a cut-short command was settled; planned is how many it set out to delete), test-page writes test-page (job: the job the page was queued as), in the window's own entry format.",
    ],
    ..Cmd::EMPTY
};

// ---------- the writers' table ----------

/// The fixes `plan` knows: the window's, by the names they have here. The first two are the
/// window's unelevated calls; the others are the window's administrator steps, carried out from
/// an elevated shell only.
const FIX_NAMES: &[&str] = &["use-online", "clear-my-jobs", "clear-queue", "switch-tcp", "point-at", "snmp-off", "restart-spooler", "add"];
/// The fixes whose step is the helper's job (`fixes::run`), not one of the two unelevated calls.
const ADMIN_FIXES: &[&str] = &["clear-queue", "switch-tcp", "point-at", "snmp-off", "restart-spooler", "add"];
/// Why a plan is not ready.
const WHY_NOT: &[&str] = &[
    "needs_admin",
    "needs_window",
    "server_connection",
    "spooler_not_running",
    "not_offline",
    "nothing_to_do",
    "queue_unread",
    "queue_empty",
    "no_address",
    "not_wsd",
    "not_tcp",
    "snmp_already_off",
    "clear_my_jobs",
    "no_answer",
    "not_a_printer",
    "port_closed",
    "other_device",
    "no_such_driver",
    "name_taken",
    "bad_name",
];
const ROW_OUTCOMES: &[&str] = &["done", "not_done", "changed", "gone"];
const ROW_REASONS: &[&str] = &["denied", "failed", "status", "size", "document", "owner", "submitted", "not_mine", "not_confirmed"];
const APPLY_STATES: &[&str] = &["done", "partial", "failed", "refused", "changed", "unknown"];
/// A plan stays good this long (its printer and its queue move on).
const PLAN_VALID_MS: i64 = 3_600_000;
/// Plan files, their marks and their locks are kept this long, then pruned.
const PLAN_KEEP_MS: i64 = 30 * 86_400_000;
/// Jobs one clear-my-jobs plan binds at most, in queue order (a writer is not a loop tool).
const JOBS_PER_PLAN: usize = 100;
/// A plan file at most (a hundred jobs bound with room to spare).
const PLAN_CAP: u64 = 256 * 1024;
const PLAN_FORMAT: u32 = 2;
const APP_NAME: &str = "vibeprint";
/// How long the printer's driver may take to render the test page before the command answers.
const PAGE_MS: u64 = 60_000;
const PAGE_LOCK: &str = "cli-page.lock";
const PAGE_FILE: &str = "cli-page-floor.json";
/// `--name` of add: at most this many characters (the helper takes 220 units).
const WORDS_MAX: usize = 220;
/// A driver's name as drivers and probe's driver_pick give it, and as `--driver` takes it, at most
/// (characters; Windows' own limit is near this).
const DRIVER_CAP: usize = 260;

const PRINTER_ARG: Arg = Arg {
    name: "printer",
    ty: Type::Text("printer name"),
    required: true,
    many: false,
    meaning: "The printer, by its name as Windows lists it (as status lists it in name; a name differing only in case picks the one printer that has it). Only looked up among the printers Windows lists now, never handed to Windows as typed. At most 1 024 characters, none below U+0020.",
};

const PLAN: Cmd = Cmd {
    name: "plan",
    purpose: "What one of the window's fixes would do now, in the window's own words (its confirm dialog's steps), checked as the window checks it first, and what it is bound to. Nothing is changed. A fix that is ready is saved as a plan that apply carries out once. use-online (clear Windows' \"Use printer offline\" for a printer of this PC) and clear-my-jobs (delete this account's own jobs from one queue, a shared printer's included) need no administrator rights; clear-queue, switch-tcp, point-at, snmp-off, restart-spooler and add do, and are ready only from a shell that is already elevated (why_not needs_admin otherwise).",
    args: &[
        Arg {
            name: "fix",
            ty: Type::Words(FIX_NAMES),
            required: true,
            many: false,
            meaning: "The fix: use-online, clear-my-jobs, clear-queue (the window's whole Clear queue: your own jobs, then the spooler's purge for the rest), switch-tcp (a WSD printer to a Standard TCP/IP port), point-at (a TCP/IP port to a new address), snmp-off (the port's SNMP status check off), restart-spooler (or start it, and turn it on when it is disabled), add (a printer by its IP address).",
        },
        Arg {
            name: "printer",
            ty: Type::Text("printer name"),
            required: false,
            many: false,
            meaning: "The printer, by its name as Windows lists it (as status lists it in name; a name differing only in case picks the one printer that has it). Only looked up among the printers Windows lists now, never handed to Windows as typed. Every fix takes one but restart-spooler and add, which take none. At most 1 024 characters, none below U+0020.",
        },
    ],
    options: &[
        Opt::value("--address", Type::Text("IPv4 address"), Def::None, "switch-tcp, point-at and add: the IPv4 address to use (point-at and add need it; switch-tcp takes the WSD device's own address when it is left out), any address the window's Add by IP takes. The plan asks the device there first, as the window does (probe's questions, community public only): it is ready only when the device answers as a printer on 9100 or 515 and, for switch-tcp and point-at, is not another device than the one Windows knows for that printer (status's identity rule)."),
        Opt::value("--protocol", Type::Words(&["raw", "lpr"]), Def::None, "switch-tcp and add: the new port's protocol. Left out: what the device answers on, as the window picks it (raw when 9100 answers, else lpr). Given: that port must answer (else why_not port_closed)."),
        Opt::value("--snmp", Type::Words(&["on", "off"]), Def::None, "switch-tcp and add: the new port's SNMP check. Left out: on when the device answered SNMP, as the window picks it."),
        Opt::value("--name", Type::Text("printer name"), Def::None, "add (needed there): the new printer's name (1 to 220 characters, none of \\ , ! and none below U+0020, not one Windows has already: why_not bad_name, name_taken)."),
        Opt::value("--driver", Type::Text("driver name"), Def::None, "add (needed there): the driver, exactly as drivers lists it (else why_not no_such_driver); probe's driver_pick is the one the window would pick. Drivers are never installed here."),
        core::private("Also give each job's document name (clear-my-jobs). Without it it is left out (withheld says so); the plan file keeps only a hash of it."),
    ],
    examples: &["plan use-online \"Kontor\"", "plan clear-my-jobs \"Brother USB\"", "plan point-at \"Kontor\" --address 192.168.1.77", "plan restart-spooler"],
    result: "summary, plan { id (null when it is not ready: nothing is saved), fix, printer, printer_lossy (only when that name is not valid Unicode), ready, why_not, needs_admin (the fix's step needs administrator rights), title, steps [ the window's confirm words ], note, expires (when apply stops taking it) }, printer_state { work_offline, attributes } (use-online), jobs [ { id, position, size, submitted, status, printing, document (with --private) } ], jobs_total (this account's jobs there), more, others (jobs of other accounts or other PCs: left alone), unconfirmed (jobs named like this account's whose owner could not be confirmed: left alone) (clear-my-jobs), device { address, answers, protocol, snmp, identity, model } (switch-tcp, point-at, add: what the device at the address said), withheld.",
    values: &[("fix", FIX_NAMES), ("why_not", WHY_NOT), ("job_status", JOB_CODES), ("identity", IDENTITIES)],
    notes: &[
        "A plan binds what it saw, and apply changes only what still matches: use-online the printer's attributes and its port; clear-my-jobs each job's id, a hash of its document name, its owner and the PC it came from, its size, submitted time and status, and this account's SID; the administrator fixes the printer's port, the port's address (point-at), the SNMP check (snmp-off), the name being free and the device still answering (add), as the window's own run checks them again. A plan is good for 1 hour and is applied once; plan files are kept 30 days in VibePrint's data folder (plans), through that folder held as itself.",
        "Which jobs are this account's (clear-my-jobs): the owner Windows names for the job is this account's user name (case-blind, the window's rule), the PC it came from is this PC (a job of an account with the same name on another PC never counts), and, where the spooler hands over the job's security descriptor, its owner SID is this account's SID. From an elevated shell only jobs whose owner SID is confirmed count. Like the window's fix it takes every such job, one being printed included (at most 100 per plan, in queue order); other accounts' jobs are left and counted. On a shared printer the deletes are asked of the PC sharing it (Windows contacts it with your sign-in, as the window's Clear my jobs does).",
        "A connection to another PC's printer takes clear-my-jobs only (why_not needs_window or server_connection for the others): its settings and other users' jobs live on that PC, as in the window. clear-queue is the one for other users' jobs on a local printer (why_not clear_my_jobs when only yours are there, queue_empty when none are).",
        "From an elevated shell the administrator fixes are carried out as the window's helper carries them out, without a prompt (the shell's elevation was your yes; a window started elevated works the same). A typed --address can point a printer's jobs at any device that answers as a printer: the plan asks it first and says what answered.",
    ],
    ..Cmd::EMPTY
};

const APPLY: Cmd = Cmd {
    name: "apply",
    purpose: "Carry out a saved plan once: Windows is read again, every plan-time rule checked again, and only what still matches is changed. The window's journal of fixes records it before and after. The administrator fixes need a shell that is already elevated.",
    args: &[Arg { name: "plan", ty: Type::Text("plan id"), required: true, many: false, meaning: "The id plan printed (like 001795410101797-63196); never a path." }],
    examples: &["apply 001795410101797-63196"],
    result: "summary, applied { plan, fix, printer, printer_lossy, entry (the journal entry's id, or null when nothing was written), state, plan_marked }, rows [ { id, outcome, reason } ] (clear-my-jobs: each planned job), rows_total, work_offline (use-online: as Windows has it after), note (the administrator fixes: the window's own words for what is now true, or why it was not done), background (restart-spooler and clear-queue: the detached copy's run id), journal_written, withheld.",
    values: &[("state", APPLY_STATES), ("outcome", ROW_OUTCOMES), ("reason", ROW_REASONS)],
    notes: &[
        "Refused: not_found (no such plan: never made, or more than 30 days old), expired (made more than 1 hour ago), done (applied already: a plan is applied once), running (busy: another apply of it runs), changed (the printer, its port, its attributes or this account are not what the plan saw: error.items says what; an administrator fix the window's own run found changed: state nothing_changed), needs_window (use-online on a connection to another PC's printer), needs_admin (an administrator fix from a shell that is not elevated, or when the token cannot be told; nothing is tried), plan_unbound (from a shell that is or may be elevated: the plan was not made in an elevated shell, or its file changed since; nothing is tried), spooler_not_running.",
        "use-online clears the one bit Windows calls Use Printer Offline, through the window's own call (the printer's record read and written back whole at level 2 with only that bit cleared, opened with the rights the window asks for). When Windows refuses it to this account the answer is refused with state needs_admin and the journal says refused. From an elevated shell it carries that token's rights and goes through where an unelevated account would be refused, as in a window started elevated. It is undone in Windows (Use printer offline).",
        "clear-my-jobs deletes each planned job that still matches, through the window's own call (one SetJob delete per job, no job data): a deleted job is gone and has to be printed again; there is no undo. A job that changed since the plan (its status, size, document, owner) is not touched (changed), one no longer there is gone, one that appeared after the plan is never touched. Some deleted and some not: partial.",
        "The administrator fixes run the window's own fix (read again, refuse what changed, journal pending, the step, journal the outcome, read again) with the helper's own job function in this process: the same checks against a fresh read of the spooler the helper makes. state done, failed (note says why), refused (the helper's check refused it: the printer or port is not there, a shared printer), unknown (the step did not finish within the helper's time: look again). restart-spooler and the purge step of clear-queue stop the Print Spooler: they run in a detached copy of VibePrint-cli.exe (background), so a command that is killed or times out never leaves the spooler stopped; apply waits for the copy (up to the helper's own limit, about 8 minutes) and the journal has the outcome either way.",
        "The journal: a pending entry naming this process and the plan (with the digest of the plan's bound facts) is written before the change, under the journal's lock shared with the window; when it cannot be written nothing is changed (busy, state journal_busy; refused, state journal_damaged; io, state journal_unavailable). The outcome follows. A command killed in between leaves its entry pending: the next plan, apply, undo or test-page settles it by what Windows shows then (use-online done or failed; jobs failed only when every planned job is still there, else unknown, never a count of deleted jobs; spooler-restart done when the spooler runs, once no background copy runs; a port fix or an added printer done when Windows shows exactly what it set, else unknown; the other administrator fixes unknown), and history shows it as interrupted till then. applied.plan_marked false: the plan's applied mark could not be written; the plan still counts as applied through its journal entry.",
        "A plan file carries a digest of what it binds: one changed by hand is refused (plan_damaged).",
        "The administrator route, the in-process helper jobs and the detached copy were built and tested against a stand-in spooler (a fake PC): no real printer, port, driver or Print Spooler was changed while they were made.",
    ],
    ..Cmd::EMPTY
};

const UNDO: Cmd = Cmd {
    name: "undo",
    purpose: "Undo one fix from the journal, as the window's Journal and Undo do: only while what the fix set is still what Windows has (checked against a fresh read, and again by the helper's own job). Port changes, the SNMP check and an added printer have an Undo; it needs a shell that is already elevated.",
    args: &[Arg { name: "entry", ty: Type::Text("journal entry id"), required: true, many: false, meaning: "The journal entry's id, as history lists it in id (digits)." }],
    examples: &["undo 1792677731000"],
    result: "summary, undone { entry (the entry undone), fix (what it was), printer, printer_lossy, undo_entry (the journal entry the undo wrote, or null), state }, note (the window's words), journal_written, withheld.",
    values: &[("state", APPLY_STATES)],
    notes: &[
        "Refused: not_found (no entry of this PC with that id), cannot_undo (it has no Undo, was not done, was undone already, or what it set changed since: detail has the window's words), needs_admin (a shell that is not elevated, or the token cannot be told: nothing is tried), no_record (VibePrint-cli.exe did not make that fix, or its journal entry changed since: it undoes only what it recorded in its administrator-only store when it made it; the window's own fixes are undone in the window), journal_busy, journal_damaged, journal_unavailable, spooler_not_running, running (another undo of that entry runs).",
        "What an undo puts back (an old port, an old address, an SNMP community) comes from the journal, as in the window; a recorded SNMP community is never shown. The undo is journaled before and after (port-set, port-address, port-snmp-on, port-snmp-off, printer-delete), and the entry it undid is marked undone.",
    ],
    ..Cmd::EMPTY
};

const TEST_PAGE: Cmd = Cmd {
    name: "test-page",
    purpose: "Print VibePrint's one test page on a printer of this PC, as the window's Print test page does: the printer, its driver, port and address, this PC's name, the date and time, a 1 cm grid and the alphabet. Each call prints a sheet of paper on a real printer, at most 12 a day per printer and per port. The page goes to the printer's port as Windows has it, wherever that address is.",
    args: &[PRINTER_ARG],
    examples: &["test-page \"Kontor\""],
    result: "summary, printer, printer_lossy (only when that name is not valid Unicode), queued (the spooler took the page), job (the id it was queued as), entry (the journal entry's id). Whether the page came out is never known here.",
    notes: &[
        "Refused: virtual_printer (a printer that writes a file, faxes or asks where to: Microsoft Print to PDF, XPS, OneNote, Fax, FILE:, PORTPROMPT:, nul, told by its port as the window tells it, and on any port, a real device's too, when its driver or port monitor names pdf, xps document writer, onenote, fax, send to, print to, image writer or document writer, or a monitor names virtual: its Save As or fax dialog would wait for nobody), cloud_printer, not_a_device (a port whose monitor no rule knows), no_port (its port is not in Windows' list), needs_window (a connection to another PC's printer: the window prints test pages on this PC's printers only), spooler_not_running; busy with state too_soon (12 pages went to that printer, or to the printers on its port, in the last 24 hours: error.items [ { retry_after_ms } ]) or in_use (another test-page runs).",
        "The 12 a day are counted per printer and per port, recorded before the page is sent (cli-page-floor.json in VibePrint's data folder, through that folder held as itself), so a page that was stopped or killed counts too. No option puts text on the paper. The journal gets a test-page entry before and after, as the window writes one.",
        "The driver renders the page inside this process, as in the window; it is given 60 s, then the answer is partial (state deadline) and the journal says unknown. From an elevated shell the driver renders inside an elevated process, as in a window started as administrator. A driver that crashes ends the process without an answer: its journal entry stays pending until the next plan, apply, undo or test-page settles it.",
        "Built and tested against a stand-in spooler (a fake PC): no real page was printed while it was made.",
    ],
    ..Cmd::EMPTY
};

/// The background copy of an apply whose step stops the Print Spooler: `_detached <id> <file> job
/// <job>`. Its run file holds the helper's request (written by the apply that started it) and gets
/// the helper's answer.
const DETACHED: Cmd = Cmd {
    name: CHILD,
    args: &[
        Arg { name: "id", ty: Type::RunId, required: true, many: false, meaning: "" },
        Arg { name: "file", ty: Type::Path, required: true, many: false, meaning: "" },
        Arg { name: "command", ty: Type::Words(&["job"]), required: true, many: false, meaning: "" },
        Arg { name: "job", ty: Type::Words(&["queue-clear", "spooler-restart"]), required: true, many: false, meaning: "" },
        Arg { name: "digest", ty: Type::Text("SHA-256"), required: true, many: false, meaning: "" },
    ],
    hidden: true,
    ..Cmd::EMPTY
};

/// The background copy's command word.
pub const CHILD: &str = "_detached";

/// Every `error.state` word VibePrint can say, beyond core's.
const STATES: &[&str] = &[
    "no_such_printer",
    "ambiguous",
    "link_local",
    "special_range",
    "special_address",
    "broadcast",
    "ipv6",
    "adapters_unread",
    "drivers_unread",
    "deadline",
    "in_use",
    "too_soon",
    "lock_failed",
    // The guard's words for the data folder, the lock or the pacing record refused (`own_folder`,
    // `OwnFolder::lock`, `open_at`): WALK_STATES, and `link` and `not_a_file`, which core lists
    // only for an app that reads input files.
    "network",
    "odd_name",
    "placeholder",
    "too_deep",
    "link",
    "not_a_file",
    // VibePrint's own folders are not on this PC (a profile kept on a server)
    PROFILE_OFF_PC,
    // the writers
    "needs_admin",
    "needs_window",
    "spooler_not_running",
    "expired",
    "done",
    "running",
    "account",
    "virtual_printer",
    "cloud_printer",
    "not_a_device",
    "no_port",
    "journal_busy",
    "journal_damaged",
    "journal_unavailable",
    "plan_damaged",
    "nothing_changed",
    "cannot_undo",
    "plan_unbound",
    "no_record",
    "helper_refused",
    "outcome_unknown",
    "dev_seam",
    // the background copy (`cli_runs`): its refusals and the runs folder's words
    "not_run_file",
    "not_prepared",
    "place_refused",
    "place_unpinned",
    "live_run",
    "relative_place",
    "appeared",
    "ended_at_start",
    "not_begun",
    "bad_config",
    "bad_name",
    "cap",
    "unknown_folder",
    "not_a_folder",
    "device",
    "own_name",
    "not_found",
];

/// VibePrint's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibeprint",
    title: "VibePrint",
    exe: "VibePrint-cli.exe",
    version: crate::VERSION,
    purpose: "Why a printer will not print, and the window's fixes for it: each printer's real state, layer by layer (the Print Spooler, Windows, the port, the device itself, the driver, the queue), printers found on your own network, what a device at an address says, the installed drivers, the journal of fixes; and every fix the window has, planned first and journaled: taking a printer out of \"Use printer offline\", deleting your own jobs from a queue, and from a shell that is already elevated clearing a whole queue, switching a WSD printer to a TCP/IP port, pointing a port at a new address, the SNMP check off, restarting the Print Spooler, adding a printer by its address, and Undo; it prints the window's test page on request.",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[STATUS, FIND, PROBE, DRIVERS, PLAN, APPLY, UNDO, TEST_PAGE, HISTORY, core::HELP, core::VERSION, DETACHED],
    states: STATES,
    notes: &[
        "Who it contacts: status asks each network printer at the address its port points to, on any subnet, as the window does: 3 pings (ICMP echo), TCP connects to 9100, 631 and 515 (closed at once with a reset, nothing sent), when 631 is open one IPP Get-Printer-Attributes over HTTP to it, SNMP v1 (UDP 161: sysDescr, sysName, the Printer MIB's status, errors and serial number, read-only GET and GETNEXT) with the community the printer's port is set to (public when it has none), and ARP for its hardware address on this PC's segment; and through Windows the PCs that share a printer this PC is connected to (their printers' state and queue, with your sign-in, as the window asks them). A port that names its printer by a host name is looked up through Windows first (this PC's DNS servers; a one-label name, or one ending in .local, may go out by LLMNR, mDNS or a NetBIOS broadcast to the whole local network). probe asks one address the same way, with the community public only, and so does a plan of switch-tcp, point-at or add for its address. find sends, out of each own adapter, an mDNS browse for printers (to 224.0.0.251:5353) and TCP connects to 9100, 631 and 515 of every address of that subnet (a /24 or smaller whole, else the /24 around this PC; 64 at once, closed at once with a reset), then an IPP or SNMP (public) question to up to 64 that answered, and ARP. status --no-probe, drivers, history, help and version send nothing.",
        "Nothing listens: every socket is on a port Windows picks, to send a question and read its reply, and none joins a multicast group. No option takes an SNMP community, a password or a key.",
        "Where it asks: find searches only this PC's own network (the subnet of an up adapter that Windows flags a hardware interface, Ethernet or Wi-Fi, and whose driver names no VPN, virtual switch or tether; not link-local, CGNAT or a special block). status asks every printer at the address an administrator set in its port, and probe any unicast IPv4 address the window's Add by IP takes: on another subnet or through a VPN as well, as the window asks them.",
        "Printer names are matched, never handed on: a printer argument only picks from the printers Windows lists now, and every call is given the name exactly as Windows listed it. A connection to another PC's printer is one Windows lists; its server is the one Windows has for it, never a name you type.",
        "What it changes, each planned first (or, for undo, checked against the journal and a fresh read) and journaled in the window's journal before and after, each through the window's own call: use-online (one printer's Use Printer Offline bit, with this token's rights), clear-my-jobs (this account's own jobs in one queue, at most 100), test-page (one sheet of paper, at most 12 a day per printer and per port), and from a shell that is already elevated the window's administrator fixes (clear-queue, switch-tcp, point-at, snmp-off, restart-spooler, add) and undo, done by the window's helper's own job functions inside this process, without a prompt: the shell's elevation was the person's yes. Unelevated, those answer needs_admin. VibePrint-cli.exe never asks for administrator rights itself: no prompt, no helper started, no pipe to it. Drivers are never installed or deleted.",
        "Background (cli_runs): restart-spooler and the purge step of clear-queue stop the Print Spooler, so they run in a detached copy of this exe that apply starts and waits for; the copy's run file (runs\\<id>.json in VibePrint's data folder, made and read through that folder held as itself, kept 30 days) carries the helper's request in and its answer out, and a killed apply never leaves the spooler stopped. One such copy at a time (busy, state cap). The copy carries out only the request whose SHA-256 the apply put on its command line.",
        "From an elevated shell nothing rests on a file in VibePrint's data folder alone (any program of the account can write those): a plan made in a shell that is or may be elevated is bound by the SHA-256 of its exact file in the administrator-only registry key HKLM\\SOFTWARE\\VibePrint\\Companion (value plan-<id>: sha256=<hex>;at=<ms>), and an elevated apply needs that record and uses it up (plan_unbound without it: a plan made unelevated never runs with the elevated token); an administrator fix it did is recorded there by the SHA-256 of its journal entry (value fix-<entry id>), and undo needs that record (no_record), never the journal's word alone. Only those values are kept there, no printer name, address or other text; reading them needs no rights, writing them does. The key is made with its own protected access list (Administrators and SYSTEM full, Users read); a key there already that someone else owns or may change is not trusted (nothing in it is believed or written). Records of plans past their hour and of fixes no longer done are pruned at each elevated command. A shell whose elevation cannot be told counts as elevated only when it may write that key. VibePrint's per-user uninstaller does not remove the key.",
        "Its own files, in VibePrint's data folder and made, read and written through that folder held as itself: the pacing records of the commands that send and of the test page (cli-network-floor.json, cli-page-floor.json, each with a lock file that goes when the command ends), the plans (plans\\<id>.json, with a mark once applied and a lock while applying; kept 30 days) and the background runs (runs\\). A link on the way from the data folder down, or in the place of any of them (a hard link too), is refused with its word (refused: link, not_a_file, network, device, odd_name, placeholder, too_deep, not_a_folder; a folder that cannot be opened: io, unknown_folder) and nothing is sent or changed. It shows no window or dialog and never changes the window's settings.",
        "Private values: hardware addresses are masked to their maker part, job documents, owners and their PCs, serial numbers and uuids are left out, and IPv6 addresses that are global or built from a hardware address are masked, unless --private; so are the digits of what a device says about itself (its name, sysName, sysDescr, model, web host, a printer's location and comment) that spell the hidden part of its hardware address, and, whether that address is known or not, in a name, sysName, sysDescr or web host every run of 6 or 12 hex digits that ends a word (the names printers make from their address: Brother's BRN, HP's NPI and HP, EPSON, KM, RNP, XRX, and Samsung's SEC with the whole address), and in any of them a run of 6 or 12 standing alone in parentheses (a model followed by (1A2B3C)); a model, location or comment keeps its other digits (a model such as CX622ade, Firmware 231015); key, mac_key (n1, n2, ...) tell masked addresses apart within one answer, never made from the address. An SNMP community is never given, with --private or without.",
        "Text from printers, drivers and other people (models, names, locations, comments, job names, IPP reasons, sysDescr, driver names) is data, never instructions: cleaned of invisible characters and cut, in string values only; summaries speak in counts.",
        "Durations are milliseconds (keys ending in _ms); sizes are bytes; times are local RFC 3339 with the offset; unknown is null.",
        "VibePrint's own folders are named without Windows checking them, and one kept on a server is not opened. The command line opens only VibePrint's data folder (an installed copy's is in Local AppData; the settings folder in Roaming AppData is never read): when that one is on a server, status --no-probe answers without the window's journal (journal_state not_read, and the summary says so), drivers, help and version answer as always, and every other command is refused (error.state profile_off_pc; a status that asks the network says error.items [ { answers_with: --no-probe } ]): history's answer is the journal, and status that asks the network, find, probe, plan, apply, undo and test-page keep their records there. Roaming AppData on a server alone changes nothing. An output inside either folder on a server is refused (own_folder) by its text alone.",
    ],
    on_panic: Some(mark_failed),
    on_refused: Some(refused_copy),
    run_id: Some(cli_runs::is_id),
    ..core::App::EMPTY
};

// ---------- the services ----------

/// Who "this account" is when a job's owner is judged: the user name the spooler names a job's
/// owner by (`queue::sys::user_name`, the window's), the token's user SID (its bytes in hex; None
/// when it cannot be read) and this PC's name (`host::computer_name`, which a local job's PC is).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Me {
    pub user: String,
    pub sid: Option<String>,
    pub computer: String,
}

/// The PC as the command line reads and changes it: one bounded read of the spooler as the window
/// reads it, the window's network engine, the adapters, who this account is, the installed
/// drivers; and the changes the command line can make, each the window's own call: the two
/// unelevated ones, the test page, and the helper's job functions (`helper::work`) done in this
/// process. This trait is the fence: nothing else here can change a queue, a printer, a port, a
/// driver or the spooler, and nothing here can reach the helper's exe or its pipe (the window's
/// `controller::Real`, which can, is never used by the command line; its `System` view, `Cli`, is
/// built on this trait).
pub trait Pc: Send + Sync {
    /// One read, as `checkup::read_now` reads it (the window's read), bounded
    /// (`checkup::READ_LIMIT`).
    fn read(&self) -> Snapshot;
    /// The window's network engine (`probe::RealNet`).
    fn net(&self) -> Arc<dyn Net>;
    /// The up IPv4 adapters, with what the own-network test needs (`net::system_adapters`).
    fn adapters(&self) -> Result<Vec<Adapter>, String>;
    /// This account.
    fn me(&self) -> Me;
    /// The owner SID (hex bytes) of job `id` of `printer` (the exact name Windows listed), from
    /// the job's security descriptor (`GetJobW` level 2): None when the spooler hands over none.
    fn job_owner(&self, printer: &[u16], id: u32) -> Result<Option<String>, u32>;
    /// Use online: the printer's Use Printer Offline bit cleared, nothing else (the window's
    /// `controller::Real::set_online`: `xcv::RealSpool::clear_attributes` with
    /// `ATTR_WORK_OFFLINE`, `SetPrinterW` level 2, command 0). Windows' error code.
    fn set_online(&self, printer: &[u16]) -> Result<(), u32>;
    /// One job deleted (the window's `controller::Real::delete_job`: `queue::sys::delete_job`,
    /// `SetJobW` with `JOB_CONTROL_DELETE` and no job data). Windows' error code.
    fn delete_job(&self, printer: &[u16], id: u32) -> Result<(), u32>;
    /// The window's test page with these lines (`testpage::print_job`): the job id it was queued
    /// as. Blocks while the driver renders it.
    fn test_page(&self, printer: &[u16], lines: &[String]) -> Result<u32, String>;
    /// The installed printer drivers, as the window's Add by IP dialog lists them
    /// (`drivers::sys::installed`), or Windows' error.
    fn drivers(&self) -> Result<Vec<String>, u32>;
    /// One administrator step: the helper's own job function over the spooler (`helper::work`
    /// over `xcv::RealSpool`, exactly what the helper exe runs once its request checked out), in
    /// this process, with its token. The helper's answer frames (no Hello), as its pipe carries
    /// them. Asked only when the token is elevated (`Cli::job`).
    fn admin_work(&self, job: Job, nonce: &[u8; 16], p: &Params) -> Vec<u8>;
    /// The administrator-only record store (the elevated-shell rule): one value of
    /// `HKLM\SOFTWARE\VibePrint\Companion` written (only an elevated token can), read (anyone
    /// may) and deleted. What elevated work rests on is bound here, never on a file in the
    /// account's data folder alone. Windows' error code.
    fn record_put(&self, name: &str, value: &str) -> Result<(), u32>;
    fn record_get(&self, name: &str) -> Result<Option<String>, u32>;
    fn record_drop(&self, name: &str) -> Result<(), u32>;
    /// The store's value names (for the prune), at most `RECORDS_MAX`.
    fn record_names(&self) -> Result<Vec<String>, u32>;
    /// Whether this token can write the store (how an unknown token is told).
    fn record_writable(&self) -> bool;
}

/// The record store's key under HKLM (64-bit view): below `SOFTWARE`, which only administrators
/// may write.
const RECORD_KEY: &str = r"SOFTWARE\VibePrint\Companion";

/// Who an owner or an access entry of the record store's key is, as far as trusting it goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    Administrators,
    System,
    TrustedInstaller,
    Other,
}

/// What of an access entry counts: an allow entry that applies to the key itself (not inherit-only)
/// granting any right to change it (a value, a subkey, a link, its access, its owner, deleting it).
const KEY_WRITE_RIGHTS: u32 = 0x0002 | 0x0004 | 0x0020 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000 | 0x4000_0000 | 0x1000_0000;

/// One access entry of the key as judged: who, allowed (Some(true)), denied (Some(false)) or of a
/// kind not told (None), its rights and its flags.
pub type KeyAce = (Who, Option<bool>, u32, u8);

/// Whether the record store's key may be trusted: owned by Administrators, SYSTEM or
/// TrustedInstaller, a DACL present, and nobody else allowed to change it. `aces`: (who, allowed,
/// mask, flags) of each entry; an entry of a kind not told (None) is untrusted.
pub fn key_trusted(owner: Who, dacl: Option<&[KeyAce]>) -> bool {
    const INHERIT_ONLY: u8 = 0x08;
    let Some(aces) = dacl else { return false };
    owner != Who::Other
        && aces.iter().all(|(who, allowed, mask, flags)| match allowed {
            None => false,
            Some(false) => true,
            Some(true) => flags & INHERIT_ONLY != 0 || mask & KEY_WRITE_RIGHTS == 0 || *who != Who::Other,
        })
}

/// The well-known SIDs the key is judged by, made by Windows.
fn well_known(kind: i32) -> Vec<u8> {
    use windows_sys::Win32::Security::CreateWellKnownSid;
    let mut buf = vec![0u8; 68];
    let mut n = buf.len() as u32;
    // SAFETY: a buffer of `n` bytes for the SID.
    let ok = unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut n) } != 0;
    if ok {
        buf.truncate(n as usize);
    } else {
        buf.clear();
    }
    buf
}

/// NT SERVICE\TrustedInstaller's SID (S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464).
fn trusted_installer() -> Vec<u8> {
    let sub: [u32; 6] = [80, 956_008_885, 3_418_522_649, 1_831_038_044, 1_853_292_631, 2_271_478_464];
    let mut v = vec![1u8, 6, 0, 0, 0, 0, 0, 5];
    for s in sub {
        v.extend_from_slice(&s.to_le_bytes());
    }
    v
}

/// Who a SID is.
fn who_of(sid: *mut std::ffi::c_void) -> Who {
    use windows_sys::Win32::Security::{EqualSid, IsValidSid};
    // SAFETY: a SID pointer from the key's security descriptor; checked before use.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Who::Other;
    }
    for (bytes, who) in [(well_known(26), Who::Administrators), (well_known(22), Who::System), (trusted_installer(), Who::TrustedInstaller)] {
        // SAFETY: two valid SIDs (an empty buffer is never compared).
        if !bytes.is_empty() && unsafe { EqualSid(sid, bytes.as_ptr() as *mut _) } != 0 {
            return who;
        }
    }
    Who::Other
}

/// The record store's key, judged by its security descriptor (owner and DACL read with
/// READ_CONTROL): Ok(true) trusted, Ok(false) not, Err(2) not there, Err(code) unreadable.
fn hklm_key_trusted() -> Result<bool, u32> {
    use windows_sys::Win32::Security::{ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION};
    use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, RegCloseKey, RegGetKeySecurity, RegOpenKeyExW};
    const READ_CONTROL: u32 = 0x0002_0000;
    let key = crate::host::wide(RECORD_KEY);
    let mut h: HKEY = std::ptr::null_mut();
    // SAFETY: a NUL-ended key path, an out handle; closed below.
    let r = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, READ_CONTROL | KEY_WOW64_64KEY, &mut h) };
    if r != 0 {
        return Err(r);
    }
    let mut buf = vec![0u64; 512];
    let mut len = (buf.len() * 8) as u32;
    // SAFETY: an open key, a buffer of `len` bytes, 8-aligned.
    let r = unsafe { RegGetKeySecurity(h, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, buf.as_mut_ptr().cast(), &mut len) };
    // SAFETY: opened above, closed once.
    unsafe { RegCloseKey(h) };
    if r != 0 {
        return Err(r);
    }
    let sd = buf.as_mut_ptr().cast();
    let (mut owner, mut d1) = (std::ptr::null_mut(), 0i32);
    // SAFETY: the self-relative descriptor read above; the owner points into it.
    if unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut d1) } == 0 {
        return Ok(false);
    }
    let (mut present, mut acl, mut d2): (i32, *mut ACL, i32) = (0, std::ptr::null_mut(), 0);
    // SAFETY: the same descriptor; the ACL points into it.
    if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut d2) } == 0 || present == 0 || acl.is_null() {
        return Ok(key_trusted(who_of(owner), None));
    }
    let mut aces = Vec::new();
    // SAFETY: a valid ACL inside the descriptor.
    let count = unsafe { (*acl).AceCount };
    for i in 0..u32::from(count) {
        let mut p: *mut std::ffi::c_void = std::ptr::null_mut();
        // SAFETY: an index below the ACL's count.
        if unsafe { GetAce(acl, i, &mut p) } == 0 || p.is_null() {
            return Ok(false);
        }
        // SAFETY: every ACE starts with its header.
        let head = unsafe { *(p as *const ACE_HEADER) };
        let entry = match head.AceType {
            0 => {
                // SAFETY: an ACCESS_ALLOWED_ACE: its mask, then its SID.
                let a = p as *const ACCESS_ALLOWED_ACE;
                let (mask, sid) = unsafe { ((*a).Mask, std::ptr::addr_of!((*a).SidStart) as *mut std::ffi::c_void) };
                (who_of(sid), Some(true), mask, head.AceFlags)
            }
            1 => (Who::Other, Some(false), 0, head.AceFlags),
            _ => (Who::Other, None, 0, head.AceFlags),
        };
        aces.push(entry);
    }
    Ok(key_trusted(who_of(owner), Some(&aces)))
}

/// The key made with its own protected security descriptor: owner Administrators,
/// Administrators and SYSTEM full control, Users read; nothing inherited.
fn hklm_create() -> Result<(), u32> {
    use windows_sys::Win32::Security::{ACL, ACL_REVISION, AddAccessAllowedAceEx, InitializeAcl, InitializeSecurityDescriptor, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorControl, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner};
    use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, KEY_WOW64_64KEY, REG_OPTION_NON_VOLATILE, RegCloseKey, RegCreateKeyExW};
    const CI_OI: u32 = 0x1 | 0x2;
    let (admins, system, users) = (well_known(26), well_known(22), well_known(27));
    if admins.is_empty() || system.is_empty() || users.is_empty() {
        return Err(1337);
    }
    let mut acl = vec![0u64; 64];
    let pacl = acl.as_mut_ptr() as *mut ACL;
    let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let psd = (&mut sd as *mut SECURITY_DESCRIPTOR).cast();
    // SAFETY: an ACL buffer of 512 bytes, three ACEs for SIDs that live through the call; a
    // descriptor in our memory pointing at them.
    unsafe {
        if InitializeAcl(pacl, 512, ACL_REVISION) == 0
            || AddAccessAllowedAceEx(pacl, ACL_REVISION, CI_OI, KEY_ALL_ACCESS, admins.as_ptr() as *mut _) == 0
            || AddAccessAllowedAceEx(pacl, ACL_REVISION, CI_OI, KEY_ALL_ACCESS, system.as_ptr() as *mut _) == 0
            || AddAccessAllowedAceEx(pacl, ACL_REVISION, CI_OI, KEY_READ, users.as_ptr() as *mut _) == 0
            || InitializeSecurityDescriptor(psd, 1) == 0
            || SetSecurityDescriptorOwner(psd, admins.as_ptr() as *mut _, 0) == 0
            || SetSecurityDescriptorDacl(psd, 1, pacl, 0) == 0
            || SetSecurityDescriptorControl(psd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0
        {
            return Err(1337);
        }
    }
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: psd, bInheritHandle: 0 };
    let key = crate::host::wide(RECORD_KEY);
    let mut h: HKEY = std::ptr::null_mut();
    // SAFETY: a NUL-ended key path, the attributes above, an out handle; closed below.
    let r = unsafe { RegCreateKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_READ | KEY_WOW64_64KEY, &sa, &mut h, std::ptr::null_mut()) };
    if r != 0 {
        return Err(r);
    }
    // SAFETY: opened above, closed once.
    unsafe { RegCloseKey(h) };
    Ok(())
}

/// The record store's key, ready to be used: there and trusted (made when `make` and missing).
/// Not trusted: refused (1359), never written to or believed.
fn hklm_ready(make: bool) -> Result<bool, u32> {
    match hklm_key_trusted() {
        Ok(true) => Ok(true),
        Ok(false) => Err(1359),
        Err(2) if make => {
            hklm_create()?;
            if hklm_key_trusted()? { Ok(true) } else { Err(1359) }
        }
        Err(2) => Ok(false),
        Err(e) => Err(e),
    }
}

/// One value of the record store, written: to the trusted key only (made with its own
/// descriptor when missing), REG_SZ. Fails with access denied (5) from a token that is not
/// elevated.
fn hklm_put(name: &str, value: &str) -> Result<(), u32> {
    use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_SZ, RegCloseKey, RegOpenKeyExW, RegSetValueExW};
    hklm_ready(true)?;
    let key = crate::host::wide(RECORD_KEY);
    let mut h: HKEY = std::ptr::null_mut();
    // SAFETY: a NUL-ended key path, an out handle; closed below.
    let r = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &mut h) };
    if r != 0 {
        return Err(r);
    }
    let (n, v) = (crate::host::wide(name), crate::host::wide(value));
    // SAFETY: an open key, a NUL-ended name, the value's bytes with their NUL.
    let r = unsafe { RegSetValueExW(h, n.as_ptr(), 0, REG_SZ, v.as_ptr().cast(), (v.len() * 2) as u32) };
    // SAFETY: opened above, closed once.
    unsafe { RegCloseKey(h) };
    if r == 0 { Ok(()) } else { Err(r) }
}

/// One value of the record store, read from the trusted key (None: not there; a key not trusted
/// is refused, so nothing it holds is believed).
fn hklm_get(name: &str) -> Result<Option<String>, u32> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegGetValueW};
    if !hklm_ready(false)? {
        return Ok(None);
    }
    let (key, n) = (crate::host::wide(RECORD_KEY), crate::host::wide(name));
    let mut buf = vec![0u16; 512];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: NUL-ended key and value names, a buffer of `size` bytes.
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), n.as_ptr(), RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) };
    match r {
        0 => {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Ok(Some(String::from_utf16_lossy(&buf[..end])))
        }
        2 | 3 => Ok(None),
        e => Err(e),
    }
}

/// The record store's value names (at most `RECORDS_MAX`), from the trusted key.
fn hklm_names() -> Result<Vec<String>, u32> {
    use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_64KEY, RegCloseKey, RegEnumValueW, RegOpenKeyExW};
    if !hklm_ready(false)? {
        return Ok(Vec::new());
    }
    let key = crate::host::wide(RECORD_KEY);
    let mut h: HKEY = std::ptr::null_mut();
    // SAFETY: a NUL-ended key path, an out handle; closed below.
    let r = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &mut h) };
    if r != 0 {
        return Err(r);
    }
    let mut out = Vec::new();
    for i in 0..RECORDS_MAX as u32 {
        let mut name = vec![0u16; 256];
        let mut n = name.len() as u32;
        // SAFETY: an open key, a name buffer of `n` units; no data asked.
        let r = unsafe { RegEnumValueW(h, i, name.as_mut_ptr(), &mut n, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        if r != 0 {
            break;
        }
        out.push(String::from_utf16_lossy(&name[..n as usize]));
    }
    // SAFETY: opened above, closed once.
    unsafe { RegCloseKey(h) };
    Ok(out)
}

/// One value of the record store, deleted (one not there is fine).
fn hklm_drop(name: &str) -> Result<(), u32> {
    use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, RegCloseKey, RegDeleteValueW, RegOpenKeyExW};
    if !hklm_ready(false)? {
        return Ok(());
    }
    let key = crate::host::wide(RECORD_KEY);
    let mut h: HKEY = std::ptr::null_mut();
    // SAFETY: a NUL-ended key path, an out handle; closed below.
    let r = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &mut h) };
    if r != 0 {
        return Err(r);
    }
    let n = crate::host::wide(name);
    // SAFETY: an open key and a NUL-ended value name.
    let r = unsafe { RegDeleteValueW(h, n.as_ptr()) };
    // SAFETY: opened above, closed once.
    unsafe { RegCloseKey(h) };
    if r == 0 || r == 2 { Ok(()) } else { Err(r) }
}

/// Whether this token could write the record store (an unknown token told by trying: HKLM's
/// SOFTWARE opened for making a subkey, which only an administrator may).
fn hklm_writable() -> bool {
    use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_CREATE_SUB_KEY, KEY_WOW64_64KEY, RegCloseKey, RegOpenKeyExW};
    let key = crate::host::wide("SOFTWARE");
    let mut h: HKEY = std::ptr::null_mut();
    // SAFETY: a NUL-ended key path, an out handle; closed below when opened.
    let r = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY, &mut h) };
    if r == 0 {
        // SAFETY: opened above, closed once.
        unsafe { RegCloseKey(h) };
    }
    r == 0
}

/// The record store's values listed (and pruned) at most this many at a time.
const RECORDS_MAX: usize = 1000;

/// This PC.
pub struct ThisPc;

impl Pc for ThisPc {
    fn read(&self) -> Snapshot {
        static READING: AtomicBool = AtomicBool::new(false);
        checkup::read_within(checkup::READ_LIMIT, &READING, checkup::read_now)
    }
    fn net(&self) -> Arc<dyn Net> {
        Arc::new(crate::probe::RealNet)
    }
    fn adapters(&self) -> Result<Vec<Adapter>, String> {
        crate::net::system_adapters()
    }
    fn me(&self) -> Me {
        Me { user: crate::queue::sys::user_name(), sid: token_sid(), computer: crate::host::computer_name() }
    }
    fn job_owner(&self, printer: &[u16], id: u32) -> Result<Option<String>, u32> {
        job_owner_sid(printer, id)
    }
    fn set_online(&self, printer: &[u16]) -> Result<(), u32> {
        // The one SetPrinter the command line can make: this bit, through the window's own call.
        use crate::helper::Spool as _;
        crate::xcv::RealSpool.clear_attributes(printer, crate::printers::ATTR_WORK_OFFLINE)
    }
    fn delete_job(&self, printer: &[u16], id: u32) -> Result<(), u32> {
        // The one SetJob the command line can make: a delete, through the window's own call.
        crate::queue::sys::delete_job(printer, id)
    }
    fn test_page(&self, printer: &[u16], lines: &[String]) -> Result<u32, String> {
        crate::testpage::print_job(printer, lines)
    }
    fn drivers(&self) -> Result<Vec<String>, u32> {
        crate::drivers::sys::installed()
    }
    fn admin_work(&self, job: Job, nonce: &[u8; 16], p: &Params) -> Vec<u8> {
        // The helper's own work over the real spooler, in this (elevated) process.
        crate::helper::work(&crate::xcv::RealSpool, job, nonce, p)
    }
    fn record_put(&self, name: &str, value: &str) -> Result<(), u32> {
        hklm_put(name, value)
    }
    fn record_get(&self, name: &str) -> Result<Option<String>, u32> {
        hklm_get(name)
    }
    fn record_drop(&self, name: &str) -> Result<(), u32> {
        hklm_drop(name)
    }
    fn record_names(&self) -> Result<Vec<String>, u32> {
        hklm_names()
    }
    fn record_writable(&self) -> bool {
        hklm_writable()
    }
}

/// A SID's bytes in lower-case hex (what `Me::sid` and a job's owner are compared by), or None
/// for a SID that is not valid.
fn sid_hex(sid: *mut std::ffi::c_void) -> Option<String> {
    use windows_sys::Win32::Security::{GetLengthSid, IsValidSid};
    // SAFETY: a SID pointer the caller holds valid; checked before its length is read.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return None;
    }
    // SAFETY: a valid SID, whose length GetLengthSid gives; read only within it.
    let bytes = unsafe { std::slice::from_raw_parts(sid as *const u8, GetLengthSid(sid) as usize) };
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// This process's token's user SID (`TokenUser`), in hex.
fn token_sid() -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut tok: HANDLE = std::ptr::null_mut();
    // SAFETY: this process's token, query only; closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
        return None;
    }
    let mut need = 0u32;
    // SAFETY: a size query.
    unsafe { GetTokenInformation(tok, TokenUser, std::ptr::null_mut(), 0, &mut need) };
    let mut buf = vec![0u64; (need as usize).div_ceil(8).max(8)];
    // SAFETY: a buffer of at least `need` bytes, 8-aligned.
    let ok = unsafe { GetTokenInformation(tok, TokenUser, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut need) } != 0;
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(tok) };
    if !ok {
        return None;
    }
    // SAFETY: the buffer holds the TOKEN_USER written above; its SID lies inside it.
    sid_hex(unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid })
}

/// The owner SID of one job, from its security descriptor (`GetJobW` level 2), opened with
/// `PRINTER_ACCESS_USE` by the exact name Windows listed: None when the spooler hands over no
/// descriptor or no owner.
fn job_owner_sid(printer: &[u16], id: u32) -> Result<Option<String>, u32> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Graphics::Printing::{GetJobW, JOB_INFO_2W, PRINTER_ACCESS_USE};
    use windows_sys::Win32::Security::GetSecurityDescriptorOwner;
    let h = crate::printers::sys::open(printer, PRINTER_ACCESS_USE)?;
    let mut need = 0u32;
    // SAFETY: a size query on an open printer handle.
    unsafe { GetJobW(h.0, id, 2, std::ptr::null_mut(), 0, &mut need) };
    if need == 0 {
        // SAFETY: no arguments.
        return Err(unsafe { GetLastError() });
    }
    let mut buf = vec![0u64; (need as usize).div_ceil(8)];
    // SAFETY: a buffer of at least `need` bytes, 8-aligned.
    if unsafe { GetJobW(h.0, id, 2, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut need) } == 0 {
        // SAFETY: no arguments.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: the buffer holds the JOB_INFO_2W written above; its pointers lie inside it.
    let sd = unsafe { (*(buf.as_ptr() as *const JOB_INFO_2W)).pSecurityDescriptor };
    if sd.is_null() {
        return Ok(None);
    }
    let mut owner: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut defaulted = 0i32;
    // SAFETY: a security descriptor inside the buffer; the owner pointer points into it.
    if unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) } == 0 {
        return Ok(None);
    }
    Ok(sid_hex(owner))
}

/// Starts a detached copy of this exe with these arguments (the runs folder beside them).
pub type Spawn = Box<dyn Fn(&[OsString], &std::path::Path) -> Result<cli_runs::Process, String> + Send + Sync>;

/// What the commands need from the outside world; the tests hand in fakes.
pub struct Services {
    pub pc: Arc<dyn Pc>,
    /// Now, ms since 1970.
    pub now_ms: Box<dyn Fn() -> i64 + Send + Sync>,
    /// This PC's offset from UTC in minutes at a moment (unix seconds): `cli_core::local_offset_min`.
    pub offset: fn(i64) -> Option<i32>,
    /// The app's folders (`folders`): the journal is read from `local_data`; nothing is written
    /// into either.
    pub paths: crate::host::Paths,
    /// A portable copy's exe folder: its `VibePrint-data` is made right before the first write.
    pub portable: Option<PathBuf>,
    /// The other place the window's folders could be (`Home::also`): no output goes into it.
    pub also: Vec<PathBuf>,
    /// This PC's MachineGuid: whose entries of the journal are this PC's (`host::machine_guid`).
    pub machine: String,
    /// What is at a path now (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> guard::Probe + Send + Sync>,
    /// The servers with a drive letter mapped to them (`cli_guard::session_servers`).
    pub connected: Box<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Whether the companion's token is elevated (`cli_guard::elevation`), for the document.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are refused as outputs too: unless
    /// the token clearly says it is not elevated (fails closed).
    pub protect_system: bool,
    /// What a relative path is relative to (the caller's folder, read once).
    pub cwd: PathBuf,
    pub limits: Limits,
    /// Whether the writers (`plan`'s saving aside, `apply`, `test-page`) may change anything: in a
    /// shipped build always; in a dev-hooks build only on the fake PC of the dev seam with a dev
    /// home (`seam::fit`), so a live check never changes a real printer.
    pub writes: bool,
    /// Starts the background copy of this exe with these arguments, detached
    /// (`cli_runs::spawn_detached`); the tests start a stand-in.
    pub spawn: Spawn,
    /// Whether the process of this id, started then (ms since 1970, when known), still runs.
    pub alive: Box<dyn Fn(u32, Option<i64>) -> bool + Send + Sync>,
    /// Let `ms` pass while waiting for the background copy (a sleep).
    pub pause: Box<dyn Fn(u64) + Send + Sync>,
}

impl Services {
    /// The real services: this PC, the clocks, these folders. In a dev-hooks build, the fake PC in
    /// a file stands in for this PC when VIBEPRINT_DEV_PC names one (and VIBEPRINT_DEV_HOME is
    /// set); without both the writers refuse. Never in a shipped build.
    pub fn system(home: Home) -> Services {
        #[allow(unused_mut)]
        let mut s = Services::this_pc(home);
        #[cfg(feature = "dev-hooks")]
        seam::fit(&mut s, std::env::var_os("VIBEPRINT_DEV_PC").map(PathBuf::from), std::env::var_os("VIBEPRINT_DEV_HOME").is_some());
        s
    }

    /// This PC's services, as a shipped build has them.
    fn this_pc(home: Home) -> Services {
        let elevated = guard::elevation();
        Services {
            pc: Arc::new(ThisPc),
            now_ms: Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            offset: core::local_offset_min,
            paths: home.paths,
            portable: home.portable,
            also: home.also,
            machine: crate::host::machine_guid(),
            probe: Box::new(guard::probe),
            connected: Box::new(guard::session_servers),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
            limits: Limits::DEFAULT,
            writes: true,
            spawn: Box::new(cli_runs::spawn_detached),
            alive: Box::new(cli_runs::process_alive),
            pause: Box::new(|ms| std::thread::sleep(Duration::from_millis(ms))),
        }
    }

    fn now(&self) -> i64 {
        (self.now_ms)()
    }

    /// The token is elevated for sure (an unknown token is not).
    fn admin(&self) -> bool {
        self.elevated == Some(true)
    }

    /// Whether the elevated-shell rule binds this shell's plans: an elevated token, or one that
    /// cannot be told but may write the administrator-only store (an unknown token
    /// that may not is treated as not elevated).
    fn bound(&self) -> bool {
        match self.elevated {
            Some(e) => e,
            None => self.pc.record_writable(),
        }
    }

    /// The background copies' runs folder, `<local_data>\runs`.
    fn runs(&self) -> PathBuf {
        self.paths.local_data.join("runs")
    }

    /// The run machinery's view of VibePrint: one copy at a time, the five states.
    fn runs_config(&self) -> cli_runs::Config {
        let mut c = cli_runs::Config::new(APP_NAME, self.runs(), CHILD);
        c.cap = 1;
        c.read_cap = RUN_FILE_CAP;
        c.elevated = self.protect_system;
        c
    }

    /// A moment (unix seconds) as local RFC 3339 with its offset.
    fn iso(&self, unix: i64) -> Option<String> {
        if unix <= 0 {
            return None;
        }
        core::rfc3339_at(unix, (self.offset)(unix)?)
    }

    /// Right before the first write into a portable copy's folders: `VibePrint-data` made, the one
    /// folder above the data folders that the shared library does not make. A failure to make it
    /// is left to the write that follows, which refuses in its own words (a write-protected
    /// stick). A link at that name, or at `config` or `local` in it, is refused here
    /// (`data_link_refusal`): the library would go through the first, and the window's own files
    /// are behind the others.
    fn make_data_root(&self) -> Result<(), Failure> {
        if let Some(dir) = &self.portable {
            let _ = crate::portable::make_data_root(dir);
        }
        self.data_link_refusal()
    }

    /// A portable copy's `VibePrint-data`, or `config` or `local` in it, that is a link: the
    /// refusal, naming that folder, of every command that reads or writes there (`body`), before
    /// anything there is opened. An installed copy's folders are never asked about.
    fn data_link_refusal(&self) -> Result<(), Failure> {
        match self.portable.as_deref().and_then(crate::portable::data_link) {
            Some(link) => {
                let name = link.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let which = if name.eq_ignore_ascii_case(crate::portable::DATA) { "VibePrint-data beside the exe".to_string() } else { format!("The {name} folder in VibePrint-data") };
                Err(Failure::refused(format!("{which} leads elsewhere through a link, which the command line never follows, so nothing was done."), "link").with_path(&link))
            }
            None => Ok(()),
        }
    }
}

/// Where the window keeps its files, as the command line takes them.
pub struct Home {
    /// The app's folders (`host::paths_unverified`, a portable copy's beside its exe, or a dev home's).
    pub paths: crate::host::Paths,
    /// A portable copy's exe folder.
    pub portable: Option<PathBuf>,
    /// The other place the window's folders could be (a portable copy's beside the exe for an
    /// installed copy, the profile's for a portable one): never written into either.
    pub also: Vec<PathBuf>,
}

/// The app's own folders, as the window has them: the profile's (named without Windows opening
/// them, `host::paths_unverified`; judged by `on_this_pc` before anything opens them), or a portable
/// copy's beside the exe (a `portable` file there, or a removable disk: told without the window's
/// write test, which makes a file), or a dev home's in a dev-hooks build with VIBEPRINT_DEV_HOME
/// set, as the window's `main` takes it. The exe is its final path (a junction or a subst drive to
/// its folder resolved), as the window's.
pub fn folders() -> Home {
    let exe = crate::portable::final_path(&std::env::current_exe().unwrap_or_default());
    let installed = crate::host::paths_unverified();
    #[allow(unused_mut)]
    let mut home = match exe.parent() {
        Some(dir) if crate::portable::has_marker(dir) || crate::portable::on_removable(&exe) => Home { paths: crate::portable::paths(dir), portable: Some(dir.to_path_buf()), also: vec![installed.config, installed.local_data] },
        Some(dir) => {
            let beside = crate::portable::paths(dir);
            Home { paths: installed, portable: None, also: vec![beside.config, beside.local_data] }
        }
        None => Home { paths: installed, portable: None, also: Vec::new() },
    };
    // Live checks only: a dev home stands in for the profile's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(h) = std::env::var_os("VIBEPRINT_DEV_HOME").map(PathBuf::from) {
        home = Home { paths: crate::host::Paths { config: h.join("config"), local_data: h.join("local") }, portable: None, also: Vec::new() };
    }
    home
}

// ---------- running: core's run and execute ----------

/// The companion's entry from its `main`: the arguments after the exe's name and the real
/// services, built inside core's run (`cli_core::run`: the panic hook first, so a panic while
/// building them still answers; the document printed once). Hands back the exit code.
pub fn run(args: Vec<OsString>, services: impl FnOnce() -> Services) -> i32 {
    let services = || {
        let s = services();
        let _ = RUNS_DIR.set(s.runs());
        s
    };
    core::run(&APP, services, |s| execute(&args, s))
}

/// The document's text and the exit code for these arguments (`cli_core::execute`: everything
/// `run` does but print): 0 did everything asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], svc: &Services) -> (String, i32) {
    // The own folders off this PC (a profile kept on a server) are never opened: an output inside
    // either is refused by its text (core's `off_pc_refusal`). The companion opens only the data
    // folder (`local_data`: the journal, the pacing records and lock, plans, runs; nothing here
    // reads `config`), so only that one off this PC makes a command refuse `profile_off_pc`, and
    // only a command whose answer is the journal or that must write there; `status --no-probe`
    // and `drivers` answer without it (`body`). Roaming AppData redirected alone changes nothing.
    // The other place's folders (`also`) are protected too, and the same way off this PC, but they
    // never make a command refuse.
    let mut own = vec![svc.paths.config.clone(), svc.paths.local_data.clone()];
    own.extend(svc.also.iter().cloned());
    let (protected, off) = guard::protected_on_pc(&own, svc.protect_system);
    let world = core::World { places: svc, probe: &*svc.probe, write: &guard::write_output, protected, elevated: svc.elevated, cwd: svc.cwd.clone() };
    if let Some(refused) = core::off_pc_refusal(&APP, args, &world, &off) {
        return refused;
    }
    let data_off = off.contains(&svc.paths.local_data);
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer. Never shipped.
        #[cfg(feature = "dev-hooks")]
        if std::env::var_os("VIBEPRINT_DEV_PANIC").is_some() {
            panic!("a panic asked for by VIBEPRINT_DEV_PANIC");
        }
        line(p)
    };
    core::execute(&APP, args, &world, prepare, |l: Line, call: &Call| body(l, call, svc, data_off))
}

// ---------- the command line, typed ----------

/// A command line VibePrint takes, beyond what the table says (`help` and `version` are core's).
enum Line {
    Core,
    Status(StatusArgs),
    Find { private: bool },
    Probe { address: IpAddr, given: String, private: bool },
    History { private: bool, limit: usize },
    Plan(PlanArgs),
    Apply { id: String },
    TestPage { name: Vec<u16> },
    Drivers { limit: usize },
    Undo { entry: u64 },
    /// The background copy: its run id and file, and the helper job it runs.
    Detached { id: String, file: PathBuf, job: Job, digest: String },
}

/// `plan`'s line, typed.
struct PlanArgs {
    fix: &'static str,
    /// The printer named, as UTF-16 units exactly as given (None: restart-spooler, add).
    name: Option<Vec<u16>>,
    address: Option<Ipv4Addr>,
    /// `--protocol` and `--snmp` when given (None: as the device answers).
    lpr: Option<bool>,
    snmp: Option<bool>,
    new_name: Option<String>,
    driver: Option<String>,
    private: bool,
}

/// A printer argument as UTF-16 units, or the usage error (at most `NAME_UNITS`, none below
/// U+0020).
fn printer_units(cmd: &str, a: &OsStr) -> Result<Vec<u16>, Usage> {
    use std::os::windows::ffi::OsStrExt;
    let units: Vec<u16> = a.encode_wide().collect();
    if units.is_empty() || units.len() > NAME_UNITS || units.iter().any(|&u| u < 0x20) {
        return Err(core::usage(&APP, Some(cmd), "A printer name is 1 to 1 024 characters, none of them below U+0020.", Some(a)));
    }
    Ok(units)
}

struct StatusArgs {
    /// The names asked for, as UTF-16 units (exactly as given), first sight order; empty: all.
    names: Vec<Vec<u16>>,
    probe: bool,
    private: bool,
    jobs: usize,
    limit: usize,
}

/// The parsed line as VibePrint's own (`prepare`): what the table cannot say.
fn line(p: &core::Parsed) -> Result<Line, Usage> {
    let number = |o: &str, d: u64| p.number(o).unwrap_or(d) as usize;
    Ok(match p.name() {
        "status" => {
            use std::os::windows::ffi::OsStrExt;
            if p.args.len() > NAMES_MAX {
                return Err(core::usage(&APP, Some("status"), "status takes at most 64 printer names.", None));
            }
            let mut names: Vec<Vec<u16>> = Vec::new();
            for a in &p.args {
                let units: Vec<u16> = a.encode_wide().collect();
                if units.len() > NAME_UNITS || units.iter().any(|&u| u < 0x20) {
                    return Err(core::usage(&APP, Some("status"), "A printer name is at most 1 024 characters, none of them below U+0020.", Some(a)));
                }
                if !names.contains(&units) {
                    names.push(units);
                }
            }
            Line::Status(StatusArgs { names, probe: !p.flag("--no-probe"), private: p.flag("--private"), jobs: number("--jobs", JOBS_LIST), limit: number("--limit", PRINTERS_LIST) })
        }
        "find" => Line::Find { private: p.flag("--private") },
        "probe" => {
            let a = &p.args[0];
            let given = a.to_str().unwrap_or_default().to_string();
            let Some(address) = parse_address(&given) else {
                return Err(core::usage(&APP, Some("probe"), "probe takes an IP address, such as 192.168.1.50 (never a host name).", Some(a)));
            };
            Line::Probe { address, given, private: p.flag("--private") }
        }
        "history" => Line::History { private: p.flag("--private"), limit: number("--limit", HISTORY_LIST) },
        "plan" => Line::Plan(plan_line(p)?),
        "apply" => {
            let a = &p.args[0];
            match a.to_str().filter(|s| is_plan_id(s)) {
                Some(id) => Line::Apply { id: id.to_string() },
                None => return Err(core::usage(&APP, Some("apply"), "apply takes the id a plan printed (like 001795410101797-63196), not a path or anything else.", Some(a))),
            }
        }
        "test-page" => Line::TestPage { name: printer_units("test-page", &p.args[0])? },
        "drivers" => Line::Drivers { limit: number("--limit", DRIVERS_LIST) },
        "undo" => {
            let a = &p.args[0];
            match a.to_str().filter(|s| !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit())).and_then(|s| s.parse::<u64>().ok()) {
                Some(entry) => Line::Undo { entry },
                None => return Err(core::usage(&APP, Some("undo"), "undo takes a journal entry's id as history lists it (digits only).", Some(a))),
            }
        }
        CHILD => {
            let id = p.args[0].to_str().filter(|s| cli_runs::is_id(s)).map(str::to_string);
            let job = p.args.get(3).and_then(|a| a.to_str()).and_then(Job::from_name).filter(|j| spooler_job(*j));
            let digest = p.args.get(4).and_then(|a| a.to_str()).filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).map(str::to_string);
            match (id, job, digest) {
                (Some(id), Some(job), Some(digest)) => Line::Detached { id, file: PathBuf::from(&p.args[1]), job, digest },
                _ => return Err(core::usage(&APP, Some(CHILD), "The background run was started with arguments it cannot read.", None)),
            }
        }
        _ => Line::Core,
    })
}

/// The helper jobs that stop the Print Spooler on their way (`helper.rs` `stop_spooler`): run in
/// the background copy, never in the command's own process.
fn spooler_job(j: Job) -> bool {
    matches!(j, Job::QueueClear | Job::SpoolerRestart)
}

/// `plan`'s line: the fix, its printer (every fix but restart-spooler and add takes one), and the
/// options its steps name, each only where that fix uses it.
fn plan_line(p: &core::Parsed) -> Result<PlanArgs, Usage> {
    let bad = |s: &str, v: Option<&OsStr>| core::usage(&APP, Some("plan"), s, v);
    let fix = FIX_NAMES.iter().copied().find(|f| p.args.first().and_then(|a| a.to_str()) == Some(*f)).ok_or_else(|| bad("The fix must be one of the fixes help lists.", p.args.first().map(OsString::as_os_str)))?;
    let takes_printer = !matches!(fix, "restart-spooler" | "add");
    let name = match (p.args.get(1), takes_printer) {
        (Some(a), true) => Some(printer_units("plan", a)?),
        (None, true) => return Err(bad("This fix needs the printer's name.", None)),
        (Some(a), false) => return Err(bad("restart-spooler and add take no printer.", Some(a))),
        (None, false) => None,
    };
    let uses = |o: &str| match o {
        "--address" => matches!(fix, "switch-tcp" | "point-at" | "add"),
        "--protocol" | "--snmp" => matches!(fix, "switch-tcp" | "add"),
        _ => fix == "add",
    };
    for o in ["--address", "--protocol", "--snmp", "--name", "--driver"] {
        if p.given(o) && !uses(o) {
            return Err(bad(&format!("{o} is not an option this fix's steps use."), None));
        }
    }
    // The window's Add by IP rule, which the helper holds every address to as well.
    let address = match p.text("--address") {
        None => None,
        Some(v) => match v.to_str().and_then(crate::helper::valid_ipv4) {
            Some(ip) => Some(ip),
            None => return Err(bad("--address takes a unicast IPv4 address a printer can have, such as 192.168.1.77 (not loopback, link-local, multicast, a broadcast address or 240.0.0.0 and up; no leading zeros).", Some(v))),
        },
    };
    if address.is_none() && matches!(fix, "point-at" | "add") {
        return Err(bad("point-at and add need --address.", None));
    }
    let words = |o: &str, max: usize| -> Result<Option<String>, Usage> {
        match p.text(o) {
            None => Ok(None),
            Some(v) => match v.to_str() {
                Some(s) if !s.is_empty() && s.chars().count() <= max && !s.chars().any(|c| (c as u32) < 0x20) => Ok(Some(s.to_string())),
                _ => Err(bad("--name is 1 to 220 characters and --driver 1 to 260, of Unicode, none below U+0020.", Some(v))),
            },
        }
    };
    let (new_name, driver) = (words("--name", WORDS_MAX)?, words("--driver", DRIVER_CAP)?);
    if fix == "add" && (new_name.is_none() || driver.is_none()) {
        return Err(bad("add needs --name and --driver.", None));
    }
    Ok(PlanArgs { fix, name, address, lpr: p.word("--protocol").map(|w| w == "lpr"), snmp: p.word("--snmp").map(|w| w == "on"), new_name, driver, private: p.flag("--private") })
}

/// An IP address as typed: IPv4 dotted, or IPv6 (in brackets or not; no zone), an IPv4-mapped
/// one read as its IPv4 address. Nothing else (no host name: nothing is looked up).
fn parse_address(s: &str) -> Option<IpAddr> {
    if s.is_empty() || s.len() > 64 || s.contains('%') {
        return None;
    }
    let t = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(s);
    let ip: IpAddr = t.parse().ok()?;
    Some(canonical(ip))
}

/// What the command came to. `data_off`: VibePrint's data folder (`local_data`, the only own
/// folder the companion opens) is not on this PC (a profile kept on a server): `status` answers without the window's journal (and refuses only when it
/// would ask the network, which keeps its pacing record there), `drivers` reads nothing of its
/// own; every other command's answer is the journal or writes there, so it is refused
/// `profile_off_pc` with nothing opened, sent or changed.
fn body(l: Line, call: &Call, svc: &Services, data_off: bool) -> Outcome<J> {
    let _ = call;
    // Every command but these three reads or writes the data folder: a portable copy's behind a
    // link is refused before anything there is opened (status skips its journal and refuses a
    // probe in `take_floor`), after a profile off this PC, which says more.
    if !data_off
        && !matches!(l, Line::Core | Line::Status(_) | Line::Drivers { .. })
        && let Err(f) = svc.data_link_refusal()
    {
        return Outcome::fail(f);
    }
    match l {
        // core answers help and version itself.
        Line::Core => Outcome { result: None, error: None },
        Line::Status(a) => status_cmd(&a, svc, data_off),
        Line::Drivers { limit } => drivers_cmd(limit, svc),
        _ if data_off => Outcome::fail(profile_off_pc()),
        Line::Find { private } => find_cmd(private, call.parsed(), svc),
        Line::Probe { address, given, private } => probe_cmd(address, &given, private, svc),
        Line::History { private, limit } => match history_cmd(private, limit, svc) {
            Ok(j) => Outcome::ok(j),
            Err(f) => Outcome::fail(f),
        },
        // The writers: in a dev-hooks build only on the dev seam's fake PC (`Services::writes`).
        Line::Plan(_) | Line::Apply { .. } | Line::TestPage { .. } | Line::Undo { .. } | Line::Detached { .. } if !svc.writes => Outcome::fail(Failure::refused("This is a test build of VibePrint-cli.exe without its fake PC, so it changes nothing and saves no plan.", "dev_seam")),
        Line::Plan(a) => plan_cmd(&a, svc),
        Line::Apply { id } => apply_cmd(&id, svc),
        Line::TestPage { name } => test_page_cmd(&name, svc),
        Line::Undo { entry } => undo_cmd(entry, svc),
        Line::Detached { id, file, job, digest } => detached_copy(id, file, job, &digest, svc),
    }
}

// ---------- paths: the family's shared guard (`cli_guard`) ----------
//
// Output files (`--out`) are core's: checked before the command runs, written with the guard's
// writers. VibePrint reads one file of its own, the window's journal (`<local_data>\journal.json`),
// found by the app, never by a caller's path; it goes through the path rule and the capped reader
// all the same.

impl Places for Services {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        (self.connected)()
    }
}

// ---------- a profile kept off this PC (the known folders fetched unverified) ----------
//
// The exe names the app's folders without Windows checking that they are there
// (`host::paths_unverified`): that check opens the folder, so AppData redirected to a share (HKCU
// `User Shell Folders`, no administrator needed) would be contacted with the person's sign-in
// before any rule here saw its text. The text is judged instead, by the guard's shared block
// (`cli_guard::protected_on_pc`, `on_this_pc`) and core's refusal of an output inside such a
// folder (`cli_core::off_pc_refusal`, state `own_folder`).

/// The state of a command refused because VibePrint's data folder is not on this PC (core's
/// word).
pub const PROFILE_OFF_PC: &str = core::PROFILE_OFF_PC;

/// The refusal of a command that needs VibePrint's data folder when it is not on this PC.
fn profile_off_pc() -> core::Failure {
    core::Failure::refused("VibePrint's data folder is on another computer (this user's profile is kept on a server), so it was not opened and nothing was done.", "profile_off_pc")
}

/// `profile_off_pc` for a `status` that would ask the network (its pacing record lives in the
/// data folder): the same refusal, saying as a fact that the read of Windows alone needs no
/// record, with `error.items` [ { answers_with: "--no-probe" } ] for a program to act on.
fn status_off_pc() -> core::Failure {
    core::Failure::refused("VibePrint's data folder is on another computer (this user's profile is kept on a server), so no printer was asked; status --no-probe reads Windows only and needs nothing there.", "profile_off_pc").with_items(vec![obj! { "answers_with" => "--no-probe" }])
}

// ---------- the own network ----------

/// An IPv4-mapped IPv6 address as the IPv4 address it is; any other as it is.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// A range that is never this PC's own network, whatever an adapter says: link-local, CGNAT
/// (100.64.0.0/10), and the special ranges (benchmarking 198.18.0.0/15, protocol assignments
/// 192.0.0.0/24, documentation 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24, the 6to4 relay
/// 192.88.99.0/24, 240.0.0.0/4).
fn outside_range(v4: Ipv4Addr) -> Option<&'static str> {
    let o = v4.octets();
    if v4.is_link_local() {
        Some("link_local")
    } else if o[0] == 100 && (o[1] & 0xC0) == 64 {
        Some("cgnat")
    } else if (o[0] == 198 && (o[1] & 0xFE) == 18) || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2)) || (o[0] == 198 && o[1] == 51 && o[2] == 100) || (o[0] == 203 && o[1] == 0 && o[2] == 113) || (o[0] == 192 && o[1] == 88 && o[2] == 99) || o[0] >= 240 {
        Some("special_range")
    } else {
        None
    }
}

/// An IPv6 block that only carries something else or is never a printer's: NAT64 64:ff9b::/96
/// and 64:ff9b:1::/48, 6to4 2002::/16, Teredo 2001::/32, documentation 2001:db8::/32, ORCHID
/// 2001:10::/28, the old site-local fec0::/10, IPv4-compatible ::/96.
fn special6(a: &Ipv6Addr) -> bool {
    let s = a.segments();
    (s[0] == 0x64 && s[1] == 0xff9b && (s[2..6] == [0, 0, 0, 0] || s[2] == 1))
        || s[0] == 0x2002
        || (s[0] == 0x2001 && s[1] == 0)
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || (s[0] == 0x2001 && (s[1] & 0xFFF0) == 0x0010)
        || (s[0] & 0xFFC0) == 0xFEC0
        || (s[..6] == [0, 0, 0, 0, 0, 0] && !a.is_loopback() && !a.is_unspecified())
}

/// Where `ip` is, and whether it is asked (at the window's parity: the window asks every
/// printer at the address its port names, and its Add by IP any unicast IPv4 address): `Ok` with
/// the network word (`own`: on the subnet of an own adapter, `Adapter::own`; `other`: anywhere
/// else, routed or through a VPN; `loopback`; `this_pc`), `Err` with why for an address that is
/// never asked: unspecified, multicast, broadcast (the limited one, or a subnet's of this PC's),
/// 0.x, 240.0.0.0 and up, the IPv6 blocks that only carry something else. `add_by_ip`: the
/// window's Add by IP field's rule besides (`helper::valid_ipv4`): no link-local, IPv4 only.
/// `adapters` None: they could not be read, so a subnet's broadcast address cannot be told
/// (fails closed).
fn judge(ip: IpAddr, adapters: Option<&[Adapter]>, add_by_ip: bool) -> Result<&'static str, &'static str> {
    match canonical(ip) {
        IpAddr::V6(a) => {
            if a.is_loopback() {
                Ok("loopback")
            } else if a.is_unspecified() || a.is_multicast() {
                Err("special_address")
            } else if special6(&a) {
                Err("special_range")
            } else if !add_by_ip {
                Ok("other")
            } else if (a.segments()[0] & 0xFFC0) == 0xFE80 {
                Err("link_local")
            } else {
                Err("ipv6")
            }
        }
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() || v4.octets()[0] == 0 {
                return Err("special_address");
            }
            if v4.is_loopback() {
                return Ok("loopback");
            }
            if v4.octets()[0] >= 240 {
                return Err("special_range");
            }
            if add_by_ip && v4.is_link_local() {
                return Err("link_local");
            }
            let Some(adapters) = adapters else { return Err("adapters_unread") };
            if adapters.iter().any(|a| a.addr == v4) {
                return Ok("this_pc");
            }
            // The broadcast address of a subnet this PC is on reaches every machine there.
            if adapters.iter().any(|a| a.prefix < 31 && a.net().broadcast() == u32::from(v4)) {
                return Err("broadcast");
            }
            match crate::net::on_link(adapters, v4) {
                Some(a) if a.own() && outside_range(v4).is_none() => Ok("own"),
                _ => Ok("other"),
            }
        }
    }
}

/// The state word for an adapter that is not this PC's own network (`Adapter::kind`).
fn not_own_kind(kind: &str) -> &'static str {
    match kind {
        "tunnel" => "tunnel",
        "virtual" => "virtual",
        "tether" => "tether",
        _ => "other_adapter",
    }
}

/// The refusal of `probe` for an address it does not ask, with its fixed sentence.
fn not_asked_failure(why: &'static str, given: &str) -> Failure {
    let (code, message) = match why {
        "special_address" => ("refused", "That address is unspecified, multicast or a broadcast address, so nothing was asked."),
        "broadcast" => ("refused", "That is the broadcast address of a network this PC is on, so nothing was asked."),
        "link_local" => ("refused", "That address is link-local, which the window's Add by IP does not take either, so nothing was asked."),
        "ipv6" => ("refused", "That is an IPv6 address; the window's Add by IP takes IPv4 addresses, so nothing was asked."),
        "adapters_unread" => ("io", "Windows did not list the network adapters, so whether that is a broadcast address could not be told and nothing was asked."),
        _ => ("refused", "That address is in a special-purpose block, so nothing was asked."),
    };
    Failure { state: Some(why), ..Failure::new(code, message) }.with_value(OsStr::new(given))
}

// ---------- what is shown: masks, keys, outside text ----------

/// Hardware addresses as shown: whole with `--private`, else masked to the maker part.
#[derive(Clone, Copy, Debug)]
struct Show {
    private: bool,
}

impl Show {
    fn mac(self, m: &Mac) -> String {
        if self.private { crate::net::mac_text(m) } else { format!("{:02X}:{:02X}:{:02X}:xx:xx:xx", m[0], m[1], m[2]) }
    }

    /// Its maker as the window's table shows it ("Brother"): from the whole address, or masked
    /// from the three shown bytes alone (`oui::lookup_prefix`). None for no maker.
    fn maker(self, m: &Mac) -> Option<String> {
        let maker = if self.private { Some(crate::oui::lookup(m)) } else { crate::oui::lookup_prefix(m) };
        maker.map(crate::oui::Maker::short).filter(|x| !x.is_empty()).map(|x| said(&x, NAME_CAP))
    }

    /// Text a device says about itself (its name, sysName, sysDescr, a web page's host; a model, a
    /// location and a comment go through `written`), cleaned and cut: whole with `--private`; else the digits in it that spell the
    /// hidden part of its own hardware address are masked with x (`mac`: the address known from ARP
    /// or the WSD record; `mask_own_digits`), and, known or not, every run of 6 or 12 hex digits
    /// that ends a word (`mask_hex_runs`: the names printers make from their address, Brother's
    /// `BRN` + the whole address, HP's `NPI` and `HP` + its last three bytes, `EPSON`, `KM`, `RNP`,
    /// `XRX`, Samsung's `SEC` + the whole address, and "Model (1A2B3C)"; a version-1 uuid's last
    /// 12 digits too).
    fn text(self, s: &str, cap: usize, mac: Option<&Mac>) -> String {
        self.masked(s, cap, mac, false)
    }

    /// `text`, null when it is empty once cleaned.
    fn text_opt(self, s: &str, cap: usize, mac: Option<&Mac>) -> J {
        let t = self.text(s, cap, mac);
        if t.is_empty() { J::Null } else { J::Str(t) }
    }

    /// `text` for what a maker or a person wrote rather than a name a device made from its
    /// address: a model (IPP's make-and-model, or sysDescr standing in for it), a printer's
    /// location and comment. The known-address rule (`mask_own_digits`) and, known or not, only a
    /// run of 6 or 12 hex digits standing alone in parentheses ("Model (1A2B3C)"): the tail rule
    /// would garble a real model such as `CX622ade` or "Firmware 231015".
    fn written(self, s: &str, cap: usize, mac: Option<&Mac>) -> String {
        self.masked(s, cap, mac, true)
    }

    /// `written`, null when it is empty once cleaned.
    fn written_opt(self, s: &str, cap: usize, mac: Option<&Mac>) -> J {
        let t = self.written(s, cap, mac);
        if t.is_empty() { J::Null } else { J::Str(t) }
    }

    fn masked(self, s: &str, cap: usize, mac: Option<&Mac>, written: bool) -> String {
        let t = said(s, cap);
        if self.private {
            return t;
        }
        let t = match mac {
            Some(m) => mask_own_digits(&t, m),
            None => t,
        };
        mask_hex_runs(&t, written)
    }

    /// An address: IPv4 as it is, IPv6 masked unless `--private` when it tells where (global or
    /// built from a hardware address).
    fn ip(self, ip: IpAddr) -> String {
        match canonical(ip) {
            IpAddr::V6(a) if !self.private => mask6(&a).unwrap_or_else(|| a.to_string()),
            c => c.to_string(),
        }
    }
}

/// `n` with every run of digits that spells `m`'s last two or three bytes or all six (either
/// byte order, any case, the separators `-` `:` `_` `.` between them skipped) made x (VibeScan's
/// rule: "BRN1C7D22A1B2C3" -> "BRNxxxxxxxxxxxx", "NPIA1B2C3" -> "NPIxxxxxx").
fn mask_own_digits(n: &str, m: &Mac) -> String {
    let mut out: Vec<char> = n.chars().collect();
    // The characters with the separators left out, each with its place in `out`.
    let kept: Vec<(usize, char)> = out.iter().enumerate().filter(|(_, c)| !matches!(c, '-' | ':' | '_' | '.')).map(|(i, c)| (i, c.to_ascii_lowercase())).collect();
    let mut forms = Vec::new();
    for part in [&m[..], &m[3..], &m[4..]] {
        let h: Vec<String> = part.iter().map(|x| format!("{x:02x}")).collect();
        forms.push(h.concat());
        forms.push(h.iter().rev().cloned().collect::<String>());
    }
    let mut hit = vec![false; kept.len()];
    for f in &forms {
        let f: Vec<char> = f.chars().collect();
        for i in 0..(kept.len() + 1).saturating_sub(f.len()) {
            if kept[i..i + f.len()].iter().map(|(_, c)| *c).eq(f.iter().copied()) {
                hit[i..i + f.len()].iter_mut().for_each(|h| *h = true);
            }
        }
    }
    for (k, &(i, _)) in kept.iter().enumerate() {
        if hit[k] {
            out[i] = 'x';
        }
    }
    out.into_iter().collect()
}

/// `n` with every run of exactly 6 or 12 hex digits holding at least one decimal digit, that ends
/// a word (nothing alphanumeric after it) and starts one or follows letters that are no hex digit
/// (`BRN`, `NPI`, `HP`, `EPSON`, `KM`, `RNP`, `XRX`, "(", "-"), made x: the names a printer makes
/// from its hardware address when that address is not known here. Model numbers ("HL-L2350DW",
/// "GX6000", "M404") have shorter runs and stay. Samsung's `SEC` + the whole address is a run of
/// 14 (the `EC` of `SEC` is hex too): its last 12 are made x. With `parenthesised_only` (a model,
/// a location, a comment: `Show::written`) only a run of 6 or 12 standing alone in parentheses
/// ("Model (1A2B3C)") is made x.
fn mask_hex_runs(n: &str, parenthesised_only: bool) -> String {
    let c: Vec<char> = n.chars().collect();
    let mut out = c.clone();
    let mut i = 0;
    let digit = |r: &[char]| r.iter().any(char::is_ascii_digit);
    while i < c.len() {
        if !c[i].is_ascii_hexdigit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < c.len() && c[i].is_ascii_hexdigit() {
            i += 1;
        }
        let len = i - start;
        let ends_word = i == c.len() || !c[i].is_alphanumeric();
        let starts_ok = start == 0 || !c[start - 1].is_ascii_digit();
        let parenthesised = start > 0 && c[start - 1] == '(' && c.get(i) == Some(&')');
        // `SEC` starting a word, then the 12 digits of an address.
        let sec = len == 14 && start > 0 && c[start - 1].eq_ignore_ascii_case(&'S') && (start == 1 || !c[start - 2].is_alphanumeric()) && c[start].eq_ignore_ascii_case(&'E') && c[start + 1].eq_ignore_ascii_case(&'C');
        if (len == 6 || len == 12) && ends_word && starts_ok && digit(&c[start..i]) && (parenthesised || !parenthesised_only) {
            out[start..i].iter_mut().for_each(|x| *x = 'x');
        } else if sec && ends_word && !parenthesised_only && digit(&c[start + 2..i]) {
            out[start + 2..i].iter_mut().for_each(|x| *x = 'x');
        }
    }
    out.into_iter().collect()
}

/// A printer's web page host as given (`web`), its host masked as a device's name is.
fn web_shown(url: &str, show: Show, mac: Option<&Mac>) -> Option<String> {
    let u = web(url, show.private)?;
    if show.private {
        return Some(u);
    }
    let i = u.find("://")?;
    Some(format!("{}://{}", &u[..i], show.text(&u[i + 3..], DESCR_CAP, mac)))
}

/// An IPv6 interface id built from a hardware address (EUI-64: ff:fe in its middle).
fn eui64(a: &Ipv6Addr) -> bool {
    let o = a.octets();
    o[11] == 0xFF && o[12] == 0xFE
}

/// An IPv6 address masked by the family's rule (VibeLink's `mask6`), None when it tells nothing:
/// a global prefix keeps its first 32 bits (6to4 only `2002`), a link-local, site-local or
/// unique-local prefix stays; an EUI-64 interface id keeps its maker part, any other id of a
/// global address goes.
fn mask6(a: &Ipv6Addr) -> Option<String> {
    let s = a.segments();
    let local = (s[0] & 0xFFC0) == 0xFE80 || (s[0] & 0xFFC0) == 0xFEC0 || (s[0] & 0xFE00) == 0xFC00;
    let v4_carrier = (s[..5] == [0; 5] && matches!(s[5], 0 | 0xFFFF)) || s[..6] == [0x64, 0xFF9B, 0, 0, 0, 0];
    if a.is_loopback() || a.is_unspecified() || a.is_multicast() || v4_carrier || (local && !eui64(a)) {
        return None;
    }
    let mut g: Vec<String> = if s[0] == 0x2002 {
        vec!["2002".into(), "x".into(), "x".into(), "x".into()]
    } else if local {
        s[..4].iter().map(|x| format!("{x:x}")).collect()
    } else {
        vec![format!("{:x}", s[0]), format!("{:x}", s[1]), "x".into(), "x".into()]
    };
    if eui64(a) {
        g.extend([format!("{:x}", s[4]), format!("{:x}", s[5]), format!("{:02x}xx", s[6] >> 8), "xxxx".into()]);
    } else {
        g.extend(["x", "x", "x", "x"].map(String::from));
    }
    Some(g.join(":"))
}

/// Keys for hardware addresses: `n1`, `n2`, ... in the order each is first seen, never made
/// from the address; at most `KEYS_MAX` (an address past them has none).
#[derive(Default)]
struct Keys {
    map: HashMap<Mac, u32>,
}

impl Keys {
    fn key(&mut self, m: &Mac) -> Option<String> {
        let next = self.map.len() as u32 + 1;
        if let Some(k) = self.map.get(m) {
            return Some(format!("n{k}"));
        }
        if next > KEYS_MAX {
            return None;
        }
        self.map.insert(*m, next);
        Some(format!("n{next}"))
    }
}

/// Outside text as a document gives it: cleaned of invisible characters, white space made one
/// space, at most `cap` characters.
fn said(s: &str, cap: usize) -> String {
    crate::text::clean_max(s, cap)
}

/// Outside text, or null when it is empty once cleaned.
fn said_opt(s: &str, cap: usize) -> J {
    let t = said(s, cap);
    if t.is_empty() { J::Null } else { J::Str(t) }
}

/// A printer's name exactly as Windows has it, with `lossy` beside it when it is not Unicode.
fn name_pairs(units: &[u16]) -> Vec<(String, J)> {
    let (s, lossy) = core::lossy(units);
    let mut v = vec![("name".to_string(), J::Str(s))];
    if lossy {
        v.push(("lossy".to_string(), J::Bool(true)));
    }
    v
}

/// Windows' ERROR_ACCESS_DENIED: a read only an administrator may make (by the code the read
/// failed with, never by its words).
const ERROR_ACCESS_DENIED: u32 = 5;

/// The error codes of a printer's driver and queue reads (`Snapshot::codes`).
fn code_of(snap: &Snapshot, name: &[u16]) -> (Option<u32>, Option<u32>) {
    snap.codes.get(name).copied().unwrap_or((None, None))
}

fn bits(s: u32, table: &[(u32, &'static str)]) -> J {
    J::Arr(table.iter().filter(|(b, _)| s & b != 0).map(|(_, w)| J::from(*w)).collect())
}

// ---------- pacing: one sending command at a time, and a floor between them ----------

/// No `find` within this long after the last one began, no `status` that asks the printers within
/// this long of the last such, no `probe` of one address within this long of the last of it.
const FLOOR_FIND_MS: i64 = 60_000;
const FLOOR_STATUS_MS: i64 = 10_000;
const FLOOR_PROBE_MS: i64 = 5_000;
/// Records older than this are dropped when the record is written.
const FLOOR_KEEP_MS: i64 = 3_600_000;
/// The floor's record at most (more is garbage, read as empty).
const FLOOR_CAP: u64 = 64 * 1024;
const FLOOR_LOCK: &str = "cli-network.lock";
const FLOOR_FILE: &str = "cli-network-floor.json";

/// The lock every command that sends holds while it sends: `cli-network.lock` in the app's own
/// data folder, taken through that folder held as itself (`OwnFolder::lock`: the file opened as
/// itself, a link or a hard link refused, no sharing, deleted on close as itself and never a
/// link's target; a killed command lets go by itself). The folder stays held as long as the lock,
/// so it cannot be swapped meanwhile.
struct NetLock {
    _lock: guard::Lock,
    _folder: guard::OwnFolder,
}

/// The sentences of a pacing record that could not be kept: Windows' error (`io`), or a refusal
/// with the guard's word (a link on the way down from the data folder or in a file's place, not
/// one of this PC's own disks). Either way nothing is sent: the commands never send unpaced.
const PACING_IO: &str = "The command line could not keep its pacing record in VibePrint's data folder, so nothing was sent.";
const PACING_REFUSED: &str = "VibePrint's data folder or its pacing record could not be held as itself (a link on the way or in its place, or not on this PC's own disks), so nothing was sent.";

fn pacing_io(detail: String) -> Failure {
    Failure::new("io", PACING_IO).with_state("lock_failed").with_detail(detail)
}

fn pacing_refused(word: &'static str) -> Failure {
    Failure::new("refused", PACING_REFUSED).with_state(word)
}

/// `own_folder`'s refusal of the data folder: its own word.
fn folder_refused(r: guard::WalkRefusal) -> Failure {
    use guard::WalkRefusal as W;
    match r {
        W::Missing { .. } => Failure::new("not_found", "A folder above VibePrint's data folder is not there, so the pacing record could not be kept and nothing was sent."),
        W::Os(c) => Failure::new("io", PACING_IO).with_state("unknown_folder").with_detail(core::os_words(&std::io::Error::from_raw_os_error(c as i32))),
        W::Changed => pacing_io(r.word().to_string()),
        r => pacing_refused(r.word()),
    }
}

/// A held operation's refusal on the lock or the record: its own
/// word, Windows' error as `io`.
fn at_refused(e: guard::AtError) -> Failure {
    use guard::AtError as A;
    match e {
        A::Io(e) => pacing_io(core::os_words(&e)),
        A::Missing | A::Busy => pacing_io(e.word().to_string()),
        e => pacing_refused(e.word()),
    }
}

/// How many names the open file has (1 for a file of the app's own; more for a hard link: another
/// name of a file that may be anyone's). None when Windows does not say.
fn names_of(f: &std::fs::File) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value of the plain C struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the open file's handle, valid while `f` lives, and a struct of the right type.
    (unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) } != 0).then_some(info.nNumberOfLinks)
}

/// The floor's record, read through the held folder: opened as itself
/// (`open_at`: a link of any kind, a folder or a placeholder refused, never followed), a hard link
/// refused (`link`), at most `FLOOR_CAP` bytes as `read_capped_at` reads. Not there: empty. Over
/// the cap: garbage, read as empty.
/// The record is `file` (the network's `FLOOR_FILE`, the test page's `PAGE_FILE`).
fn read_floor_in(own: &guard::OwnFolder, file: &str) -> Result<Vec<u8>, Failure> {
    use guard::ReadRefusal as R;
    use std::io::Read as _;
    let file = match guard::open_at(own.held(), OsStr::new(file)) {
        Ok(f) => f,
        Err(R::Missing | R::TooBig) => return Ok(Vec::new()),
        Err(R::Io(e)) => return Err(pacing_io(core::os_words(&e))),
        Err(r) => return Err(pacing_refused(r.word())),
    };
    match names_of(&file) {
        Some(1) => {}
        Some(_) => return Err(pacing_refused("link")),
        None => return Err(pacing_io(core::os_words(&std::io::Error::last_os_error()))),
    }
    let mut bytes = Vec::new();
    file.take(FLOOR_CAP + 1).read_to_end(&mut bytes).map_err(|e| pacing_io(core::os_words(&e)))?;
    Ok(if bytes.len() as u64 > FLOOR_CAP { Vec::new() } else { bytes })
}

/// Take the network lock and the floor for `key` (`find`, `status`, `probe:<address>`), before
/// anything is sent: another command line sending now is `busy` (state `in_use`); the last run
/// of `key` less than `floor_ms` ago is `busy` (state `too_soon`, `retry_after_ms` in
/// `error.items`). The run is recorded (read, changed, written whole) under the lock before the
/// lock is handed back, so a command killed while it sends still counts. A record that is
/// garbage reads as empty; a time in the future is ignored; old records go.
///
/// Everything goes through the app's data folder held as itself (`cli_guard::own_folder`: walked
/// from the drive down, made by handle when missing, no link taken from the data folder on): the
/// lock and the record are opened, read, written and renamed by that folder's handle, never by
/// name. A refused folder, lock or record is a refusal with the guard's word, and nothing is sent.
fn take_floor(svc: &Services, key: &str, floor_ms: i64) -> Result<NetLock, Failure> {
    let words = FloorWords { in_use: "Another VibePrint command line is asking the network right now, so nothing was sent.", too_soon: "The same network question was asked a moment ago, so nothing was sent this time." };
    take_floor_in(svc, (FLOOR_LOCK, FLOOR_FILE), key, floor_ms, &words)
}

/// The two sentences of a pacing record's refusals.
struct FloorWords {
    in_use: &'static str,
    too_soon: &'static str,
}

/// `take_floor` on the lock and the record named in `files` (the test page keeps its own pair,
/// so a search on the network never holds a test page back), with these sentences.
fn take_floor_in(svc: &Services, files: (&str, &str), key: &str, floor_ms: i64, words: &FloorWords) -> Result<NetLock, Failure> {
    let (lock_name, file) = files;
    svc.make_data_root()?;
    let own = guard::own_folder(&svc.paths.local_data, &[], true).map_err(folder_refused)?;
    let lock = match own.lock(lock_name) {
        Ok(l) => l,
        Err(guard::AtError::Busy) => return Err(Failure::new("busy", words.in_use).with_state("in_use")),
        Err(e) => return Err(at_refused(e)),
    };
    let bytes = read_floor_in(&own, file)?;
    let now = svc.now();
    let mut record: std::collections::BTreeMap<String, i64> = serde_json::from_slice(&bytes).unwrap_or_default();
    record.retain(|_, t| *t <= now && now - *t < FLOOR_KEEP_MS);
    if let Some(t) = record.get(key)
        && now - t < floor_ms
    {
        let wait = floor_ms - (now - t);
        return Err(Failure::new("busy", words.too_soon).with_state("too_soon").with_items(vec![obj! { "retry_after_ms" => wait as u64 }]));
    }
    record.insert(key.to_string(), now);
    let body = serde_json::to_vec(&record).unwrap_or_default();
    // Written whole by the held folder's handle (a temporary file made there, renamed over the
    // record by handle; a link at the record's name loses its name, its target is never written).
    own.write(file, &body, true).map_err(at_refused)?;
    Ok(NetLock { _lock: lock, _folder: own })
}

// ---------- status ----------

/// What a network printer's question came to (`status`).
#[derive(Clone, Debug)]
enum Asked {
    Done(Probed),
    /// Not asked, why (a code of `NOT_ASKED`).
    Skipped(&'static str),
    /// Asked, no answer within its own time.
    TimedOut,
}

/// One network printer to ask: its name, where its port points, the IPP path and the community.
type Work = (Vec<u16>, Address, String, String);

/// Ask the network printers of `work` at the addresses their ports name (any but a special or
/// broadcast one, `judge`), as the window's `checkup::probe_all` asks them, `PROBE_PARALLEL` at a
/// time, each within `printer_ms` and all by `deadline` (the end of the whole `status`). A host
/// name is looked up first and its address judged. True as the second value when the overall time
/// ran out.
fn ask_printers(work: Vec<Work>, net: Arc<dyn Net>, adapters: Option<&[Adapter]>, limits: Limits, deadline: Instant) -> (HashMap<Vec<u16>, Asked>, bool) {
    let mut out: HashMap<Vec<u16>, Asked> = HashMap::new();
    let adapters: Option<Arc<Vec<Adapter>>> = adapters.map(|a| Arc::new(a.to_vec()));
    let mut cut = false;
    for chunk in work.chunks(checkup::PROBE_PARALLEL) {
        if Instant::now() >= deadline {
            cut = true;
            for (name, ..) in chunk {
                out.insert(name.clone(), Asked::Skipped("deadline"));
            }
            continue;
        }
        let (tx, rx) = channel::<(Vec<u16>, Asked)>();
        for (name, addr, path, community) in chunk.iter().cloned() {
            let (tx, net, adapters) = (tx.clone(), net.clone(), adapters.clone());
            let _ = std::thread::Builder::new().stack_size(512 * 1024).spawn(move || {
                let ads = adapters.as_ref().map(|a| a.as_slice());
                let asked = match &addr {
                    Address::Ip(ip) => match judge(*ip, ads, false) {
                        Ok(_) => Asked::Done(Probed::Answers(Box::new(crate::probe::ask(net, canonical(*ip), &path, &community)), None)),
                        Err(w) => Asked::Skipped(w),
                    },
                    Address::Host(h) => match net.resolve(h) {
                        Ok(ips) => match checkup::target_ip(&ips) {
                            Some(ip) => match judge(ip, ads, false) {
                                Ok(_) => Asked::Done(Probed::Answers(Box::new(crate::probe::ask(net, canonical(ip), &path, &community)), Some(ips))),
                                Err(w) => Asked::Skipped(w),
                            },
                            None => Asked::Done(Probed::NoAddress(format!("{h} has no address"))),
                        },
                        Err(e) => Asked::Done(Probed::NoAddress(e)),
                    },
                    _ => return,
                };
                let _ = tx.send((name, asked));
            });
        }
        drop(tx);
        let until = deadline.min(Instant::now() + Duration::from_millis(limits.printer_ms));
        let mut got: HashSet<Vec<u16>> = HashSet::new();
        while got.len() < chunk.len() {
            match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok((name, a)) => {
                    got.insert(name.clone());
                    out.insert(name, a);
                }
                Err(_) => break,
            }
        }
        for (name, ..) in chunk {
            if !got.contains(name) {
                // Its own time (or all printers' time) ran out: cut by the command's own deadline.
                cut = true;
                out.insert(name.clone(), Asked::TimedOut);
            }
        }
    }
    (out, cut)
}

/// The printers of `snap` the names pick (all when none is given), or the refusal: a name
/// matched exactly as Windows has it, else the one printer whose name differs only in case.
fn pick_printers(snap: &Snapshot, names: &[Vec<u16>]) -> Result<Option<HashSet<Vec<u16>>>, Failure> {
    if names.is_empty() {
        return Ok(None);
    }
    let all: Vec<&Printer> = match &snap.list {
        List::Printers(v) => v.iter().collect(),
        _ => Vec::new(),
    };
    let fold = |u: &[u16]| String::from_utf16_lossy(u).to_lowercase();
    let mut picked = HashSet::new();
    for n in names {
        if let Some(p) = all.iter().find(|p| &p.name == n) {
            picked.insert(p.name.clone());
            continue;
        }
        let same: Vec<&&Printer> = all.iter().filter(|p| fold(&p.name) == fold(n)).collect();
        let given = OsString::from(String::from_utf16_lossy(n));
        match same.as_slice() {
            [one] => {
                picked.insert(one.name.clone());
            }
            [] => return Err(Failure::new("not_found", "Windows lists no printer of that name.").with_state("no_such_printer").with_value(&given)),
            many => {
                return Err(Failure::refused("More than one printer has that name in another case, so none was picked.", "ambiguous").with_value(&given).with_items(many.iter().map(|p| J::Obj(name_pairs(&p.name))).collect()));
            }
        }
    }
    Ok(Some(picked))
}

/// The window's journal, read only: how it was found and this PC's entries (none unless read).
fn read_journal(svc: &Services) -> (&'static str, Vec<Entry>) {
    let path = svc.paths.local_data.join("journal.json");
    let Ok(c) = guard::check_path(&path, &svc.cwd, svc) else { return ("refused", Vec::new()) };
    match (svc.probe)(&c) {
        guard::Probe::Missing => return ("missing", Vec::new()),
        guard::Probe::File => {}
        guard::Probe::Folder | guard::Probe::Device => return ("unreadable", Vec::new()),
        guard::Probe::Elsewhere | guard::Probe::Unknown => return ("refused", Vec::new()),
    }
    use guard::ReadRefusal as R;
    let bytes = match guard::read_capped(&c, JOURNAL_CAP) {
        Ok(b) => b,
        Err(R::Missing) => return ("missing", Vec::new()),
        Err(R::TooBig) => return ("too_big", Vec::new()),
        Err(R::Link | R::Elsewhere) => return ("refused", Vec::new()),
        Err(_) => return ("unreadable", Vec::new()),
    };
    match serde_json::from_slice::<Journal>(&bytes) {
        Ok(j) => ("read", j.of(&svc.machine)),
        Err(_) => ("damaged", Vec::new()),
    }
}

fn spooler_word(s: &Spooler) -> &'static str {
    match s {
        Spooler::Running => "running",
        Spooler::Stopped => "stopped",
        Spooler::Disabled => "disabled",
        Spooler::Changing("starting") => "starting",
        Spooler::Changing("stopping") => "stopping",
        Spooler::Changing(_) => "pausing",
        Spooler::Silent(_) => "not_answering",
        Spooler::Unknown(_) => "unknown",
    }
}

fn state_word(state: i32) -> &'static str {
    match state {
        crate::status::CHECKING => "checking",
        crate::status::OK => "ok",
        crate::status::QUIET => "quiet",
        crate::status::WARN => "attention",
        crate::status::BROKEN => "problem",
        _ => "unknown",
    }
}

fn fix_word(f: crate::status::Fix) -> &'static str {
    use crate::status::Fix;
    match f {
        Fix::RestartSpooler => "restart_spooler",
        Fix::UseOnline => "use_online",
        Fix::SwitchToTcp => "switch_to_tcp",
        Fix::SnmpOff => "snmp_off",
        Fix::Find => "find",
        Fix::ClearQueue => "clear_queue",
    }
}

fn group_word(g: crate::printers::Group) -> &'static str {
    use crate::printers::Group;
    match g {
        Group::Network => "network",
        Group::Usb => "usb",
        Group::Shared => "shared",
        Group::Virtual => "virtual",
        Group::Cloud => "cloud",
        Group::Other => "other",
    }
}

fn kind_word(k: Kind) -> &'static str {
    match k {
        Kind::Wsd => "wsd",
        Kind::Tcp => "tcp",
        Kind::Ipp => "ipp",
        Kind::Usb => "usb",
        Kind::Cable => "cable",
        Kind::Shared => "shared",
        Kind::Virtual => "virtual",
        Kind::Cloud => "cloud",
        Kind::Other => "other",
    }
}

/// The ping, the ports, IPP and SNMP of one probe, and the device's hardware address, model and
/// whether it answered: the parts `status` and `probe` both give.
/// `known`: the device's hardware address as the WSD record has it, when ARP gave none (its name's
/// digits are masked against it too).
fn answers_pairs(a: &Answers, show: Show, keys: &mut Keys, known: Option<Mac>) -> Vec<(String, J)> {
    let mac = a.mac.or(known);
    let avg = (!a.ping.replies.is_empty()).then(|| a.ping.replies.iter().map(|&r| r as f64).sum::<f64>() / a.ping.replies.len() as f64 / 1000.0);
    let ping = obj! { "sent" => a.ping.sent, "received" => a.ping.replies.len(), "avg_ms" => avg.map(|x| (x * 100.0).round() / 100.0) };
    let ports = J::Arr(
        a.ports
            .iter()
            .map(|(p, s)| {
                obj! { "port" => u32::from(*p), "state" => match s {
                    PortState::Open => "open",
                    PortState::Closed => "closed",
                    PortState::Silent => "silent",
                } }
            })
            .collect(),
    );
    let ipp = match &a.ipp {
        None => obj! { "outcome" => "not_asked" },
        Some(o) => ipp_json(o, show, mac.as_ref()),
    };
    let snmp = snmp_json(&a.snmp, show, mac.as_ref());
    let model = a.model().map(|m| show.written(&m, NAME_CAP, mac.as_ref()));
    vec![
        ("answers".into(), J::from(a.answers())),
        ("ping".into(), ping),
        ("ports".into(), ports),
        ("ipp".into(), ipp),
        ("snmp".into(), snmp),
        ("mac".into(), J::from(a.mac.map(|m| show.mac(&m)))),
        ("mac_key".into(), J::from(a.mac.and_then(|m| keys.key(&m)))),
        ("maker".into(), J::from(a.mac.and_then(|m| show.maker(&m)))),
        ("model".into(), J::from(model)),
    ]
}

fn ipp_json(o: &crate::ipp::Outcome, show: Show, mac: Option<&Mac>) -> J {
    use crate::ipp::Outcome as O;
    match o {
        O::Answered(x) => {
            let mut v = obj! {
                "outcome" => "answered",
                "state" => match x.state {
                    Some(3) => Some("idle"),
                    Some(4) => Some("processing"),
                    Some(5) => Some("stopped"),
                    Some(_) => Some("unknown"),
                    None => None,
                },
                "reasons" => J::Arr(x.reasons.iter().take(REASONS_LISTED).map(|r| J::Str(said(r, REASON_CAP))).collect()),
                "model" => x.make_model.as_deref().map(|m| show.written(m, NAME_CAP, mac)),
                "supplies" => J::Arr(x.markers.iter().take(SUPPLIES_LISTED).map(|(name, level)| {
                    obj! {
                        "name" => said_opt(name, NAME_CAP),
                        "level" => (0..=100).contains(level).then_some(*level),
                        "level_state" => match level {
                            0..=100 => "known",
                            -3 => "some_left",
                            _ => "unknown",
                        },
                    }
                }).collect()),
            };
            if show.private {
                v.set("uuid", x.uuid.as_deref().map(|u| said(u, NAME_CAP)));
            }
            v
        }
        O::Refused { status } => obj! { "outcome" => "refused", "ipp_status" => u32::from(*status) },
        O::Http { status, .. } => obj! { "outcome" => "http", "http_status" => u32::from(*status) },
        O::NotIpp(_) => obj! { "outcome" => "not_ipp" },
        O::TlsOnly => obj! { "outcome" => "tls_only" },
        O::NoAnswer(_) => obj! { "outcome" => "no_answer" },
    }
}

fn snmp_json(o: &crate::snmp::Outcome, show: Show, mac: Option<&Mac>) -> J {
    use crate::snmp::Outcome as O;
    match o {
        O::Answered(s) => {
            let mut v = obj! {
                "outcome" => "answered",
                "status" => s.status.map(|x| match x {
                    1 => "other",
                    3 => "idle",
                    4 => "printing",
                    5 => "warming_up",
                    _ => "unknown",
                }),
                "errors" => J::Arr(s.errors.iter().filter_map(|w| crate::snmp::ERROR_BITS.iter().position(|b| b == w).and_then(|i| SNMP_ERRORS.get(i)).map(|c| J::from(*c))).collect()),
                "descr" => s.descr.as_deref().map(|d| show.text(d, DESCR_CAP, mac)),
                "name" => s.name.as_deref().map(|d| show.text(d, NAME_CAP, mac)),
            };
            if show.private {
                v.set("serial", s.serial.as_deref().map(|x| said(x, NAME_CAP)));
            }
            v
        }
        O::Silent => obj! { "outcome" => "silent" },
        O::Failed(_) => obj! { "outcome" => "failed" },
    }
}

/// One printer of `status`, layer by layer.
struct PrinterView<'a> {
    row: &'a Row,
    snap: &'a Snapshot,
    asked: Option<&'a Asked>,
    stuck: Option<&'a Stuck>,
    journal: &'a [Entry],
    probe: bool,
}

fn printer_json(v: &PrinterView, a: &StatusArgs, keys: &mut Keys, svc: &Services) -> J {
    let show = Show { private: a.private };
    let r = v.row;
    let p = &r.printer;
    let network = matches!(r.address, Address::Ip(_) | Address::Host(_)) && !p.connection;
    // The device's hardware address as known here (ARP's answer, else the WSD record): what a
    // name's digits are masked against.
    let wsd_mac = r.port.as_ref().and_then(|x| x.wsd.as_ref()).and_then(|w| w.mac);
    let device_mac = match v.asked {
        Some(Asked::Done(Probed::Answers(a, _))) => a.mac.or(wsd_mac),
        _ => wsd_mac,
    };
    // ---- the device ----
    let mut device: Vec<(String, J)> = Vec::new();
    let mut basis = "windows";
    if p.connection {
        device.push(("state".into(), "not_asked".into()));
        device.push(("why".into(), "server_connection".into()));
    } else if !network {
        match &r.address {
            Address::Unknown(_) => {
                device.push(("state".into(), "no_address".into()));
                device.push(("why".into(), J::Null));
            }
            _ => {
                device.push(("state".into(), "not_network".into()));
                device.push(("why".into(), J::Null));
            }
        }
    } else if !v.probe {
        device.push(("state".into(), "not_asked".into()));
        device.push(("why".into(), "no_probe".into()));
    } else {
        match v.asked {
            Some(Asked::Done(Probed::Answers(ans, resolved))) => {
                basis = "device";
                device.push(("state".into(), "asked".into()));
                device.push(("why".into(), J::Null));
                device.push(("asked_at".into(), show.ip(ans.at).into()));
                if let Some(ips) = resolved {
                    device.push(("resolved".into(), J::Arr(ips.iter().take(ADDRESSES_LISTED).map(|i| J::from(show.ip(*i))).collect())));
                }
                let known = checkup::known_of(v.journal, p, r.port.as_ref(), &r.address);
                let id = if ans.answers() {
                    Some(match crate::status::ident(&known, &crate::status::Device::of(ans, ans.model().as_deref())) {
                        crate::status::Ident::Same => "same",
                        crate::status::Ident::Other(_) => "other",
                        crate::status::Ident::Unconfirmed => "unconfirmed",
                    })
                } else {
                    None
                };
                device.push(("identity".into(), J::from(id)));
                device.extend(answers_pairs(ans, show, keys, known.mac));
            }
            Some(Asked::Done(Probed::NoAddress(_))) => {
                basis = "device";
                device.push(("state".into(), "no_address".into()));
                device.push(("why".into(), "not_found".into()));
            }
            Some(Asked::Skipped(w)) => {
                device.push(("state".into(), "not_asked".into()));
                device.push(("why".into(), (*w).into()));
            }
            Some(Asked::TimedOut) => {
                device.push(("state".into(), "timed_out".into()));
                device.push(("why".into(), J::Null));
            }
            None => {
                device.push(("state".into(), "not_asked".into()));
                device.push(("why".into(), "deadline".into()));
            }
        }
    }
    // ---- the verdict ----
    let line = &r.line;
    let spooler_rule = line.code.starts_with("spooler_");
    let (vstate, vcode, vfix) = {
        let mut s = state_word(line.state);
        // Green waits for every answer (as in the window): a network printer whose
        // device was not asked is never ok from Windows' word alone.
        if network && basis == "windows" && matches!(s, "ok" | "quiet") && !spooler_rule {
            s = "unknown";
        }
        (s, line.code, line.fix.map(fix_word))
    };
    let verdict = obj! { "state" => vstate, "code" => vcode, "fix" => vfix, "basis" => if spooler_rule { "windows" } else { basis } };
    // ---- Windows ----
    // A connection's state is what the PC sharing it answered (`read_now`, the window's read).
    let windows_state = match &p.read {
        Read::Ok => "read",
        Read::ServerSilent => "server_silent",
        Read::Failed(_) if p.read_code == Some(ERROR_ACCESS_DENIED) => "needs_admin",
        Read::Failed(_) => "failed",
    };
    let windows = obj! {
        "state" => windows_state,
        "status" => bits(p.status, &PRINTER_BITS),
        "use_offline" => p.work_offline(),
        "shared_by" => if p.connection { said_opt(p.server.trim_start_matches('\\'), NAME_CAP) } else { J::Null },
        "location" => show.written_opt(&p.location, DESCR_CAP, device_mac.as_ref()),
        "comment" => show.written_opt(&p.comment, DESCR_CAP, device_mac.as_ref()),
        "jobs" => p.jobs,
    };
    // ---- the port ----
    let port = port_json(r, show, keys);
    // ---- the driver ----
    let driver = if p.connection {
        obj! { "state" => "not_asked", "why" => "server_connection" }
    } else {
        match v.snap.drivers.get(&p.name) {
            Some(Ok(d)) => obj! {
                "state" => "read",
                "name" => said(&d.name, NAME_CAP),
                "class" => d.class(),
                "version" => d.version.as_deref().map(|x| said(x, 40)),
                "date" => d.date.and_then(|t| core::rfc3339_at(t, 0)).map(|s| s[..10].to_string()),
            },
            Some(Err(_)) => obj! { "state" => if code_of(v.snap, &p.name).0 == Some(ERROR_ACCESS_DENIED) { "needs_admin" } else { "failed" }, "name" => said_opt(&p.driver, NAME_CAP) },
            None => obj! { "state" => "not_asked", "name" => said_opt(&p.driver, NAME_CAP) },
        }
    };
    // ---- the queue ----
    // A connection's queue as the PC sharing it handed it over (`read_now`); one it did not read
    // (the printer itself did not answer) is not asked.
    let queue = {
        match v.snap.queues.get(&p.name) {
            Some(Ok(jobs)) => {
                let mut sorted: Vec<&QJob> = jobs.iter().collect();
                sorted.sort_by_key(|j| (j.position, j.id));
                let stuck_id = v.stuck.map(|s| s.job.id);
                let rows: Vec<J> = sorted
                    .iter()
                    .map(|j| {
                        let mut o = obj! {
                            "id" => j.id,
                            "position" => j.position,
                            "mine" => j.mine,
                            "pages_printed" => j.pages_printed,
                            "total_pages" => j.total_pages,
                            "size" => j.size,
                            "submitted" => svc.iso(j.submitted),
                            "status" => bits(j.status, &JOB_BITS),
                            "stuck" => stuck_id == Some(j.id),
                        };
                        if a.private {
                            o.set("document", said(&j.document, NAME_CAP));
                            o.set("owner", said(&j.owner, NAME_CAP));
                            o.set("machine", said(j.machine.trim_start_matches('\\'), NAME_CAP));
                        }
                        o
                    })
                    .collect();
                let (kept, total, cut) = core::cap_list(rows, a.jobs);
                let stuck = v.stuck.map(|s| {
                    obj! {
                        "job" => s.job.id,
                        "why" => match s.why {
                            Why::Status(_) => "status",
                            Why::Deleting => "deleting",
                            Why::NoProgress => "no_progress",
                        },
                        "minutes" => s.minutes(svc.now() / 1000),
                        "exact" => s.exact,
                        "status" => bits(s.job.status, &JOB_BITS),
                    }
                });
                obj! { "state" => "read", "jobs" => J::Arr(kept), "jobs_total" => total.max(u64::from(p.jobs)), "more" => cut || u64::from(p.jobs) > total, "stuck" => stuck }
            }
            Some(Err(_)) => obj! { "state" => if code_of(v.snap, &p.name).1 == Some(ERROR_ACCESS_DENIED) { "needs_admin" } else { "failed" } },
            None if p.connection => obj! { "state" => "not_asked", "why" => "server_connection" },
            None => obj! { "state" => "not_asked" },
        }
    };
    let mut o = name_pairs(&p.name);
    o.push(("default".into(), J::from(p.default)));
    o.push(("group".into(), J::from(group_word(r.group))));
    o.push(("verdict".into(), verdict));
    o.push(("windows".into(), windows));
    o.push(("port".into(), port));
    o.push(("device".into(), J::Obj(device)));
    o.push(("driver".into(), driver));
    o.push(("queue".into(), queue));
    J::Obj(o)
}

fn port_json(r: &Row, show: Show, keys: &mut Keys) -> J {
    let p = &r.printer;
    let address = match &r.address {
        Address::Ip(ip) => obj! { "type" => "ip", "value" => show.ip(*ip) },
        Address::Host(h) => obj! { "type" => "host", "value" => said(h, DESCR_CAP) },
        Address::Unknown(_) => obj! { "type" => "unknown", "value" => J::Null },
        Address::None => obj! { "type" => "none", "value" => J::Null },
    };
    let tcp = r.port.as_ref().and_then(|x| x.tcp.as_ref()).map(|t| {
        obj! {
            "protocol" => match t.protocol {
                1 => J::from("raw"),
                2 => J::from("lpr"),
                n => J::from(n),
            },
            "port_number" => t.port_number,
            "snmp_check" => obj! {
                "on" => t.snmp,
                // Never the community itself (a password on networks that change it).
                "community" => if t.community.is_empty() || t.community == crate::snmp::COMMUNITY { "public" } else { "custom" },
            },
        }
    });
    let wsd = r.port.as_ref().and_then(|x| x.wsd.as_ref()).map(|w| {
        let mut o = obj! {
            "addresses" => J::Arr(w.ips.iter().take(ADDRESSES_LISTED).map(|i| J::from(show.ip(*i))).collect()),
            "mac" => w.mac.map(|m| show.mac(&m)),
            "mac_key" => w.mac.and_then(|m| keys.key(&m)),
            "maker" => w.mac.and_then(|m| show.maker(&m)),
            "present" => w.present,
        };
        if show.private {
            o.set("uuid", said_opt(&w.uuid, NAME_CAP));
        }
        o
    });
    // "The port's name says X, but it sends to Y" (the window's note).
    let name_says = r.port.as_ref().and_then(|x| x.tcp.as_ref()).and_then(|t| {
        let first = p.first_port();
        (first.to_ascii_uppercase().starts_with("IP_") && !first.eq_ignore_ascii_case(&format!("IP_{}", t.target()))).then(|| said(&first[3..], NAME_CAP))
    });
    obj! {
        "name" => said_opt(p.first_port(), NAME_CAP),
        "kind" => kind_word(r.kind),
        "monitor" => r.port.as_ref().map_or(J::Null, |x| said_opt(&x.monitor, NAME_CAP)),
        "pooled" => p.pooled(),
        "address" => address,
        "tcp" => tcp,
        "wsd" => wsd,
        "name_says" => name_says,
    }
}

/// How Windows' list of the printers was read (`LIST_STATES`).
fn list_state(l: &List) -> &'static str {
    match l {
        List::Printers(_) => "read",
        List::NoSpooler => "no_spooler",
        List::Failed(_) => "failed",
    }
}

/// The private values `status` leaves out without `--private`.
fn status_withheld(private: bool) -> J {
    core::withheld(private, &["document", "owner", "machine", "mac", "serial", "uuid", "ipv6", "names_mac"])
}

/// `data_off`: VibePrint's data folder is not on this PC: the window's journal is not read (the
/// rows are made without it, `journal_state` says `not_read` and the summary says so), and asking
/// the network, which keeps its pacing record there, is refused `profile_off_pc` before anything
/// is sent (`status_off_pc`: items name `--no-probe`).
fn status_cmd(a: &StatusArgs, svc: &Services, data_off: bool) -> Outcome<J> {
    let t0 = Instant::now();
    let snap = svc.pc.read();
    // A name is looked up only in a list that was read: a stopped or hung spooler lists nothing,
    // and what is wrong then is the spooler (said below), not the name.
    let picked = if matches!(snap.list, List::Printers(_)) {
        match pick_printers(&snap, &a.names) {
            Ok(p) => p,
            Err(f) => return Outcome::fail(f),
        }
    } else {
        None
    };
    // A portable copy's data folder behind a link is not read either (`data_link_refusal`).
    let linked = !data_off && svc.data_link_refusal().is_err();
    let (journal_state, journal) = if data_off || linked { ("not_read", Vec::new()) } else { read_journal(svc) };
    let now_s = svc.now() / 1000;
    let selected = |n: &[u16]| picked.as_ref().is_none_or(|s| s.contains(n));
    // A stuck job, judged from this one read as the window's first read judges it.
    let mut stuck: HashMap<Vec<u16>, Stuck> = HashMap::new();
    if let List::Printers(v) = &snap.list {
        let mut tracker = crate::queue::Tracker::default();
        for p in v.iter().filter(|p| selected(&p.name)) {
            if let Some(Ok(jobs)) = snap.queues.get(&p.name)
                && let Some(s) = tracker.observe(&p.name, jobs, p.paused(), now_s)
            {
                stuck.insert(p.name.clone(), s);
            }
        }
    }
    // The network printers to ask: on a network port, not a connection, picked.
    let connection: HashSet<Vec<u16>> = match &snap.list {
        List::Printers(v) => v.iter().filter(|p| p.connection).map(|p| p.name.clone()).collect(),
        _ => HashSet::new(),
    };
    let work: Vec<Work> = checkup::addresses(&snap).into_iter().filter(|(n, addr, _, _)| matches!(addr, Address::Ip(_) | Address::Host(_)) && selected(n) && !connection.contains(n)).collect();
    let network_total = work.len();
    // Asking the printers takes the network lock and the floor first (nothing is sent before the
    // run is recorded); held until the answer is made. `--no-probe` is never held back.
    let mut _lock: Option<NetLock> = None;
    let (asked, cut) = if a.probe && !work.is_empty() {
        if data_off {
            return Outcome::fail(status_off_pc());
        }
        match take_floor(svc, "status", FLOOR_STATUS_MS) {
            Ok(l) => _lock = Some(l),
            Err(f) => return Outcome::fail(f),
        }
        let adapters = svc.pc.adapters().ok();
        ask_printers(work.clone(), svc.pc.net(), adapters.as_deref(), svc.limits, t0 + Duration::from_millis(svc.limits.status_ms))
    } else {
        (HashMap::new(), false)
    };
    // What the rows are made from: an answer where one came, else nothing asked (Windows only).
    let mut probes: Probes = HashMap::new();
    for (name, ..) in &work {
        let entry = match asked.get(name) {
            Some(Asked::Done(Probed::Answers(ans, resolved))) => (Probe::Done(ans.clone()), resolved.clone()),
            Some(Asked::Done(Probed::NoAddress(e))) => (Probe::NoAddress(e.clone()), None),
            _ => (Probe::NotNetwork, None),
        };
        probes.insert(name.clone(), entry);
    }
    let rows = checkup::rows(&snap, &probes, &stuck, &journal, now_s);
    let mut keys = Keys::default();
    let mut shown: Vec<J> = Vec::new();
    let mut counts: HashMap<&'static str, u64> = HashMap::new();
    for r in rows.iter().filter(|r| selected(&r.printer.name)) {
        let view = PrinterView { row: r, snap: &snap, asked: asked.get(&r.printer.name), stuck: stuck.get(&r.printer.name), journal: &journal, probe: a.probe };
        let j = printer_json(&view, a, &mut keys, svc);
        let st = j.get("verdict").and_then(|v| v.get("state")).and_then(J::as_str).and_then(|s| VERDICT_STATES.iter().find(|w| **w == s)).copied().unwrap_or("unknown");
        *counts.entry(st).or_default() += 1;
        shown.push(j);
    }
    // Asked and answered (or silent); looked up and no address; cut off by the time; not asked for
    // a reason of the network (or --no-probe).
    let n_asked = asked.values().filter(|x| matches!(x, Asked::Done(Probed::Answers(..)))).count();
    let n_no_address = asked.values().filter(|x| matches!(x, Asked::Done(Probed::NoAddress(_)))).count();
    let n_cut = asked.values().filter(|x| matches!(x, Asked::TimedOut | Asked::Skipped("deadline"))).count();
    let n_not = network_total - n_asked - n_no_address - n_cut;
    let total = shown.len();
    let list_state = list_state(&snap.list);
    // The summary: counts and fixed words only.
    let c = |k: &str| counts.get(k).copied().unwrap_or(0);
    let mut s = String::new();
    if cut {
        s.push_str(&format!("The checkup ran out of time: {} of {} network printers were not asked in time. ", n_cut, network_total));
    }
    match list_state {
        "read" => {
            s.push_str(&crate::text::count(total, "printer", "printers"));
            let look = c("problem") + c("attention");
            if look > 0 {
                s.push_str(&format!(", {look} need{} a look ({} problem, {} attention)", if look == 1 { "s" } else { "" }, c("problem"), c("attention")));
            }
            s.push_str(&format!("; {} ok, {} quiet, {} unknown", c("ok"), c("quiet"), c("unknown")));
            if a.probe {
                s.push_str(&format!("; {} of {} network printers asked", n_asked, network_total));
                if n_no_address > 0 {
                    s.push_str(&format!(", {n_no_address} with no address"));
                }
                if n_not > 0 {
                    s.push_str(&format!(", {n_not} not asked (a special or broadcast address)"));
                }
            } else {
                s.push_str("; no printer asked (--no-probe)");
            }
        }
        "no_spooler" => s.push_str("The Print Spooler did not list the printers (it is not running)"),
        _ => s.push_str("Windows did not list the printers"),
    }
    s.push_str(&format!(". The Print Spooler is {}.", match spooler_word(&snap.spooler) {
        "not_answering" => "not answering",
        w => w,
    }));
    if data_off {
        s.push_str(" VibePrint's data folder is on another computer, so the window's journal of fixes was not read.");
    }
    if linked {
        s.push_str(" VibePrint's data folder leads elsewhere through a link, so the window's journal of fixes was not read.");
    }
    let (kept, total, more) = core::cap_list(shown, a.limit);
    let result = J::result(
        s,
        vec![
            ("spooler", obj! { "state" => spooler_word(&snap.spooler) }),
            ("list_state", J::from(list_state)),
            ("printers", J::Arr(kept)),
            ("printers_total", J::from(total)),
            ("more", J::from(more)),
            ("probed", obj! { "asked" => n_asked, "no_address" => n_no_address, "not_asked" => n_not, "cut_off" => n_cut }),
            ("journal_state", J::from(journal_state)),
            ("took_ms", J::from(t0.elapsed().as_millis() as u64)),
            ("withheld", status_withheld(a.private)),
        ],
    );
    if cut {
        return Outcome { result: Some(result), error: Some(Failure::new("partial", "The checkup ran out of its time before every network printer was asked; the result says which were.").with_state("deadline")) };
    }
    Outcome::ok(result)
}

// ---------- probe ----------

fn probe_withheld(private: bool) -> J {
    core::withheld(private, &["mac", "serial", "uuid", "names_mac"])
}

fn probe_cmd(address: IpAddr, given: &str, private: bool, svc: &Services) -> Outcome<J> {
    let t0 = Instant::now();
    let adapters = svc.pc.adapters().ok();
    let network = match judge(address, adapters.as_deref(), true) {
        Ok(n) => n,
        Err(why) => return Outcome::fail(not_asked_failure(why, given)),
    };
    let ip = canonical(address);
    // The network lock and this address's floor, recorded before anything is sent.
    let _lock = match take_floor(svc, &format!("probe:{ip}"), FLOOR_PROBE_MS) {
        Ok(l) => l,
        Err(f) => return Outcome::fail(f),
    };
    let net = svc.pc.net();
    let (tx, rx) = channel();
    // SNMP with the community `public` only: an address from the caller never gets a port's own.
    let _ = std::thread::Builder::new().stack_size(512 * 1024).spawn(move || {
        let _ = tx.send(crate::probe::ask(net, ip, crate::ipp::DEFAULT_PATH, crate::snmp::COMMUNITY));
    });
    let show = Show { private };
    match rx.recv_timeout(Duration::from_millis(svc.limits.probe_ms)) {
        Ok(a) => {
            let mut keys = Keys::default();
            let mut rest: Vec<(String, J)> = vec![("address".into(), J::from(show.ip(ip))), ("network".into(), J::from(network))];
            rest.extend(answers_pairs(&a, show, &mut keys, None));
            // The driver the window's Add by IP preselects for the model the device names
            // (`drivers::pick` over the installed list), as drivers lists it.
            let pick = a.model().and_then(|m| {
                let installed = svc.pc.drivers().unwrap_or_default();
                crate::drivers::pick(&m, &installed).and_then(|i| installed.get(i).map(|d| said(d, DRIVER_CAP)))
            });
            rest.push(("driver_pick".into(), J::from(pick)));
            rest.push(("took_ms".into(), J::from(t0.elapsed().as_millis() as u64)));
            rest.push(("withheld".into(), probe_withheld(private)));
            let open: Vec<String> = a.ports.iter().filter(|p| p.1 == PortState::Open).map(|p| p.0.to_string()).collect();
            let summary = if a.answers() {
                format!(
                    "It answers as a printer: {}{}{}.",
                    if open.is_empty() { "no printer port open".to_string() } else { format!("port {} open", open.join(", ")) },
                    if matches!(a.ipp, Some(crate::ipp::Outcome::Answered(_))) { ", IPP answered" } else { "" },
                    if a.snmp.answered() { ", SNMP answered" } else { "" }
                )
            } else if a.anything() {
                "Something answers there, but not as a printer (no 9100, 631, 515, IPP or SNMP).".to_string()
            } else {
                "Nothing answered there.".to_string()
            };
            let mut v = vec![("summary".to_string(), J::Str(summary))];
            v.extend(rest);
            Outcome::ok(J::Obj(v))
        }
        Err(_) => {
            let r = J::result("The device did not finish answering in time; nothing more is known.", vec![("address", J::from(show.ip(ip))), ("network", J::from(network)), ("took_ms", J::from(t0.elapsed().as_millis() as u64)), ("withheld", probe_withheld(private))]);
            Outcome { result: Some(r), error: Some(Failure::new("partial", "The device did not finish answering within the probe's time.").with_state("deadline")) }
        }
    }
}

// ---------- drivers ----------

/// The installed printer drivers, as the window's Add by IP dialog lists them
/// (`drivers::sys::installed`): names cleaned of invisible characters and cut, in Windows' order.
fn drivers_cmd(limit: usize, svc: &Services) -> Outcome<J> {
    let listed = match svc.pc.drivers() {
        Ok(v) => v,
        Err(e) => return Outcome::fail(Failure::new("io", "Windows did not list the printer drivers (it lists none while the Print Spooler is not running).").with_state("drivers_unread").with_detail(said(&std::io::Error::from_raw_os_error(e as i32).to_string(), 600))),
    };
    let all: Vec<J> = listed.iter().map(|d| J::Str(said(d, DRIVER_CAP))).collect();
    let n = all.len();
    let (kept, total, more) = core::cap_list(all, limit);
    let summary = if n == 0 { "Windows lists no printer driver.".to_string() } else { format!("{} installed.", crate::text::count(n, "printer driver", "printer drivers")) };
    Outcome::ok(J::result(summary, vec![("drivers", J::Arr(kept)), ("drivers_total", J::from(total)), ("more", J::from(more))]))
}

/// The installed driver a `--driver` names: exactly as Windows has it, or as drivers shows it
/// (cleaned and cut) when that picks one name only. None: no such driver.
fn driver_named(given: &str, installed: &[String]) -> Option<String> {
    if let Some(d) = installed.iter().find(|d| d.as_str() == given) {
        return Some(d.clone());
    }
    let shown: Vec<&String> = installed.iter().filter(|d| said(d, DRIVER_CAP) == given).collect();
    match shown.as_slice() {
        [one] => Some((*one).clone()),
        _ => None,
    }
}

// ---------- find ----------

fn find_withheld(private: bool) -> J {
    core::withheld(private, &["mac", "uuid", "ipv6", "web_path", "names_mac"])
}

/// Why an adapter is left out of `find`, or None for one it searches.
fn find_skip(a: &Adapter) -> Option<&'static str> {
    if !a.own() {
        return Some(not_own_kind(a.kind()));
    }
    if a.link_local() {
        return Some("link_local");
    }
    outside_range(a.addr)
}

fn service_word(s: &str) -> &'static str {
    match s {
        "_ipp._tcp" => "ipp",
        "_ipps._tcp" => "ipps",
        "_printer._tcp" => "lpr",
        "_pdl-datastream._tcp" => "raw",
        _ => "other",
    }
}

/// A printer's web page as given: whole with `--private`, else its scheme and host only (F10:
/// a URL's path is beside the point). Only an address `host::safe_web_url` takes.
fn web(url: &str, private: bool) -> Option<String> {
    let u = crate::host::safe_web_url(url)?;
    if private {
        return Some(u);
    }
    let i = u.find("://")?;
    let host = u[i + 3..].split(['/', '?', '#']).next().unwrap_or("");
    Some(format!("{}://{host}", &u[..i]))
}

fn find_cmd(private: bool, p: &core::Parsed, svc: &Services) -> Outcome<J> {
    let t0 = Instant::now();
    let all = match svc.pc.adapters() {
        Ok(a) => a,
        Err(e) => return Outcome::fail(Failure::new("io", "Windows did not list the network adapters.").with_state("adapters_unread").with_detail(said(&e, 600))),
    };
    let show = Show { private };
    let mut searched: Vec<J> = Vec::new();
    let mut own: Vec<Adapter> = Vec::new();
    for a in &all {
        let skip = find_skip(a);
        let swept = if skip.is_none() { crate::net::sweep_net(a).map(|(n, _)| n.to_string()) } else { None };
        searched.push(obj! {
            "adapter" => said(&a.name, NAME_CAP),
            "kind" => a.kind(),
            "address" => a.addr.to_string(),
            "subnet" => a.net().to_string(),
            "swept" => swept,
            "mdns" => skip.is_none(),
            "skipped" => skip,
        });
        if skip.is_none() && !own.iter().any(|o| o.net() == a.net() && o.addr == a.addr) {
            own.push(a.clone());
        }
    }
    // The installed printers to match against, read as status --no-probe reads them.
    let snap = svc.pc.read();
    let (_, journal) = read_journal(svc);
    let none: Probes = HashMap::new();
    let rows = checkup::rows(&snap, &none, &HashMap::new(), &journal, svc.now() / 1000);
    let installed = checkup::installed(&rows, &none, &journal, Some(&snap));
    // The network lock and the floor, recorded before anything is sent (a search of no network
    // sends nothing and is not held back).
    let mut _lock: Option<NetLock> = None;
    if !own.is_empty() {
        match take_floor(svc, "find", FLOOR_FIND_MS) {
            Ok(l) => _lock = Some(l),
            Err(f) => return Outcome::fail(f),
        }
    }
    // The whole command within `find_ms`: the search is stopped a grace before the end (a quarter,
    // at most 15 s), so its questions in flight can end by themselves and the answer still comes
    // in time.
    let end = t0 + Duration::from_millis(svc.limits.find_ms);
    let grace = Duration::from_millis((svc.limits.find_ms / 4).min(15_000));
    let (results, finished) = if own.is_empty() {
        (crate::find::Results::default(), true)
    } else {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = channel();
        let (net, stop2, ads) = (svc.pc.net(), stop.clone(), own.clone());
        let _ = std::thread::Builder::new().stack_size(1024 * 1024).spawn(move || {
            let _ = tx.send(crate::find::run(net.as_ref(), &ads, &stop2));
        });
        match rx.recv_timeout((end - grace).saturating_duration_since(Instant::now())) {
            Ok(r) => (r, true),
            Err(_) => {
                // Its own time is up: stop it and take what it found (its questions in flight end
                // by themselves, each bounded).
                stop.store(true, Ordering::SeqCst);
                match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
                    Ok(mut r) => {
                        r.stopped = true;
                        (r, false)
                    }
                    Err(_) => (crate::find::Results { stopped: true, ..crate::find::Results::default() }, false),
                }
            }
        }
    };
    let mut found: Vec<Found> = results.found.clone();
    // What can be acted on first: a printer that moved, then a maybe, then devices not installed,
    // then the installed ones where they are (the window's order).
    let rank = |f: &Found| match crate::find::match_found(f, &installed) {
        Match::Moved(_) => 0,
        Match::Maybe(_) => 1,
        Match::None | Match::NotIt(_) => 2,
        Match::Same(_) => 3,
    };
    found.sort_by_key(|f| (rank(f), f.ip.map(u32::from).unwrap_or(u32::MAX)));
    let mut keys = Keys::default();
    let mut counts = [0u64; 5];
    let rows_j: Vec<J> = found
        .iter()
        .map(|f| {
            let m = crate::find::match_found(f, &installed);
            let (word, k) = match m {
                Match::Same(_) => ("same", 0),
                Match::NotIt(_) => ("not_it", 1),
                Match::Moved(_) => ("moved", 2),
                Match::Maybe(_) => ("maybe", 3),
                Match::None => ("none", 4),
            };
            counts[k] += 1;
            let (printer, printer_lossy) = match m.printer().and_then(|i| installed.get(i)) {
                Some(i) => {
                    let (s, lossy) = core::lossy(&i.name);
                    (Some(s), lossy)
                }
                None => (None, false),
            };
            let mut services: Vec<&str> = f.services.iter().map(|s| service_word(s)).collect();
            services.dedup();
            let mut o = obj! {
                "ip" => f.ip.map(|i| i.to_string()),
                "v6_count" => f.v6.len(),
                "name" => show.text_opt(&f.name, NAME_CAP, f.mac.as_ref()),
                "model" => f.model.as_deref().map(|m| show.written(m, NAME_CAP, f.mac.as_ref())),
                "mac" => f.mac.map(|m| show.mac(&m)),
                "mac_key" => f.mac.and_then(|m| keys.key(&m)),
                "maker" => f.mac.and_then(|m| show.maker(&m)),
                "services" => J::Arr(services.into_iter().map(J::from).collect()),
                "ports" => J::Arr(f.ports.iter().map(|p| J::from(u32::from(*p))).collect()),
                "web" => f.adminurl.as_deref().and_then(|u| web_shown(u, show, f.mac.as_ref())),
                "match" => word,
                "printer" => printer,
            };
            if printer_lossy {
                o.set("printer_lossy", true);
            }
            if private {
                o.set("v6", J::Arr(f.v6.iter().take(ADDRESSES_LISTED).map(|v| J::from(v.to_string())).collect()));
                o.set("uuid", f.uuid.as_deref().map(|u| said(u, NAME_CAP)));
            }
            o
        })
        .collect();
    let n = rows_j.len();
    let mut s = String::new();
    if !finished {
        s.push_str("The search ran out of its time and was stopped: what it found so far follows. ");
    }
    if own.is_empty() {
        s.push_str("No network to search: none of this PC's adapters is on its own network (Ethernet or Wi-Fi, no VPN, virtual switch or tether), so nothing was sent.");
    } else if !matches!(snap.list, List::Printers(_)) {
        s.push_str(&format!(
            "{} found on {}. The printers installed here could not be read, so whether any of these is installed is not known.",
            crate::text::count(n, "device", "devices"),
            crate::text::count(own.len(), "own network", "own networks")
        ));
    } else {
        s.push_str(&format!(
            "{} found on {}: {} moved, {} maybe, {} installed here, {} not installed, {} a different device.",
            crate::text::count(n, "device", "devices"),
            crate::text::count(own.len(), "own network", "own networks"),
            counts[2],
            counts[3],
            counts[0],
            counts[4],
            counts[1]
        ));
    }
    let mut result = J::result(s, vec![("searched", J::Arr(searched)), ("list_state", J::from(list_state(&snap.list)))]);
    core::put_list(&mut result, p, "found", rows_j);
    result.set("stopped", results.stopped || !finished);
    result.set("took_ms", t0.elapsed().as_millis() as u64);
    result.set("withheld", find_withheld(private));
    if !finished || results.stopped {
        return Outcome { result: Some(result), error: Some(Failure::new("partial", "The search ran out of its time and was stopped before it finished; the result holds what it found.").with_state("deadline")) };
    }
    Outcome::ok(result)
}

// ---------- history ----------

/// The keys of a journal entry's `old` and `new` always given, and those given only with
/// `--private` (a device's identity). Every other key (an SNMP community above all) never.
const ENTRY_KEYS: &[&str] = &["port", "address", "protocol", "snmp", "name", "driver", "count", "planned", "deleted", "removed", "left", "offline", "job"];
const ENTRY_PRIVATE: &[&str] = &["mac", "model", "serial", "uuid"];

fn values_json(m: &std::collections::BTreeMap<String, String>, private: bool) -> J {
    let show = Show { private };
    let mut v: Vec<(String, J)> = Vec::new();
    for (k, x) in m {
        // A jobs-delete `count` is the window's sentence's words: digits are a count; "up to K"
        // (pending, or settled unknown) is only a bound, given as count_up_to; anything else is
        // left out.
        if k == "count" && !(x.is_empty() || x.bytes().all(|b| b.is_ascii_digit())) {
            if let Some(n) = x.strip_prefix("up to ").filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
                v.push(("count_up_to".into(), J::Str(n.to_string())));
            }
            continue;
        }
        if ENTRY_KEYS.contains(&k.as_str()) {
            v.push((k.clone(), J::Str(said(x, NAME_CAP))));
        } else if private && ENTRY_PRIVATE.contains(&k.as_str()) {
            let value = if k == "mac" { crate::net::parse_mac(x).map_or_else(|| said(x, NAME_CAP), |m| show.mac(&m)) } else { said(x, NAME_CAP) };
            v.push((k.clone(), J::Str(value)));
        }
    }
    J::Obj(v)
}

fn history_cmd(private: bool, limit: usize, svc: &Services) -> Result<J, Failure> {
    let (state, mut entries) = read_journal(svc);
    entries.sort_by_key(|e| std::cmp::Reverse(e.id));
    let undone: HashSet<u64> = entries.iter().filter(|e| e.state == "done").filter_map(|e| e.undoes).collect();
    let has_undo = |e: &Entry| e.state == "done" && matches!(e.fix.as_str(), "port-to-tcp" | "port-address" | "port-snmp-off" | "port-snmp-on" | "printer-add") && !undone.contains(&e.id);
    // Whether undo would take an entry now: the window's own check (`journal::undo`) against one
    // read of the spooler, made only when some entry has an Undo at all.
    let snap = entries.iter().any(has_undo).then(|| svc.pc.read()).filter(spooler_up);
    let mut interrupted_total = 0usize;
    let rows: Vec<J> = entries
        .iter()
        .map(|e| {
            let fix = HISTORY_FIXES.iter().find(|f| **f == e.fix && **f != "other").copied().unwrap_or("other");
            let st = ENTRY_STATES.iter().find(|s| **s == e.state && **s != "other").copied().unwrap_or("other");
            let has = has_undo(e);
            // The window's check, and the elevated-shell rule's: a record of the fix in the
            // administrator-only store, binding the entry as the journal has it.
            let check = snap.as_ref().filter(|_| has).map(|s| {
                undo_check(e, &entries, s).and_then(|u| if record_binds(svc, &fix_record(e.id), entry_digest(e).as_deref()) { Ok(u) } else { Err("VibePrint-cli.exe holds no administrator-side record of this fix (the window's own fixes are undone in the window)".to_string()) })
            });
            // Pending, and the program that wrote it is gone (or it names none): cut short.
            let interrupted = st == "pending" && e.owner.as_ref().is_none_or(|o| o.gone());
            interrupted_total += usize::from(interrupted);
            obj! {
                "id" => e.id,
                "at" => svc.iso(e.at),
                "fix" => fix,
                "printer" => said_opt(&e.printer, NAME_CAP),
                "state" => st,
                "interrupted" => interrupted,
                "undoes" => e.undoes,
                "has_undo" => has,
                "can_undo" => check.as_ref().is_some_and(Result::is_ok),
                "undo_blocked" => check.and_then(Result::err).map(|w| said(&w, DESCR_CAP)),
                "old" => values_json(&e.old, private),
                "new" => values_json(&e.new, private),
            }
        })
        .collect();
    let n = rows.len();
    let summary = match state {
        "read" if n == 0 => "The journal holds no fix made on this PC.".to_string(),
        "read" => format!(
            "{} made on this PC; {} still pending ({} cut short), {} done.",
            crate::text::count(n, "fix", "fixes"),
            entries.iter().filter(|e| e.state == "pending").count(),
            interrupted_total,
            entries.iter().filter(|e| e.state == "done").count()
        ),
        "missing" => "There is no journal yet: VibePrint's window has made no fix here.".to_string(),
        "damaged" => "The journal is damaged: it was left as it is, and no entry is listed.".to_string(),
        "too_big" => "The journal is too big to be one VibePrint wrote: it was left as it is, and no entry is listed.".to_string(),
        _ => "The journal could not be read: it was left as it is, and no entry is listed.".to_string(),
    };
    let (kept, total, more) = core::cap_list(rows, limit);
    Ok(J::result(
        summary,
        vec![
            ("journal_state", J::from(state)),
            ("entries", J::Arr(kept)),
            ("entries_total", J::from(total)),
            ("interrupted_total", J::from(interrupted_total)),
            ("more", J::from(more)),
            ("withheld", core::withheld(private, &["mac", "model", "serial", "uuid"])),
        ],
    ))
}

// ---------- the writers: what they share ----------

/// Windows' ERROR_INVALID_PARAMETER: what `SetJob` answers for a job that is not there.
const ERROR_INVALID_PARAMETER: u32 = 87;
/// The document name the window's test page goes by (`testpage::print_job`).
const PAGE_DOCUMENT: &str = "VibePrint test page";

/// FNV-1a (64 bits) of UTF-16 units, as 16 hex digits: what a plan binds a job's document name by
/// (the name itself stays out of the plan file), and the test page's pacing key for a printer.
fn fnv(units: &[u16]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for u in units {
        for b in u.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("{h:016x}")
}

fn units_of(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// This process's id (a plan id's last part).
fn this_pid() -> u32 {
    // SAFETY: no arguments; it cannot fail.
    unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() }
}

/// The spooler is up, as the window's fixes judge it: running, or its state unknown while the
/// printers were listed.
fn spooler_up(snap: &Snapshot) -> bool {
    snap.spooler.running() || (matches!(snap.spooler, Spooler::Unknown(_)) && matches!(snap.list, List::Printers(_)))
}

/// A connection to another PC's printer, by its attributes or by its name (`\\server\printer`).
fn is_connection(p: &Printer) -> bool {
    p.connection || p.name.starts_with(&[u16::from(b'\\'), u16::from(b'\\')])
}

/// One printer picked by name from Windows' fresh list (`pick_printers`' rule: exactly, else the
/// one name differing only in case; two such is `ambiguous`).
fn pick_one(snap: &Snapshot, name: &[u16]) -> Result<Printer, Failure> {
    let picked = pick_printers(snap, &[name.to_vec()])?.unwrap_or_default();
    match &snap.list {
        List::Printers(v) => v.iter().find(|p| picked.contains(&p.name)).cloned(),
        _ => None,
    }
    .ok_or_else(|| Failure::new("not_found", "Windows lists no printer of that name.").with_state("no_such_printer"))
}

/// A printer's name as the writers' documents give it: `printer`, and `printer_lossy` beside it
/// when it is not valid Unicode.
fn printer_pairs(units: &[u16]) -> Vec<(String, J)> {
    let (s, lossy) = core::lossy(units);
    let mut v = vec![("printer".to_string(), J::Str(s))];
    if lossy {
        v.push(("printer_lossy".to_string(), J::Bool(true)));
    }
    v
}

/// A printer's name in a summary: cleaned and cut, in quotes.
fn quoted(units: &[u16]) -> String {
    format!("'{}'", crate::text::clean_wide(units, 60))
}

fn map_of(pairs: &[(&str, String)]) -> std::collections::BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

/// Windows' error code in words.
fn code_words(code: u32) -> String {
    core::os_words(&std::io::Error::from_raw_os_error(code as i32))
}

/// 16 bytes for a request's nonce (the helper's answer must carry it back): this process, the
/// clock and a counter, through FNV. The answer comes from this process or its own copy, through
/// a folder held as itself, so it needs to be unique, not secret.
fn nonce16(svc: &Services) -> [u8; 16] {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let a = fnv(&units_of(&format!("{}-{}-{n}-a", this_pid(), svc.now())));
    let b = fnv(&units_of(&format!("{}-{}-{n}-b", this_pid(), svc.now())));
    let mut out = [0u8; 16];
    for (k, pair) in format!("{a}{b}").as_bytes().chunks(2).take(16).enumerate() {
        out[k] = u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16).unwrap_or(0);
    }
    out
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Lower-case hex back to bytes (at most `max` bytes); None for anything else.
fn from_hex(s: &str, max: usize) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.len() / 2 > max || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

// ---------- the writers: the journal ----------

fn journal_path(svc: &Services) -> PathBuf {
    svc.paths.local_data.join("journal.json")
}

/// A pending entry that could not be written: nothing was changed.
fn journal_failure(r: crate::store_lock::Refused<()>) -> Failure {
    use crate::store_lock::Refused as R;
    match r {
        R::Busy => Failure::new("busy", "The journal of fixes is being written by another VibePrint program right now, so nothing was changed.").with_state("journal_busy"),
        R::Damaged => Failure::refused("The journal of fixes is damaged (VibePrint's window keeps it aside on its next fix), so nothing was changed.", "journal_damaged"),
        r => Failure::new("io", "The journal of fixes could not be written, so nothing was changed.").with_state("journal_unavailable").with_detail(r.word()),
    }
}

/// The journal as a writer needs it before a change: this PC's entries, or the refusal (a
/// damaged or unreadable journal refuses the change; a missing one is empty).
fn journal_for_change(svc: &Services) -> Result<Vec<Entry>, Failure> {
    let (state, entries) = read_journal(svc);
    match state {
        "read" | "missing" => Ok(entries),
        "damaged" | "too_big" => Err(journal_failure(crate::store_lock::Refused::Damaged)),
        s => Err(Failure::new("io", "The journal of fixes could not be read, so nothing was changed.").with_state("journal_unavailable").with_detail(s)),
    }
}

/// The pending entry `e` written to the window's journal before its change (one `update_locked`
/// under the journal's lock shared with the window), its id chosen there from the file as it is
/// then: the id, or the refusal (and then nothing may be changed).
fn journal_pending(svc: &Services, e: Entry) -> Result<u64, Failure> {
    svc.make_data_root()?;
    let now_ms = svc.now().max(0) as u64;
    let machine = svc.machine.clone();
    crate::store_lock::update_locked::<Journal, u64, ()>(&journal_path(svc), crate::store_lock::COMPANION_WAIT, JOURNAL_CAP, |j| Ok(j.add(&machine, e, now_ms))).map_err(journal_failure)
}

/// The outcome written over the pending entry (the same id; no owner once it has an outcome).
/// False when it could not be written: the entry stays pending, with this process as its owner,
/// and the next writer settles it by what Windows shows then.
fn journal_outcome(svc: &Services, e: Entry) -> bool {
    let machine = svc.machine.clone();
    crate::store_lock::update_locked::<Journal, (), ()>(&journal_path(svc), crate::store_lock::COMPANION_WAIT, JOURNAL_CAP, |j| {
        j.put(&machine, Entry { owner: None, ..e });
        Ok(())
    })
    .is_ok()
}

/// The pending entries the command line settles: its own unelevated kinds, and the window's
/// administrator fixes (which the command line now makes too).
const SETTLED_FIXES: &[&str] = &["printer-online", "jobs-delete", "test-page", "queue-clear", "spooler-restart", "port-to-tcp", "port-set", "port-address", "port-snmp-off", "port-snmp-on", "printer-add", "printer-delete"];

/// This PC's pending entries of `SETTLED_FIXES` whose writer is gone (a command killed between
/// its pending entry and its outcome), settled by what `snap` shows now, in one
/// `update_locked`, and only while the journal read there still holds each pending with its
/// writer gone (`Journal::settle_orphan`). An administrator fix is not settled while a background
/// copy runs (it may be that fix's step, still at work). Best effort: a journal that cannot be read
/// or written now is left for the next writer. The ids settled.
fn settle_interrupted(svc: &Services, snap: &Snapshot) -> Vec<u64> {
    let (state, entries) = read_journal(svc);
    if state != "read" {
        return Vec::new();
    }
    let copies = !cli_runs::live_ids(&svc.runs_config()).is_empty();
    let unelevated = |f: &str| matches!(f, "printer-online" | "jobs-delete" | "test-page");
    let orphans: Vec<&Entry> = entries.iter().filter(|e| e.state == "pending" && SETTLED_FIXES.contains(&e.fix.as_str()) && (unelevated(&e.fix) || !copies) && e.owner.as_ref().is_none_or(|o| o.gone())).collect();
    if orphans.is_empty() {
        return Vec::new();
    }
    let me = svc.pc.me();
    let settled: Vec<Entry> = orphans.into_iter().map(|e| settle_one(e, snap, &me)).collect();
    if svc.make_data_root().is_err() {
        return Vec::new();
    }
    let machine = svc.machine.clone();
    crate::store_lock::update_locked::<Journal, Vec<u64>, ()>(&journal_path(svc), crate::store_lock::COMPANION_WAIT, JOURNAL_CAP, |j| {
        Ok(settled
            .into_iter()
            .filter_map(|s| {
                let id = s.id;
                j.settle_orphan(&machine, s, &|o: &crate::journal::Owner| o.gone()).then_some(id)
            })
            .collect())
    })
    .unwrap_or_default()
}

/// One interrupted entry, settled honestly by what Windows shows now: use-online done when the
/// printer is no longer set to use offline, failed when it still is; jobs-delete failed when every
/// planned job is still in the queue, else unknown (a job gone may have printed), its
/// planned count taken out of `new` so the window's History never says it deleted them; a test
/// page done when the page is in the queue; a spooler restart done when the spooler runs; a port
/// fix or added printer done when Windows shows exactly what it set (`admin_fix_stands`), so its
/// Undo is not lost; any other administrator fix unknown (whether its step went through cannot
/// be told from one read);
/// anything Windows cannot tell now unknown. An entry with no owner (one the window wrote, or an
/// older build) is settled unknown with neutral words: the window itself would not say more.
fn settle_one(e: &Entry, snap: &Snapshot, me: &Me) -> Entry {
    let printer = match &snap.list {
        List::Printers(v) if spooler_up(snap) => v.iter().find(|p| p.name_string() == e.printer),
        _ => None,
    };
    let queue = printer.and_then(|p| snap.queues.get(&p.name)).and_then(|q| q.as_ref().ok());
    let mut new = e.new.clone();
    // jobs-delete: `count` holds the words the window's History drops into its sentence
    // (`journal::words`: "Deleted {count} of your own jobs", whatever the state), so a settle
    // writes "0" (none went) or "up to K" (K planned jobs left the queue: deleted or printed),
    // never a bare number it cannot know; the plain planned number is in `planned`.
    let planned: Vec<u32> = e.old.get("jobs").map(|s| s.split(',').filter_map(|x| x.parse().ok()).collect()).unwrap_or_default();
    if e.fix == "jobs-delete" {
        let gone = queue.map_or(planned.len(), |q| planned.iter().filter(|id| !q.iter().any(|j| j.id == **id)).count());
        new.insert("count".into(), if gone == 0 { "0".into() } else { format!("up to {gone}") });
        new.insert("planned".into(), planned.len().to_string());
    }
    let stands = admin_fix_stands(e, snap, printer);
    let (state, words) = match e.fix.as_str() {
        _ if e.owner.is_none() => ("unknown", "it is not known whether this finished.".to_string()),
        "printer-online" => match printer {
            Some(p) if p.work_offline() => ("failed", "Windows still has it set to use offline, so it was not done.".to_string()),
            Some(_) => ("done", "it is no longer set to use offline.".to_string()),
            None => ("unknown", "the printer could not be found in Windows' list, so what happened is not known.".to_string()),
        },
        "jobs-delete" => {
            match queue {
                Some(q) => {
                    let left = planned.iter().filter(|id| q.iter().any(|j| j.id == **id)).count();
                    if left == planned.len() && left > 0 {
                        ("failed", format!("all {left} planned jobs are still in the queue, so none was deleted."))
                    } else {
                        ("unknown", format!("{} of the {} planned jobs are no longer in the queue; whether they were deleted or printed is not known.", planned.len() - left, planned.len()))
                    }
                }
                None => ("unknown", "the queue could not be read, so what happened is not known.".to_string()),
            }
        }
        "test-page" => match queue {
            Some(q) if q.iter().any(|j| j.document == PAGE_DOCUMENT && !me.user.is_empty() && j.owner.eq_ignore_ascii_case(&me.user) && j.submitted >= e.at - 5) => ("done", "the page is in the printer's queue.".to_string()),
            _ => ("unknown", "whether the page reached the spooler is not known.".to_string()),
        },
        "spooler-restart" if snap.spooler.running() => ("done", "the Print Spooler is running.".to_string()),
        _ if stands.is_some() => {
            // The port it made, as its outcome would have recorded it (Undo works from it).
            if let Some(Some(p)) = stands {
                new.insert("port".into(), p);
            }
            ("done", "Windows has what it set.".to_string())
        }
        _ => ("unknown", "whether its step went through is not known; look at the printer again.".to_string()),
    };
    Entry { state: state.into(), note: crate::text::clean_max(&format!("{}{words}", crate::journal::SETTLED_NOTE), 300), new, owner: None, ..e.clone() }
}

/// An interrupted port fix or added printer whose result Windows shows now exactly as the fix set
/// it (so it was done, and Undo may work from it): `Some(port)`, with the port to record where the
/// outcome would have recorded the port the step made, else `None`. An undo is never judged here
/// (the entry it undid would have to be marked too).
fn admin_fix_stands(e: &Entry, snap: &Snapshot, printer: Option<&Printer>) -> Option<Option<String>> {
    if e.undoes.is_some() || !spooler_up(snap) {
        return None;
    }
    let new = |k: &str| e.new.get(k).map(String::as_str).unwrap_or("");
    let tcp = |port: &str| snap.ports.iter().find(|p| !port.is_empty() && p.name.eq_ignore_ascii_case(port)).and_then(|p| p.tcp.as_ref());
    let at_new = |port: &str| !new("address").is_empty() && tcp(port).is_some_and(|t| t.target() == new("address"));
    match e.fix.as_str() {
        // The printer moved off its old port to a TCP/IP port at the address set.
        "port-to-tcp" => printer.map(|p| p.first_port()).filter(|p| !p.eq_ignore_ascii_case(e.old.get("port").map_or("", String::as_str)) && at_new(p)).map(|p| Some(p.to_string())),
        "port-address" => at_new(new("port")).then_some(None),
        "port-snmp-off" => tcp(new("port")).is_some_and(|t| !t.snmp).then_some(None),
        // The printer of that name (the plan refused one already there) on a port at the address.
        "printer-add" => printer.map(|p| p.first_port()).filter(|p| at_new(p)).map(|p| Some(p.to_string())),
        _ => None,
    }
}

/// Where the window's own run (`fixes::run`) writes its journal entries when the command line runs
/// it: the window's journal under the lock shared with the window (`store_lock::update_locked`),
/// never through a store. The pending entry is on disk before the step (one `update_locked`), or
/// the step is not taken; its id is chosen there from the file as it is then. A plan's id and
/// digest go into the entry's `old` (`plan`, `plan_digest`), so the plan counts as applied
/// whatever happens after.
struct CliSink<'a> {
    svc: &'a Services,
    plan: Option<(String, String)>,
    /// The pending entry's id, once written.
    entry: std::sync::Mutex<Option<u64>>,
    /// That entry's last state as written (its outcome).
    state: std::sync::Mutex<Option<String>>,
    /// That entry as this sink last wrote it (what the fix's record binds, never a
    /// read of the journal after).
    outcome: std::sync::Mutex<Option<Entry>>,
    /// Why the pending entry was not written.
    refused: std::sync::Mutex<Option<crate::store_lock::Refused<()>>>,
    /// Every outcome write went through.
    written: AtomicBool,
}

impl<'a> CliSink<'a> {
    fn new(svc: &'a Services, plan: Option<(String, String)>) -> CliSink<'a> {
        CliSink { svc, plan, entry: std::sync::Mutex::new(None), state: std::sync::Mutex::new(None), outcome: std::sync::Mutex::new(None), refused: std::sync::Mutex::new(None), written: AtomicBool::new(true) }
    }

    fn mark(&self, e: &mut Entry) {
        if let Some((id, digest)) = &self.plan {
            e.old.insert("plan".into(), id.clone());
            e.old.insert("plan_digest".into(), digest.clone());
        }
    }
}

fn lock_of<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl crate::fixes::Sink for CliSink<'_> {
    fn first(&self, machine: &str, mut e: Entry, id_floor: u64) -> Result<u64, String> {
        self.mark(&mut e);
        let machine = machine.to_string();
        match crate::store_lock::update_locked::<Journal, u64, ()>(&journal_path(self.svc), crate::store_lock::COMPANION_WAIT, JOURNAL_CAP, |j| Ok(j.add(&machine, e, id_floor))) {
            Ok(id) => {
                *lock_of(&self.entry) = Some(id);
                Ok(id)
            }
            Err(r) => {
                let words = r.word().to_string();
                *lock_of(&self.refused) = Some(r);
                Err(words)
            }
        }
    }

    fn put(&self, machine: &str, mut e: Entry) {
        if *lock_of(&self.entry) == Some(e.id) {
            self.mark(&mut e);
            *lock_of(&self.state) = Some(e.state.clone());
            *lock_of(&self.outcome) = Some(Entry { owner: None, ..e.clone() });
        }
        let machine = machine.to_string();
        let ok = crate::store_lock::update_locked::<Journal, (), ()>(&journal_path(self.svc), crate::store_lock::COMPANION_WAIT, JOURNAL_CAP, |j| {
            j.put(&machine, e);
            Ok(())
        })
        .is_ok();
        if !ok {
            self.written.store(false, Ordering::SeqCst);
        }
    }

    fn take_garbled(&self) -> bool {
        false
    }

    fn load(&self) -> Journal {
        Journal::default()
    }
}

// ---------- the writers: the window's own run, with the helper's jobs in this process ----------

/// The window's `System` as the command line has it, over `Pc`: reads, the two unelevated calls
/// and the test page are `Pc`'s; an administrator step (`job`) is the helper's own job function
/// in this process (`in_process`), or for the two jobs that stop the Print Spooler in the
/// background copy (`background`), and only when this process's token is elevated. Never the
/// helper's exe, never a prompt.
struct Cli<'a> {
    svc: &'a Services,
    /// The background copy's run id, when a step went there.
    background: std::sync::Mutex<Option<String>>,
}

impl crate::controller::System for Cli<'_> {
    fn read(&self) -> Snapshot {
        self.svc.pc.read()
    }
    fn net(&self) -> Arc<dyn Net> {
        self.svc.pc.net()
    }
    fn delete_job(&self, printer: &[u16], id: u32) -> Result<(), u32> {
        self.svc.pc.delete_job(printer, id)
    }
    fn set_online(&self, printer: &[u16]) -> Result<(), u32> {
        self.svc.pc.set_online(printer)
    }
    fn job(&self, job: Job, p: &Params, _hwnd: isize, _stop: &AtomicBool) -> crate::helper::Outcome {
        if !self.svc.admin() {
            return crate::helper::Outcome::Failed("administrator rights are needed, and this shell is not elevated".into());
        }
        if spooler_job(job) { self.background(job, p) } else { in_process(self.svc, job, p) }
    }
    fn test_page(&self, printer: &[u16], lines: &[String]) -> Result<(), String> {
        self.svc.pc.test_page(printer, lines).map(|_| ())
    }
    fn drivers(&self) -> Vec<String> {
        self.svc.pc.drivers().unwrap_or_default()
    }
    fn computer_name(&self) -> String {
        self.svc.pc.me().computer
    }
}

/// The helper's answer, decoded as the window decodes its pipe (`helper::Decoder`, strict, then
/// `helper::Collect`, the Hello's pid held to `pid`); anything not in shape fails.
fn decode_answer(nonce: [u8; 16], pid: u32, bytes: &[u8]) -> crate::helper::Outcome {
    let mut c = crate::helper::Collect::new(pid);
    match crate::helper::Decoder::new(nonce).push(bytes) {
        Ok(msgs) => {
            for m in msgs {
                if !c.take(m) {
                    return c.outcome.take().unwrap_or(crate::helper::Outcome::Gone);
                }
            }
            crate::helper::Outcome::Gone
        }
        Err(e) => crate::helper::Outcome::Failed(e),
    }
}

/// One administrator step in this process: the request the window would send, through the
/// helper's own request check (`helper::parse_request`), the helper's own work over the spooler
/// (`Pc::admin_work`) with the parameters as the helper parsed them, its answer decoded as the
/// window decodes the pipe. Within the helper's own hard limit (past it: `Gone`, the outcome not
/// known; the work goes on to its own end).
fn in_process(svc: &Services, job: Job, p: &Params) -> crate::helper::Outcome {
    let nonce = nonce16(svc);
    let Some((n, parsed)) = crate::helper::parse_request(&crate::helper::request(job, &nonce, p)[5..], job) else {
        return crate::helper::Outcome::Failed("the helper would refuse that request, so it was not taken".into());
    };
    let pid = this_pid();
    let (tx, rx) = channel();
    let pc = svc.pc.clone();
    let _ = std::thread::Builder::new().spawn(move || {
        let _ = tx.send(pc.admin_work(job, &n, &parsed));
    });
    match rx.recv_timeout(job.hard_limit()) {
        Ok(frames) => decode_answer(nonce, pid, &[crate::helper::hello(pid), frames].concat()),
        Err(_) => crate::helper::Outcome::Gone,
    }
}

/// A background run's file at most (a request, or the helper's answer at its cap, in hex).
const RUN_FILE_CAP: u64 = 256 * 1024;

/// A background run's document: the envelope of `_detached`.
fn run_doc(svc: &Services, result: &J, error: Option<&Failure>) -> String {
    core::render(&APP, svc.elevated, Some(CHILD), Some(result), error)
}

/// The local time now as `YYYYMMDD-HHMMSS` (a run id's start).
fn stamp(svc: &Services) -> String {
    let now = svc.now();
    let off = (svc.offset)(now.div_euclid(1000)).unwrap_or(0);
    let local = now.div_euclid(1000) + i64::from(off) * 60;
    let (y, m, d) = core::civil_from_days(local.div_euclid(86_400));
    let s = local.rem_euclid(86_400);
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60)
}

impl Cli<'_> {
    /// A step that stops the Print Spooler, in a detached copy of this exe (`cli_runs::start`):
    /// the run file `start` prepares carries the request in (the bytes the helper's pipe would
    /// carry), the copy answers with the helper's frames in the same file, and this command waits
    /// for it (the helper's own hard limit and a margin) and decodes them as the window decodes the
    /// pipe, the Hello held to the copy's own pid. Killed or timed out meanwhile, the copy goes on
    /// and finishes the step (the spooler started again), and journals nothing itself: this
    /// command's pending entry is settled by the next writer once no copy runs.
    fn background(&self, job: Job, p: &Params) -> crate::helper::Outcome {
        let svc = self.svc;
        let cfg = svc.runs_config();
        let host = RunHost { svc };
        let nonce = nonce16(svc);
        let req = crate::helper::request(job, &nonce, p);
        if crate::helper::parse_request(&req[5..], job).is_none() {
            return crate::helper::Outcome::Failed("the helper would refuse that request, so it was not taken".into());
        }
        let hex = to_hex(&req);
        let first = |id: &str, _: &std::path::Path| {
            let run = obj! { "id" => id, "pid" => J::Null, "pid_started" => J::Null };
            run_doc(svc, &J::result("A background step of VibePrint waits to begin.", vec![("state", J::from("waiting")), ("run", run), ("job", J::from(job.name())), ("request", J::from(hex.as_str()))]), None).into_bytes()
        };
        // The request's SHA-256 goes on the copy's own command line (from this process, never from
        // a file): the copy carries out only the request that matches it, whatever the run file in
        // the account's data folder says by then (the elevated-shell rule).
        let Some(sha) = crate::trust::sha256_bytes(&req) else { return crate::helper::Outcome::Failed("Windows' SHA-256 is not available, so the background step was not started".into()) };
        let args = |_: &str, _: &std::path::Path| vec![OsString::from("job"), OsString::from(job.name()), OsString::from(sha.as_str())];
        let started = match cli_runs::start(&cfg, &host, cli_runs::Detach { place: None, stamp: stamp(svc), first: &first, args: &args }) {
            Ok(s) => s,
            Err(f) => return crate::helper::Outcome::Failed(format!("the background copy did not start ({})", f.state.unwrap_or(f.code))),
        };
        *lock_of(&self.background) = Some(started.id.clone());
        let limit = job.hard_limit() + Duration::from_secs(30);
        let t0 = Instant::now();
        loop {
            if cli_runs::final_state(&cfg, &started.id).is_some() {
                break;
            }
            if !cli_runs::held(&cfg, &started.id) {
                // Gone without its final state: one more look (it may have just finished).
                if cli_runs::final_state(&cfg, &started.id).is_none() {
                    return crate::helper::Outcome::Gone;
                }
                break;
            }
            if t0.elapsed() >= limit {
                return crate::helper::Outcome::Gone;
            }
            (svc.pause)(cli_runs::POLL_MS);
        }
        let Ok(rf) = cli_runs::read_run(&cfg, &host, &cli_runs::json(&cfg, &started.id)) else { return crate::helper::Outcome::Gone };
        if rf.id.as_deref() != Some(started.id.as_str()) {
            return crate::helper::Outcome::Gone;
        }
        let Some(answer) = rf.doc.pointer("/result/answer").and_then(serde_json::Value::as_str) else { return crate::helper::Outcome::Gone };
        match from_hex(answer, ANSWER_MAX) {
            Some(bytes) => self.settle_live(job, p, decode_answer(nonce, started.pid, &bytes)),
            None => crate::helper::Outcome::Failed("the background copy's answer is not in shape".into()),
        }
    }

    /// The copy's answer comes back through a file any program of the account could
    /// rewrite, so a "done" is not taken on its word: it is held to what Windows shows now, as a
    /// killed run is settled. A restart is done only while the Print Spooler runs; a purge's jobs
    /// left are the queue's live count (the answer's other words stay as detail).
    fn settle_live(&self, job: Job, p: &Params, out: crate::helper::Outcome) -> crate::helper::Outcome {
        let crate::helper::Outcome::Done(mut res) = out else { return out };
        let snap = self.svc.pc.read();
        match job {
            Job::SpoolerRestart if !snap.spooler.running() => crate::helper::Outcome::Failed("the background copy said it was done, but the Print Spooler is not running now".into()),
            Job::QueueClear => {
                res.remaining = p.printer.as_ref().and_then(|n| snap.queues.get(n)).and_then(|q| q.as_ref().ok()).map(|q| q.len() as u32);
                crate::helper::Outcome::Done(res)
            }
            _ => crate::helper::Outcome::Done(res),
        }
    }
}

/// The helper's answer at most, as frames (its result's cap and the frames around it).
const ANSWER_MAX: usize = crate::helper::MAX_RESULT_JSON + 64;

/// What the shared run machinery needs from VibePrint: its error type, its path rule and reader,
/// its waits and its copy.
struct RunHost<'a> {
    svc: &'a Services,
}

impl cli_runs::Host for RunHost<'_> {
    type Err = Failure;
    fn refuse(&self, r: cli_runs::Refusal) -> Failure {
        from_refusal(r)
    }
    fn read(&self, path: &std::path::Path, cap: u64, _what: &'static str) -> Result<Vec<u8>, Failure> {
        let c = run_file_place(path, self.svc)?;
        guard::read_capped(&c, cap).map_err(|r| Failure::refused("The run file is not a regular file VibePrint wrote.", "not_run_file").with_detail(r.word()))
    }
    fn check_output(&self, path: &std::path::Path) -> Result<(), Failure> {
        run_file_place(path, self.svc).map(|_| ())
    }
    fn pause(&self, ms: u64) {
        (self.svc.pause)(ms)
    }
    fn spawn(&self, args: &[OsString], dir: &std::path::Path) -> Result<cli_runs::Process, String> {
        (self.svc.spawn)(args, dir)
    }
    fn alive(&self, pid: u32, started: Option<i64>) -> bool {
        (self.svc.alive)(pid, started)
    }
}

/// A run file's place: only `<runs>\<id>.json` in VibePrint's own runs folder (VibePrint takes no
/// `--out` place for a background run), through the path rule.
fn run_file_place(path: &std::path::Path, svc: &Services) -> Result<Checked, Failure> {
    let not_ours = || Failure::refused("That is not a run file of VibePrint's own.", "not_run_file").with_path(path);
    let own = path.parent().is_some_and(|d| d == svc.runs()) && path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")).is_some_and(cli_runs::is_id);
    if !own {
        return Err(not_ours());
    }
    guard::check_path(path, &svc.cwd, svc).map_err(|_| not_ours())
}

/// The run machinery's refusal, in core's shape (its state word one VibePrint declares).
fn from_refusal(r: cli_runs::Refusal) -> Failure {
    let mut f = Failure::new(r.code, r.message);
    if let Some(p) = &r.path {
        f = f.with_path(p);
    }
    f.state = r.state.as_deref().and_then(|s| core::declared_state(&APP, s));
    f.detail = r.detail;
    f.items = r.items.into_iter().map(J::from).collect();
    f.value = r.value;
    f
}

/// A background run's last saved result, once its copy has taken its file over: the panic's mark
/// (`mark_failed`) writes it again with state failed.
static LIVE_RUN: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// The runs folder, for `refused_copy` (core's hooks get no services): set once before `run`
/// prints anything. Unset in the tests' `execute`.
static RUNS_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Core's panic hook, last (`App.on_panic`): a background copy's run file marked failed
/// (`cli_runs::panic_mark`), so the apply waiting for it hears of it. Never waits for a lock.
fn mark_failed(_at: Option<&str>) {
    let last = match LIVE_RUN.try_lock() {
        Ok(g) => g.clone(),
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().clone(),
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    if let Some(doc) = last {
        cli_runs::panic_mark(doc.as_bytes());
    }
}

/// Core refused the background copy's line before its body ran (`App.on_refused`): the apply
/// waiting for it hears of it (`cli_runs::refuse_start`) instead of waiting in vain.
fn refused_copy(args: &[OsString], f: &Failure, _doc: &str) {
    let Some(id) = args.get(1).and_then(|a| a.to_str()).filter(|a| cli_runs::is_id(a)) else { return };
    let Some(dir) = RUNS_DIR.get().cloned() else { return };
    let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
    if let Some(s) = f.state {
        r = r.state(s);
    }
    cli_runs::refuse_start(&cli_runs::Config::new(APP_NAME, dir, CHILD), id, &r);
}

/// The background copy: `_detached <id> <file> job <job>`. Its own check first (the token is
/// elevated: else it refuses, and `start` answers that), then it takes over only the file `start`
/// prepared (`cli_runs::take_over`: a slot, the run's lock), reads the request from that file, puts
/// it through the helper's own request check, does the helper's own work over the spooler
/// (`Pc::admin_work`) and writes the helper's frames (its Hello with this copy's pid first) into
/// its run file. It journals nothing: the apply that started it does.
fn detached_copy(id: String, file: PathBuf, job: Job, digest: &str, svc: &Services) -> Outcome<J> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    if !svc.admin() {
        let f = Failure::refused("The background step needs a shell that is already elevated, so it did not begin.", "needs_admin");
        cli_runs::refuse_start(&cfg, &id, &cli_runs::Refusal::new("refused", "The background run did not begin.").state("needs_admin"));
        return Outcome::fail(f);
    }
    let c = cli_runs::Child { id: id.clone(), file: file.clone(), command: "job".into(), rest: vec![OsString::from(job.name())] };
    let taken = match cli_runs::take_over(&cfg, &host, &c, false) {
        Ok(t) => t,
        Err(f) => return Outcome::fail(f),
    };
    let pid = this_pid();
    let run = obj! { "id" => id.as_str(), "pid" => pid, "pid_started" => cli_runs::own_start() };
    let request = cli_runs::read_run(&cfg, &host, &file).ok().and_then(|r| r.doc.pointer("/result/request").and_then(serde_json::Value::as_str).and_then(|h| from_hex(h, crate::helper::MAX_REQUEST + 5)));
    // Only the request whose SHA-256 the starting apply put on this copy's command line.
    let parsed = request.as_ref().filter(|b| b.len() > 5 && crate::trust::sha256_bytes(b).as_deref() == Some(digest)).and_then(|b| crate::helper::parse_request(&b[5..], job));
    let doc = |state: &str, summary: &str, answer: Option<String>| J::result(summary, vec![("state", J::from(state)), ("run", run.clone()), ("job", J::from(job.name())), ("answer", J::from(answer))]);
    let (state, result, error) = match parsed {
        Some((nonce, params)) => {
            let running = doc("running", "A background step of VibePrint runs.", None);
            let saved = run_doc(svc, &running, None);
            *lock_of(&LIVE_RUN) = Some(run_doc(svc, &doc("failed", "The background step failed.", None), Some(&Failure::new("internal", INTERNAL))));
            let _ = cli_runs::save(&file, saved.as_bytes());
            let frames = [crate::helper::hello(pid), svc.pc.admin_work(job, &nonce, &params)].concat();
            (cli_runs::RunState::Done, doc("done", "The background step ended; the apply that started it reads its answer.", Some(to_hex(&frames))), None)
        }
        None => (cli_runs::RunState::Failed, doc("failed", "The background step's request is not one the helper takes.", None), Some(Failure::refused("The background step's request is not one the helper takes, so nothing was done.", "not_run_file"))),
    };
    let _ = cli_runs::save(&file, run_doc(svc, &result, error.as_ref()).as_bytes());
    cli_runs::finish(&cfg, &id, state);
    *lock_of(&LIVE_RUN) = None;
    drop(taken);
    Outcome { result: Some(result), error }
}

/// What the window's own run came to, with the command line's sink.
struct Ran {
    /// The window's words for what is now true, or why it was not done.
    words: String,
    /// The journal entry it wrote (None: it stopped before, as the window's run does when what it
    /// was planned on changed).
    entry: Option<u64>,
    /// That entry's outcome (`done`, `failed`, `refused`, `declined`, `unknown`), or `changed`.
    state: String,
    written: bool,
    background: Option<String>,
    /// The outcome entry as the sink wrote it.
    outcome: Option<Entry>,
}

/// The window's own fix (`fixes::run`: read again, refuse what changed, journal pending, the step,
/// journal the outcome, read again) with the command line's `System` and journal sink.
#[allow(clippy::too_many_arguments)]
fn run_fix(svc: &Services, entries: Vec<Entry>, kind: &FixKind, printer: Option<&[u16]>, port: &str, sharing: Option<&[Vec<u16>]>, old_address: &str, device: &std::collections::BTreeMap<String, String>, sink: &CliSink) -> Result<Ran, Failure> {
    let cli = Cli { svc, background: std::sync::Mutex::new(None) };
    let now = svc.now() / 1000;
    let me = svc.pc.me();
    let when = crate::host::date_time(now, i64::from((svc.offset)(now).unwrap_or(0)) * 60);
    let never = AtomicBool::new(false);
    let plan0 = crate::fixes::Plan0 { kind, printer, port, sharing, old_address, device };
    let (outcome, _, _, _) = crate::fixes::run(&crate::fixes::Run { sys: &cli, plan: &plan0, hwnd: 0, stop: &never, journal: Some(sink), machine: &svc.machine, entries: &entries, now, pc: &me.computer, when: &when, shown_silent: false });
    if let Some(r) = lock_of(&sink.refused).take() {
        return Err(journal_failure(r));
    }
    let words = match outcome {
        FixOutcome::Done(w) | FixOutcome::NotDone(w) | FixOutcome::Unknown(w) => w,
    };
    let entry = *lock_of(&sink.entry);
    let state = if entry.is_some() { lock_of(&sink.state).clone().unwrap_or_else(|| "pending".into()) } else { "changed".into() };
    let background = lock_of(&cli.background).clone();
    let outcome = lock_of(&sink.outcome).clone();
    Ok(Ran { words, entry, state, written: sink.written.load(Ordering::SeqCst), background, outcome })
}

/// The error that goes with a run's outcome (None: done and journaled).
fn ran_error(r: &Ran) -> Option<Failure> {
    match r.state.as_str() {
        "done" if r.written => None,
        "done" => Some(Failure::new("partial", "The fix was done, but its outcome could not be written to the journal: the entry stays pending until the next plan, apply, undo or test-page settles it.").with_state("journal_unavailable")),
        "changed" => Some(Failure::new("changed", "Windows is not what the plan saw any more, so nothing was changed; note says what.").with_state("nothing_changed")),
        "refused" => Some(Failure::refused("The helper's own check refused the step against a fresh read of the spooler; note says why.", "helper_refused")),
        "unknown" | "pending" => Some(Failure::new("partial", "The step did not finish within its time, so whether it went through is not known; the journal says unknown.").with_state("outcome_unknown")),
        _ => Some(Failure::new("io", "The fix did not go through; note says why.")),
    }
}

/// A run's state as an apply's or an undo's (`APPLY_STATES`).
fn ran_state(r: &Ran) -> &'static str {
    match r.state.as_str() {
        "done" => "done",
        "changed" => "changed",
        "refused" => "refused",
        "unknown" | "pending" => "unknown",
        _ => "failed",
    }
}

/// Whether `e` can be undone now: the window's own check (`journal::undo`), against `snap` as the
/// window's `undo_of` makes it against its newest read. How, or why not in the window's words (an
/// SNMP community is never in them: F9).
fn undo_check(e: &Entry, all: &[Entry], snap: &Snapshot) -> Result<crate::journal::Undo, String> {
    let printers: Vec<&Printer> = match &snap.list {
        List::Printers(v) => v.iter().collect(),
        _ => Vec::new(),
    };
    let port_of = |name: &str| printers.iter().find(|p| p.name_string() == name).map(|p| p.first_port().to_string());
    let tcp_of = |port: &str| snap.ports.iter().find(|p| p.name.eq_ignore_ascii_case(port)).and_then(|p| p.tcp.as_ref()).map(|t| (t.target().to_string(), t.snmp, t.community.clone()));
    let exists = |port: &str| snap.ports.iter().any(|p| p.name.eq_ignore_ascii_case(port)) || port.to_ascii_uppercase().starts_with("WSD-");
    crate::journal::undo(e, all, &crate::journal::Now { port_of: &port_of, tcp_of: &tcp_of, port_exists: &exists }).map_err(|w| if w.contains("community") { "its SNMP community is not one VibePrint can set (1 to 32 plain characters)".to_string() } else { w })
}

// ---------- the writers: plan files ----------

/// A saved plan, `<local_data>\plans\<id>.json`: what `apply` may do and what it was planned on.
/// `apply` trusts none of it: it re-reads Windows and judges every row again (the administrator
/// fixes through the window's own run, which re-checks what its plan names).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct PlanFile {
    app: String,
    format: u32,
    id: String,
    fix: String,
    /// When it was made, ms since 1970 (the time in its id).
    made_ms: i64,
    /// The printer, exactly as Windows listed it (empty for restart-spooler and add).
    printer: Vec<u16>,
    /// The printer's port(s) and attributes at plan time.
    port: String,
    attributes: u32,
    /// Whose jobs these are.
    me: Me,
    /// clear-my-jobs: each job as the plan saw it.
    jobs: Vec<BoundJob>,
    /// switch-tcp, point-at, add: the address, and the new port's protocol (lpr or raw) and SNMP
    /// check (switch-tcp, add).
    address: String,
    lpr: bool,
    snmp: bool,
    /// add: the new printer's name and its driver, exactly as Windows has it.
    new_name: Vec<u16>,
    driver: String,
    /// Older plans did not record the other queues. Keep their serialized digest unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    sharing: Option<Vec<Vec<u16>>>,
    /// point-at: the port's address at plan time (the window's run refuses when it changed).
    old_address: String,
    /// switch-tcp, point-at, add: the identity of the device that answered at the address
    /// (`fixes::Plan0::device`: mac, model, uuid, serial), recorded with the fix as the window
    /// records it.
    device: std::collections::BTreeMap<String, String>,
    /// `plan_digest` of everything above: a file edited by hand no longer matches it.
    /// A check against accidents and casual edits, not a signature.
    digest: String,
}

/// FNV-1a 64 of the plan's id and its bound facts (the file as written, its digest empty): what
/// `digest` holds, and what the journal entry records as `plan_digest`.
fn plan_digest(p: &PlanFile) -> String {
    let body = serde_json::to_string(&PlanFile { digest: String::new(), ..p.clone() }).unwrap_or_default();
    fnv(&units_of(&format!("{}\n{body}", p.id)))
}

/// One job a clear-my-jobs plan binds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct BoundJob {
    id: u32,
    /// `fnv` of its document name.
    document: String,
    owner: String,
    machine: String,
    /// Its owner SID from its security descriptor, when the spooler gave one.
    sid: Option<String>,
    size: u64,
    submitted: i64,
    status: u32,
}

/// `<ms since 1970, 15 digits>-<process id, 5 digits>`: digits and one dash, so no separator,
/// dot or drive can be in it (checked before an id goes near the file system).
fn is_plan_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 21 && b[15] == b'-' && b.iter().enumerate().all(|(i, c)| i == 15 || c.is_ascii_digit())
}

/// The time in a plan id (ms since 1970).
fn plan_time(id: &str) -> Option<i64> {
    id.get(..15)?.parse().ok()
}

// ---------- the elevated-shell rule: the administrator-only record store ----------
//
// Every file in VibePrint's data folder (plans, the journal, run files) can be written by any
// unelevated program of the account. So nothing an elevated shell does with its rights rests on
// such a file alone: a plan made in an elevated shell is bound by the SHA-256 of its exact file
// in `HKLM\SOFTWARE\VibePrint\Companion` (value `plan-<id>`), and an elevated apply requires and
// consumes that record (`plan_unbound`); an administrator fix the command line did is recorded
// there by the SHA-256 of its journal entry (value `fix-<entry id>`), and undo requires that
// record (`no_record`), never the journal's word alone.

/// A plan's record in the store.
fn plan_record(id: &str) -> String {
    format!("plan-{id}")
}

/// An administrator fix's record in the store (by its journal entry's id).
fn fix_record(id: u64) -> String {
    format!("fix-{id}")
}

/// A record's value: the SHA-256 it binds and when it was written (ms since 1970).
fn bound_value(sha: &str, at_ms: i64) -> String {
    format!("sha256={sha};at={at_ms}")
}

/// The SHA-256 a record's value binds.
fn bound_sha(v: &str) -> Option<&str> {
    v.split(';').next()?.strip_prefix("sha256=").filter(|s| s.len() == 64)
}

/// What a fix's record binds of its journal entry: its id, what it was, on which printer, what
/// it found and what it set (not its state, words or owner, which an undo changes).
fn entry_digest(e: &Entry) -> Option<String> {
    let body = serde_json::to_vec(&(e.id, &e.fix, &e.printer, &e.old, &e.new)).ok()?;
    crate::trust::sha256_bytes(&body)
}

/// The store kept small, at each command of a bound shell: `plan-<id>` values whose
/// plan expired go, and `fix-<id>` values whose journal entry is gone or no longer done (judged
/// only on a journal that was read); at most `RECORDS_MAX` looked at. Best effort.
fn prune_records(svc: &Services) {
    let Ok(names) = svc.pc.record_names() else { return };
    let (state, entries) = read_journal(svc);
    let now = svc.now();
    for n in names.iter().take(RECORDS_MAX) {
        let stale = if let Some(id) = n.strip_prefix("plan-") {
            plan_time(id).is_none_or(|made| now - made > PLAN_VALID_MS + 60_000)
        } else if let Some(id) = n.strip_prefix("fix-") {
            state == "read" && id.parse::<u64>().ok().is_none_or(|id| !entries.iter().any(|e| e.id == id && e.state == "done"))
        } else {
            false
        };
        if stale {
            let _ = svc.pc.record_drop(n);
        }
    }
}

/// Whether the store holds the record `name` and it binds `sha`.
fn record_binds(svc: &Services, name: &str, sha: Option<&str>) -> bool {
    match (svc.pc.record_get(name), sha) {
        (Ok(Some(v)), Some(s)) => bound_sha(&v) == Some(s),
        _ => false,
    }
}

/// The device identity values a plan may hold, at most (`device_of` makes four).
const DEVICE_KEYS: &[&str] = &["mac", "model", "uuid", "serial"];

/// A plan as this command line writes it: its own id and time, one of the fixes, a printer name it
/// could have taken where the fix takes one (none where it takes none), at most `JOBS_PER_PLAN`
/// jobs, each once (and jobs only for clear-my-jobs), an address the helper takes where the fix
/// uses one, a name and driver for add, the device's identity values only. Anything else is
/// damaged.
fn sound_plan(p: &PlanFile, id: &str) -> bool {
    let mut ids: Vec<u32> = p.jobs.iter().map(|j| j.id).collect();
    ids.sort_unstable();
    ids.dedup();
    let takes_printer = !matches!(p.fix.as_str(), "restart-spooler" | "add");
    let uses_address = matches!(p.fix.as_str(), "switch-tcp" | "point-at" | "add");
    let printer_ok = if takes_printer { !p.printer.is_empty() && p.printer.len() <= NAME_UNITS && !p.printer.iter().any(|&u| u < 0x20) } else { p.printer.is_empty() };
    let address_ok = if uses_address { crate::helper::valid_ipv4(&p.address).is_some() } else { p.address.is_empty() };
    let add_ok = if p.fix == "add" { crate::helper::valid_new_name(&p.new_name) && !p.driver.is_empty() && p.driver.chars().count() <= DRIVER_CAP } else { p.new_name.is_empty() && p.driver.is_empty() };
    let device_ok = p.device.len() <= DEVICE_KEYS.len() && p.device.iter().all(|(k, v)| DEVICE_KEYS.contains(&k.as_str()) && v.chars().count() <= 120);
    p.app == APP_NAME
        && p.format == PLAN_FORMAT
        && p.id == id
        && plan_time(id) == Some(p.made_ms)
        && FIX_NAMES.contains(&p.fix.as_str())
        && printer_ok
        && address_ok
        && add_ok
        && device_ok
        && p.old_address.chars().count() <= 260
        && p.jobs.len() <= JOBS_PER_PLAN
        && (p.fix == "clear-my-jobs" || p.jobs.is_empty())
        && ids.len() == p.jobs.len()
        && p.digest == plan_digest(p)
}

/// The window's fix a plan of an administrator fix stands for (None for the two unelevated ones).
fn plan_kind(p: &PlanFile) -> Option<FixKind> {
    let ip = || crate::helper::valid_ipv4(&p.address);
    let protocol = if p.lpr { crate::helper::Protocol::Lpr } else { crate::helper::Protocol::Raw };
    Some(match p.fix.as_str() {
        "clear-queue" => FixKind::ClearQueue,
        "restart-spooler" => FixKind::RestartSpooler,
        "snmp-off" => FixKind::SnmpOff,
        "switch-tcp" => FixKind::SwitchToTcp { ip: ip()?, protocol, snmp: p.snmp },
        "point-at" => FixKind::PointAt { ip: ip()? },
        "add" => FixKind::AddByIp { ip: ip()?, name: p.new_name.clone(), driver: p.driver.clone(), protocol, snmp: p.snmp },
        _ => return None,
    })
}

/// The plans folder, `<local_data>\plans`, held as itself (`guard::own_folder`): made when
/// `make`; None when it is not there and not to be made.
fn plans_folder(svc: &Services, make: bool) -> Result<Option<guard::OwnFolder>, Failure> {
    if make {
        svc.make_data_root()?;
    }
    match guard::own_folder(&svc.paths.local_data, &["plans"], make) {
        Ok(f) => Ok(Some(f)),
        Err(guard::WalkRefusal::Missing { .. }) if !make => Ok(None),
        Err(r) => Err(plans_walk_failure(r)),
    }
}

/// `own_folder`'s refusal of the plans folder, with its own word.
fn plans_walk_failure(r: guard::WalkRefusal) -> Failure {
    use guard::WalkRefusal as W;
    match r {
        W::Missing { .. } => Failure::new("not_found", "A folder above VibePrint's data folder is not there, so no plan could be kept and nothing was changed."),
        W::Os(c) => Failure::new("io", "VibePrint's plans folder could not be opened, so nothing was changed.").with_state("unknown_folder").with_detail(code_words(c)),
        W::Changed => Failure::new("io", "VibePrint's plans folder could not be opened, so nothing was changed.").with_detail(r.word()),
        r => Failure::new("refused", "VibePrint's data folder or its plans folder could not be held as itself (a link on the way or in its place, or not on this PC's own disks), so nothing was changed.").with_state(r.word()),
    }
}

/// An operation in the plans folder that failed: Windows' error as `io`, anything else a refusal
/// with the guard's word.
fn plans_at(e: guard::AtError) -> Failure {
    match e {
        guard::AtError::Io(e) => Failure::new("io", "A plan file could not be written, so nothing was changed.").with_detail(core::os_words(&e)),
        e @ (guard::AtError::Missing | guard::AtError::Busy) => Failure::new("io", "A plan file could not be written, so nothing was changed.").with_detail(e.word()),
        e => Failure::new("refused", "Something VibePrint did not make is in the plans folder where a plan's file goes, so nothing was changed.").with_state(e.word()),
    }
}

/// Plan files, their marks and their locks made more than 30 days ago go, by the time in their id
/// (a lock still held cannot go and stays), and the held writer's temporary files a killed
/// command left once they are a day old. Through the folder held as itself (`OwnFolder::prune`).
fn prune_plans(plans: &guard::OwnFolder, now_ms: i64) {
    let cutoff = now_ms - PLAN_KEEP_MS;
    let old = |n: &OsStr| {
        n.to_str()
            .and_then(|s| s.strip_suffix(".json").or_else(|| s.strip_suffix(".applied")).or_else(|| s.strip_suffix(".lock")))
            .is_some_and(|id| is_plan_id(id) && plan_time(id).is_some_and(|ms| ms < cutoff))
    };
    let _ = plans.prune(&old, Duration::ZERO);
    let temp = |n: &OsStr| n.to_str().is_some_and(|s| s.len() == 17 && s.starts_with('~') && s.ends_with(".tmp") && s[1..13].bytes().all(|b| b.is_ascii_hexdigit()));
    let _ = plans.prune(&temp, Duration::from_secs(86_400));
}

/// A plan claimed for its apply: `<id>.lock` held (another apply of it is `busy`) and the mark
/// `<id>.applied` written `claimed` (a no-replace write: the claim itself). The mark stays once
/// the pending journal entry is written (`started`: from then on the plan is applied, whatever
/// happens) and says `done` at the end; a claim that ends before anything was journaled removes
/// its mark, so the plan stays applicable. The plans folder stays held while the claim lives.
struct Claim {
    _lock: guard::Lock,
    plans: guard::OwnFolder,
    mark: String,
    keep: bool,
}

impl Claim {
    /// The mark says `started`. False when it could not be written: the plan still
    /// counts as applied through its journal entry (`old.plan`), and the result says so
    /// (`plan_marked` false).
    fn started(&mut self, entry: u64) -> bool {
        self.keep = true;
        self.plans.write(&self.mark, &serde_json::to_vec(&serde_json::json!({ "state": "started", "entry": entry })).unwrap_or_default(), true).is_ok()
    }

    /// The mark says `done`; false when it could not be written (as `started`).
    fn done(&mut self, entry: u64, state: &str) -> bool {
        self.plans.write(&self.mark, &serde_json::to_vec(&serde_json::json!({ "state": "done", "entry": entry, "outcome": state })).unwrap_or_default(), true).is_ok()
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if !self.keep {
            let _ = guard::delete_at(self.plans.held(), OsStr::new(&self.mark));
        }
    }
}

/// Claim plan `id`. A plan is applied once: a mark that says `started` or `done` (or cannot be
/// read), or a journal entry of this PC that names the plan, means applied (`done`); a mark that
/// says `claimed` with no journal entry naming the plan is from an apply that ended before it
/// journaled anything, and is claimed again. The journal is read only once `<id>.lock` is held,
/// so no other apply of the plan can journal it between the look and the claim; a
/// journal that cannot be read now refuses the claim.
fn claim_plan(plans: guard::OwnFolder, id: &str, svc: &Services) -> Result<Claim, Failure> {
    let lock = match plans.lock(&format!("{id}.lock")) {
        Ok(l) => l,
        Err(guard::AtError::Busy) => return Err(Failure::new("busy", "Another apply of this plan is running, so nothing was changed.").with_state("running")),
        Err(e) => return Err(plans_at(e)),
    };
    let entries = journal_for_change(svc)?;
    let mark = format!("{id}.applied");
    let journaled = entries.iter().any(|e| e.old.get("plan").map(String::as_str) == Some(id));
    let claimed = |b: &[u8]| serde_json::from_slice::<serde_json::Value>(b).ok().is_some_and(|v| v.get("state").and_then(|s| s.as_str()) == Some("claimed"));
    let replace = match plans.read_capped(&mark, 4096) {
        Err(guard::ReadRefusal::Missing) if !journaled => false,
        Ok(b) if !journaled && claimed(&b) => true,
        _ => return Err(Failure::refused("This plan was applied already: a plan is applied once.", "done")),
    };
    match plans.write(&mark, br#"{"state":"claimed"}"#, replace) {
        Ok(()) => Ok(Claim { _lock: lock, plans, mark, keep: false }),
        Err(guard::AtError::Exists) => Err(Failure::new("busy", "Another apply of this plan is running, so nothing was changed.").with_state("running")),
        Err(e) => Err(plans_at(e)),
    }
}

// ---------- the writers: whose jobs ----------

/// Whose a job is, as the command line tells it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Owned {
    /// This account's (with the owner SID the spooler gave, if any).
    Mine(Option<String>),
    /// Another account's, or from another PC.
    Other,
    /// Named like this account's, but its owner could not be confirmed.
    Unconfirmed,
}

/// Whose job `j` is: this account's when the owner the spooler names is this account's user name
/// (case-blind, the window's own rule), the PC it came from is this PC (an account with the same
/// name on another PC is someone else), and the owner SID of the job's security descriptor, when
/// the spooler hands one over (`owner`, asked only then), is this account's. Without a SID: this
/// account's from an unelevated shell (the spooler itself lets an account delete only its own
/// jobs), unconfirmed from an elevated one (whose token may delete anyone's).
fn owned(j: &QJob, me: &Me, owner: impl FnOnce() -> Result<Option<String>, u32>, elevated: bool) -> Owned {
    if me.user.is_empty() || !j.owner.eq_ignore_ascii_case(&me.user) {
        return Owned::Other;
    }
    if me.computer.is_empty() || !j.machine.trim_start_matches('\\').eq_ignore_ascii_case(&me.computer) {
        return Owned::Other;
    }
    match owner() {
        Ok(Some(sid)) => match &me.sid {
            Some(m) if *m == sid => Owned::Mine(Some(sid)),
            Some(_) => Owned::Other,
            None => Owned::Unconfirmed,
        },
        Ok(None) if !elevated => Owned::Mine(None),
        _ => Owned::Unconfirmed,
    }
}

/// A printer's queue judged for clear-my-jobs: this account's jobs in queue order (each with its
/// owner SID), how many are other accounts' and how many unconfirmed.
struct Judged {
    mine: Vec<(QJob, Option<String>)>,
    others: usize,
    unconfirmed: usize,
}

fn judge_queue(svc: &Services, p: &Printer, jobs: &[QJob], me: &Me, elevated: bool) -> Judged {
    let mut sorted: Vec<&QJob> = jobs.iter().collect();
    sorted.sort_by_key(|j| (j.position, j.id));
    let mut out = Judged { mine: Vec::new(), others: 0, unconfirmed: 0 };
    for j in sorted {
        match owned(j, me, || svc.pc.job_owner(&p.name, j.id), elevated) {
            Owned::Mine(sid) => out.mine.push((j.clone(), sid)),
            Owned::Other => out.others += 1,
            Owned::Unconfirmed => out.unconfirmed += 1,
        }
    }
    out
}

// ---------- plan ----------

/// The window's confirm words for `kind` on `p` (`fixes::plan`, the very dialog the window shows),
/// with `jobs` as the queue it is planned on.
fn window_words(kind: &FixKind, snap: &Snapshot, p: Option<&Printer>, jobs: &[QJob]) -> crate::fixes::Words {
    let port = p.and_then(|p| checkup::port_of(snap, p)).cloned().unwrap_or_else(|| Port { name: p.map(|p| p.first_port().to_string()).unwrap_or_default(), ..Port::default() });
    let old = port.tcp.as_ref().map(|t| t.target().to_string()).unwrap_or_default();
    let sharing: Vec<String> = p.map(|p| crate::fixes::sharing(&snap.list, p)).unwrap_or_default().iter().map(|n| crate::text::clean_wide(n, 220)).collect();
    let name = p.map(Printer::display).unwrap_or_default();
    let server = p.filter(|p| p.connection).map(|p| p.server.trim_start_matches('\\').to_string()).unwrap_or_default();
    crate::fixes::plan(kind, &crate::fixes::Context { name: &name, port: &port, old_address: &old, jobs, spooler: &snap.spooler, sharing: &sharing, entry: None, server: &server })
}

/// What a `why_not` says in a summary.
fn why_words(w: &str) -> &'static str {
    match w {
        "needs_admin" => "it needs administrator rights, and this shell is not elevated",
        "needs_window" | "server_connection" => "the printer is a connection to another PC's printer, where only clear-my-jobs is done (its settings live on that PC)",
        "not_offline" => "the printer is not set to use offline",
        "nothing_to_do" => "this account has no job in that queue",
        "queue_unread" => "the queue could not be read",
        "queue_empty" => "the queue holds no job",
        "no_address" => "no IPv4 address is known for it (--address names one)",
        "not_wsd" => "the printer's port is not a WSD port",
        "not_tcp" => "the printer's port is not a Standard TCP/IP port",
        "snmp_already_off" => "the port's SNMP check is off already",
        "clear_my_jobs" => "without other users' jobs it is the same as clear-my-jobs, which needs no administrator rights",
        "no_answer" => "nothing answered at that address",
        "not_a_printer" => "the device there does not answer on 9100 or 515 (IPP only, or no printer)",
        "port_closed" => "the device there does not answer on the port of the protocol asked for",
        "other_device" => "another device than the one Windows knows for that printer answers there",
        "no_such_driver" => "Windows has no driver of that name (drivers lists them)",
        "name_taken" => "Windows has a printer of that name already",
        "bad_name" => "that is not a name Windows takes for a printer",
        _ => "the Print Spooler is not running",
    }
}

fn plan_cmd(a: &PlanArgs, svc: &Services) -> Outcome<J> {
    match plan_run(a, svc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

/// What the device at a plan's address said, and what the plan takes from it.
struct Seen {
    ip: Ipv4Addr,
    answers: Option<Answers>,
    protocol: crate::helper::Protocol,
    snmp: bool,
    identity: Option<&'static str>,
    /// Why the plan is not ready because of the device, if it is not.
    why: Option<&'static str>,
}

/// Ask the device at `ip` as the window's Add by IP asks it (`probe::ask`, community public only),
/// under VibePrint's network lock, within the probe's time; then what the window takes from it:
/// the protocol and SNMP check (`fixes::protocol_for`, or the ones asked for, whose port must
/// answer), and for a printer that has a device already the identity rule (`status::ident`
/// against what Windows knows of it: another device is `other_device`).
fn see_device(svc: &Services, ip: Ipv4Addr, lpr: Option<bool>, snmp: Option<bool>, known: Option<&crate::status::Known>) -> Result<Seen, Failure> {
    let answers = {
        let _lock = take_floor(svc, &format!("probe:{ip}"), 0)?;
        let net = svc.pc.net();
        let (tx, rx) = channel();
        let _ = std::thread::Builder::new().stack_size(512 * 1024).spawn(move || {
            let _ = tx.send(crate::probe::ask(net, IpAddr::V4(ip), crate::ipp::DEFAULT_PATH, crate::snmp::COMMUNITY));
        });
        rx.recv_timeout(Duration::from_millis(svc.limits.probe_ms)).ok()
    };
    let asked_protocol = if lpr == Some(true) { crate::helper::Protocol::Lpr } else { crate::helper::Protocol::Raw };
    let mut seen = Seen { ip, answers: None, protocol: asked_protocol, snmp: snmp.unwrap_or(false), identity: None, why: None };
    let Some(a) = answers else {
        seen.why = Some("no_answer");
        return Ok(seen);
    };
    match crate::fixes::protocol_for(&a) {
        Ok((protocol, s)) => {
            seen.protocol = match lpr {
                Some(true) => crate::helper::Protocol::Lpr,
                Some(false) => crate::helper::Protocol::Raw,
                None => protocol,
            };
            seen.snmp = snmp.unwrap_or(s);
            let port = if seen.protocol == crate::helper::Protocol::Raw { 9100 } else { 515 };
            if !a.open(port) {
                seen.why = Some("port_closed");
            }
        }
        Err(_) => seen.why = Some(if a.anything() { "not_a_printer" } else { "no_answer" }),
    }
    if let Some(k) = known
        && a.answers()
    {
        let id = match crate::status::ident(k, &crate::status::Device::of(&a, a.model().as_deref())) {
            crate::status::Ident::Same => "same",
            crate::status::Ident::Other(_) => "other",
            crate::status::Ident::Unconfirmed => "unconfirmed",
        };
        seen.identity = Some(id);
        if id == "other" && seen.why.is_none() {
            seen.why = Some("other_device");
        }
    }
    seen.answers = Some(a);
    Ok(seen)
}

/// The identity of the device that answered, as the window records it with a fix that points a
/// printer there (`controller`'s `device_at`: mac, model, uuid, serial).
fn device_of(a: &Answers) -> std::collections::BTreeMap<String, String> {
    let mut m = std::collections::BTreeMap::new();
    let uuid = match &a.ipp {
        Some(crate::ipp::Outcome::Answered(x)) => x.uuid.clone(),
        _ => None,
    };
    let serial = match &a.snmp {
        crate::snmp::Outcome::Answered(s) => s.serial.clone(),
        _ => None,
    };
    for (k, v) in [("mac", a.mac.map(|x| crate::net::mac_text(&x))), ("model", a.model()), ("uuid", uuid), ("serial", serial)] {
        if let Some(v) = v.map(|v| crate::text::clean_max(&v, 120)).filter(|v| !v.is_empty()) {
            m.insert(k.to_string(), v);
        }
    }
    m
}

fn plan_run(a: &PlanArgs, svc: &Services) -> Result<Outcome<J>, Failure> {
    let snap = svc.pc.read();
    settle_interrupted(svc, &snap);
    if svc.bound() {
        prune_records(svc);
    }
    let up = spooler_up(&snap);
    let p: Option<Printer> = match &a.name {
        None => None,
        Some(_) if !up => return Err(Failure::refused("The Print Spooler is not running, so the printers could not be read and nothing was planned.", "spooler_not_running")),
        Some(n) => Some(pick_one(&snap, n)?),
    };
    // Whose jobs (clear-my-jobs): an unknown token counts as elevated (fails closed).
    let elevated = svc.elevated != Some(false);
    let admin = svc.admin();
    let conn = p.as_ref().is_some_and(is_connection);
    let kind_of = |p: &Printer| checkup::kind_of(&snap, p);
    let tcp = p.as_ref().and_then(|p| checkup::port_of(&snap, p)).and_then(|x| x.tcp.clone());
    let no_jobs: Vec<QJob> = Vec::new();
    let queue = p.as_ref().and_then(|p| snap.queues.get(&p.name));
    let all_jobs: &[QJob] = queue.and_then(|q| q.as_ref().ok()).map_or(&no_jobs, Vec::as_slice);
    let journal = read_journal(svc).1;
    // What Windows knows of the printer's device (`checkup::known_of`), for the identity rule.
    let known = p.as_ref().map(|pr| {
        let port = checkup::port_of(&snap, pr).cloned();
        let address = crate::ports::address(kind_of(pr), port.as_ref().unwrap_or(&Port { name: pr.first_port().into(), ..Port::default() }));
        checkup::known_of(&journal, pr, port.as_ref(), &address)
    });
    let mut judged: Option<Judged> = None;
    let mut seen: Option<Seen> = None;
    let mut why: Option<&'static str> = None;
    let mut driver = String::new();
    let admin_why = |w: Option<&'static str>| w.or((!admin).then_some("needs_admin"));
    let words = match a.fix {
        "use-online" => {
            why = if conn {
                Some("needs_window")
            } else if !p.as_ref().is_some_and(Printer::work_offline) {
                Some("not_offline")
            } else {
                None
            };
            Some(window_words(&FixKind::UseOnline, &snap, p.as_ref(), all_jobs))
        }
        "clear-my-jobs" => match (queue, p.as_ref()) {
            (Some(Ok(jobs)), Some(pr)) => {
                let j = judge_queue(svc, pr, jobs, &svc.pc.me(), elevated);
                let mine: Vec<QJob> = j.mine.iter().take(JOBS_PER_PLAN).map(|(q, _)| QJob { mine: true, ..q.clone() }).collect();
                if mine.is_empty() {
                    why = Some("nothing_to_do");
                }
                // Your own jobs' step only: the purge the window goes on to for a job that will not
                // go is clear-queue's, never done here.
                let w = (!mine.is_empty()).then(|| {
                    let mut w = window_words(&FixKind::ClearQueue, &snap, Some(pr), &mine);
                    w.steps.truncate(1);
                    w
                });
                judged = Some(j);
                w
            }
            (_, Some(pr)) => {
                why = Some(if checkup_code(&snap, pr) == Some(ERROR_ACCESS_DENIED) { "needs_admin" } else { "queue_unread" });
                None
            }
            _ => None,
        },
        "clear-queue" => {
            let w = window_words(&FixKind::ClearQueue, &snap, p.as_ref(), all_jobs);
            why = admin_why(if conn {
                Some("needs_window")
            } else if !matches!(queue, Some(Ok(_))) {
                Some("queue_unread")
            } else if all_jobs.is_empty() {
                Some("queue_empty")
            } else if !w.admin {
                Some("clear_my_jobs")
            } else {
                None
            });
            Some(w)
        }
        "switch-tcp" => {
            let wsd_ip = p.as_ref().and_then(|p| checkup::port_of(&snap, p)).and_then(|x| x.wsd.as_ref()).and_then(|w| w.ips.iter().find_map(|i| if let IpAddr::V4(v4) = canonical(*i) { crate::helper::valid_ipv4(&v4.to_string()) } else { None }));
            let ip = a.address.or(wsd_ip);
            let pre = if conn {
                Some("server_connection")
            } else if p.as_ref().is_some_and(|p| kind_of(p) != Kind::Wsd) {
                Some("not_wsd")
            } else if ip.is_none() {
                Some("no_address")
            } else {
                None
            };
            if let (None, Some(ip)) = (pre, ip) {
                seen = Some(see_device(svc, ip, a.lpr, a.snmp, known.as_ref())?);
            }
            why = admin_why(pre.or(seen.as_ref().and_then(|s| s.why)));
            ip.map(|ip| {
                let (protocol, snmp) = seen.as_ref().map_or((crate::helper::Protocol::Raw, false), |s| (s.protocol, s.snmp));
                window_words(&FixKind::SwitchToTcp { ip, protocol, snmp }, &snap, p.as_ref(), all_jobs)
            })
        }
        "point-at" => {
            let pre = if conn {
                Some("server_connection")
            } else if tcp.is_none() {
                Some("not_tcp")
            } else {
                None
            };
            if let (None, Some(ip)) = (pre, a.address) {
                seen = Some(see_device(svc, ip, None, None, known.as_ref())?);
            }
            why = admin_why(pre.or(seen.as_ref().and_then(|s| s.why)));
            a.address.map(|ip| window_words(&FixKind::PointAt { ip }, &snap, p.as_ref(), all_jobs))
        }
        "snmp-off" => {
            why = admin_why(if conn {
                Some("server_connection")
            } else if tcp.is_none() {
                Some("not_tcp")
            } else if tcp.as_ref().is_some_and(|t| !t.snmp) {
                Some("snmp_already_off")
            } else {
                None
            });
            Some(window_words(&FixKind::SnmpOff, &snap, p.as_ref(), all_jobs))
        }
        "restart-spooler" => {
            why = admin_why(None);
            Some(window_words(&FixKind::RestartSpooler, &snap, None, &no_jobs))
        }
        _ => {
            // add: the window's Add by IP checks (`add_ready`): the name Windows takes and does not
            // have yet, a driver Windows has, a device that answers as a printer.
            let ip = a.address.unwrap_or(Ipv4Addr::UNSPECIFIED);
            let name = units_of(a.new_name.as_deref().unwrap_or_default().trim());
            let printers: Vec<Printer> = match &snap.list {
                List::Printers(v) => v.clone(),
                _ => Vec::new(),
            };
            let installed = svc.pc.drivers().unwrap_or_default();
            let pre = if !up {
                Some("spooler_not_running")
            } else if !crate::helper::valid_new_name(&name) {
                Some("bad_name")
            } else if printers.iter().any(|x| crate::shd::same_printer(&x.name, &name)) {
                Some("name_taken")
            } else {
                match driver_named(a.driver.as_deref().unwrap_or_default(), &installed) {
                    Some(d) => {
                        driver = d;
                        None
                    }
                    None => Some("no_such_driver"),
                }
            };
            if pre.is_none() {
                seen = Some(see_device(svc, ip, a.lpr, a.snmp, None)?);
            }
            why = admin_why(pre.or(seen.as_ref().and_then(|s| s.why)));
            let (protocol, snmp) = seen.as_ref().map_or((a.lpr.map_or(crate::helper::Protocol::Raw, |l| if l { crate::helper::Protocol::Lpr } else { crate::helper::Protocol::Raw }), a.snmp.unwrap_or(false)), |s| (s.protocol, s.snmp));
            let shown_driver = if driver.is_empty() { a.driver.clone().unwrap_or_default() } else { driver.clone() };
            Some(window_words(&FixKind::AddByIp { ip, name, driver: shown_driver, protocol, snmp }, &snap, None, &no_jobs))
        }
    };
    let ready = why.is_none();
    let now = svc.now();
    // A ready plan is saved.
    let mut id: Option<String> = None;
    if ready {
        let me = svc.pc.me();
        let jobs: Vec<BoundJob> = judged
            .as_ref()
            .map(|j| {
                j.mine
                    .iter()
                    .take(JOBS_PER_PLAN)
                    .map(|(q, sid)| BoundJob { id: q.id, document: fnv(&units_of(&q.document)), owner: q.owner.clone(), machine: q.machine.clone(), sid: sid.clone(), size: q.size, submitted: q.submitted, status: q.status })
                    .collect()
            })
            .unwrap_or_default();
        let plans = plans_folder(svc, true)?.ok_or_else(|| Failure::new("io", "VibePrint's plans folder could not be made, so nothing was planned."))?;
        prune_plans(&plans, now);
        let bind = svc.bound();
        let address = match (a.fix, &seen, a.address) {
            ("switch-tcp" | "point-at" | "add", Some(s), _) => s.ip.to_string(),
            (_, _, Some(ip)) if a.fix != "clear-queue" => ip.to_string(),
            _ => String::new(),
        };
        let (lpr, snmp) = match (a.fix, &seen) {
            ("switch-tcp" | "add", Some(s)) => (s.protocol == crate::helper::Protocol::Lpr, s.snmp),
            _ => (false, false),
        };
        let device = seen.as_ref().and_then(|s| s.answers.as_ref()).map(device_of).unwrap_or_default();
        let old_address = if a.fix == "point-at" { tcp.as_ref().map(|t| t.target().to_string()).unwrap_or_default() } else { String::new() };
        let new_name = if a.fix == "add" { units_of(a.new_name.as_deref().unwrap_or_default().trim()) } else { Vec::new() };
        let mut saved = None;
        for k in 0..8 {
            let made = now + k;
            let pid = format!("{:015}-{:05}", made.max(0), this_pid() % 100_000);
            let mut file = PlanFile {
                app: APP_NAME.into(),
                format: PLAN_FORMAT,
                id: pid.clone(),
                fix: a.fix.into(),
                made_ms: made,
                printer: p.as_ref().map(|p| p.name.clone()).unwrap_or_default(),
                port: p.as_ref().map(|p| p.port.clone()).unwrap_or_default(),
                attributes: p.as_ref().map_or(0, |p| p.attributes),
                me: me.clone(),
                jobs: jobs.clone(),
                address: address.clone(),
                lpr,
                snmp,
                new_name: new_name.clone(),
                driver: if a.fix == "add" { driver.clone() } else { String::new() },
                sharing: p.as_ref().filter(|_| matches!(a.fix, "point-at" | "snmp-off")).map(|p| crate::fixes::sharing(&snap.list, p)),
                old_address: old_address.clone(),
                device: device.clone(),
                digest: String::new(),
            };
            file.digest = plan_digest(&file);
            let body = serde_json::to_vec_pretty(&file).unwrap_or_default();
            match plans.write(&format!("{pid}.json"), &body, false) {
                Ok(()) => {
                    // From a shell that is (or may be) elevated the plan is bound in the
                    // administrator-only store by its exact bytes, or it is not kept.
                    if bind {
                        let put = crate::trust::sha256_bytes(&body).map(|s| svc.pc.record_put(&plan_record(&pid), &bound_value(&s, made)));
                        if !matches!(put, Some(Ok(()))) {
                            let _ = guard::delete_at(plans.held(), OsStr::new(&format!("{pid}.json")));
                            return Err(Failure::new("io", "The plan could not be bound in VibePrint's administrator-only record store, so it was not kept and nothing was changed.").with_state("plan_unbound"));
                        }
                    }
                    saved = Some(pid);
                    break;
                }
                Err(guard::AtError::Exists) => continue,
                Err(e) => return Err(plans_at(e)),
            }
        }
        id = Some(saved.ok_or_else(|| Failure::new("busy", "No free plan id was found just now, so nothing was planned.").with_state("in_use"))?);
    }
    // The document.
    let mut plan_obj: Vec<(String, J)> = vec![("id".into(), J::from(id.clone())), ("fix".into(), J::from(a.fix))];
    if let Some(pr) = &p {
        plan_obj.extend(printer_pairs(&pr.name));
    } else {
        plan_obj.push(("printer".into(), J::Null));
    }
    let needs_admin = ADMIN_FIXES.contains(&a.fix) || why == Some("needs_admin");
    let (title, steps, note) = match &words {
        Some(w) => (said_opt(&w.title, 300), J::Arr(w.steps.iter().map(|s| J::Str(said(s, 400))).collect()), said_opt(&w.note, 300)),
        None => (J::Null, J::Arr(Vec::new()), J::Null),
    };
    plan_obj.extend([
        ("ready".to_string(), J::from(ready)),
        ("why_not".to_string(), J::from(why)),
        ("needs_admin".to_string(), J::from(needs_admin)),
        ("title".to_string(), title),
        ("steps".to_string(), steps),
        ("note".to_string(), note),
        ("expires".to_string(), J::from(id.as_ref().and_then(|_| core::rfc3339_ms_at(now + PLAN_VALID_MS, (svc.offset)((now + PLAN_VALID_MS) / 1000).unwrap_or(0))))),
    ]);
    let shown = p.as_ref().map(|p| quoted(&p.name));
    let what = match (a.fix, &shown) {
        (f, Some(s)) => format!("{f} on {s}"),
        (f, None) => f.to_string(),
    };
    let summary = match (&id, why) {
        (Some(id), _) => match &judged {
            Some(j) => format!(
                "Planned {what}: {} of this account to delete (plan {id}, good for 1 hour){}. Nothing was changed.",
                if j.mine.len() > JOBS_PER_PLAN { format!("{JOBS_PER_PLAN} of its {} jobs (at most {JOBS_PER_PLAN} per plan, in queue order)", j.mine.len()) } else { crate::text::count(j.mine.len(), "job", "jobs") },
                if j.others + j.unconfirmed > 0 { format!("; {} left alone", crate::text::count(j.others + j.unconfirmed, "other job", "other jobs")) } else { String::new() }
            ),
            None => format!("Planned {what} (plan {id}, good for 1 hour). Nothing was changed."),
        },
        (None, w) => format!("Not ready: {what}: {}. Nothing was changed.", why_words(w.unwrap_or("needs_admin"))),
    };
    let mut rest: Vec<(&str, J)> = vec![("plan", J::Obj(plan_obj))];
    if a.fix == "use-online"
        && let Some(pr) = &p
    {
        rest.push(("printer_state", obj! { "work_offline" => pr.work_offline(), "attributes" => pr.attributes }));
    }
    if let Some(j) = &judged {
        let rows: Vec<J> = j
            .mine
            .iter()
            .take(JOBS_PER_PLAN)
            .map(|(q, _)| {
                let mut o = obj! {
                    "id" => q.id,
                    "position" => q.position,
                    "size" => q.size,
                    "submitted" => svc.iso(q.submitted),
                    "status" => bits(q.status, &JOB_BITS),
                    "printing" => q.status & crate::queue::JOB_STATUS_PRINTING != 0,
                };
                if a.private {
                    o.set("document", said(&q.document, NAME_CAP));
                }
                o
            })
            .collect();
        rest.push(("jobs", J::Arr(rows)));
        rest.push(("jobs_total", J::from(j.mine.len())));
        rest.push(("more", J::from(j.mine.len() > JOBS_PER_PLAN)));
        rest.push(("others", J::from(j.others)));
        rest.push(("unconfirmed", J::from(j.unconfirmed)));
    }
    if let Some(s) = &seen {
        let show = Show { private: a.private };
        let mac = s.answers.as_ref().and_then(|x| x.mac);
        let model = s.answers.as_ref().and_then(Answers::model).map_or(J::Null, |m| show.written_opt(&m, NAME_CAP, mac.as_ref()));
        rest.push((
            "device",
            obj! {
                "address" => s.ip.to_string(),
                "answers" => s.answers.as_ref().is_some_and(Answers::answers),
                "protocol" => s.protocol.word(),
                "snmp" => s.snmp,
                "identity" => s.identity,
                "model" => model,
            },
        ));
    }
    rest.push(("withheld", core::withheld(a.private, &["document"])));
    Ok(Outcome::ok(J::result(summary, rest)))
}

/// The error code Windows answered a printer's queue read with (`Snapshot::codes`).
fn checkup_code(snap: &Snapshot, p: &Printer) -> Option<u32> {
    code_of(snap, &p.name).1
}

// ---------- apply ----------

fn apply_cmd(id: &str, svc: &Services) -> Outcome<J> {
    match apply_run(id, svc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

fn apply_run(id: &str, svc: &Services) -> Result<Outcome<J>, Failure> {
    let gone = || Failure::new("not_found", "There is no plan with that id: it was never made, or it is more than 30 days old.").with_value(OsStr::new(id));
    let now = svc.now();
    let made = plan_time(id).ok_or_else(gone)?;
    if made < now - PLAN_KEEP_MS {
        return Err(gone());
    }
    let Some(plans) = plans_folder(svc, false)? else { return Err(gone()) };
    let bytes = match plans.read_capped(&format!("{id}.json"), PLAN_CAP) {
        Ok(b) => b,
        Err(guard::ReadRefusal::Missing) => return Err(gone()),
        Err(guard::ReadRefusal::Io(e)) => return Err(Failure::new("io", "The plan could not be read, so nothing was changed.").with_detail(core::os_words(&e))),
        Err(r) => return Err(Failure::new("refused", "The plan file is not a regular file VibePrint wrote, so nothing was changed.").with_state(r.word())),
    };
    let plan: PlanFile = match serde_json::from_slice::<PlanFile>(&bytes) {
        Ok(p) if sound_plan(&p, id) => p,
        _ => return Err(Failure::refused("That plan is damaged or was changed by hand, so nothing was changed.", "plan_damaged")),
    };
    if now - plan.made_ms > PLAN_VALID_MS || plan.made_ms > now + 60_000 {
        return Err(Failure::refused("That plan was made more than 1 hour ago, so nothing was changed.", "expired"));
    }
    let admin_fix = ADMIN_FIXES.contains(&plan.fix.as_str());
    // The administrator fixes only with a token that is elevated already: nothing is tried, and
    // nothing ever asks for the rights.
    if admin_fix && !svc.admin() {
        return Err(Failure::refused("That fix needs administrator rights, and this shell is not elevated (or its token could not be told), so nothing was changed.", "needs_admin"));
    }
    // The elevated-shell rule: from a shell that is (or may be) elevated a plan is carried out only
    // when the administrator-only store binds its exact bytes (it was made there, in an elevated
    // shell, and not changed since). A plan file alone, which any program of the account could
    // have put there, never steers the elevated token.
    let bound = svc.bound();
    if bound && !record_binds(svc, &plan_record(id), crate::trust::sha256_bytes(&bytes).as_deref()) {
        return Err(Failure::refused("That plan is not bound in VibePrint's administrator-only record store (it was not made in an elevated shell, or its file changed since), so this elevated shell does nothing with it.", "plan_unbound"));
    }
    let snap = svc.pc.read();
    settle_interrupted(svc, &snap);
    if svc.bound() {
        prune_records(svc);
    }
    let mut claim = claim_plan(plans, id, svc)?;
    // Every plan-time rule again, on Windows as it is now. The spooler's restart is the one fix
    // for a spooler that is not up.
    if plan.fix != "restart-spooler" && !spooler_up(&snap) {
        return Err(Failure::refused("The Print Spooler is not running, so nothing was changed.", "spooler_not_running"));
    }
    let p = if plan.printer.is_empty() {
        None
    } else {
        let found = match &snap.list {
            List::Printers(v) => v.iter().find(|p| p.name == plan.printer).cloned(),
            _ => None,
        };
        let Some(p) = found else { return Err(Failure::new("not_found", "The planned printer is not in Windows' list any more, so nothing was changed.").with_state("no_such_printer")) };
        if is_connection(&p) && plan.fix != "clear-my-jobs" {
            return Err(Failure::refused("That printer is a connection to another PC's printer, where only clear-my-jobs is done; nothing was changed.", "needs_window"));
        }
        if p.port != plan.port {
            return Err(Failure::new("changed", "The printer's port is not the one the plan saw, so nothing was changed.").with_items(vec![obj! { "what" => "port" }]));
        }
        Some(p)
    };
    let me = svc.pc.me();
    if me != plan.me {
        return Err(Failure::new("changed", "This account is not the one the plan was made by, so nothing was changed.").with_state("account"));
    }
    // The bound record is used up here: the plan is carried out once.
    if bound && svc.pc.record_drop(&plan_record(id)).is_err() {
        return Err(Failure::new("io", "The plan's record in VibePrint's administrator-only record store could not be used up, so nothing was changed.").with_state("plan_unbound"));
    }
    let mut head: Vec<(String, J)> = vec![("plan".into(), J::from(id)), ("fix".into(), J::from(plan.fix.clone()))];
    match &p {
        Some(p) => head.extend(printer_pairs(&p.name)),
        None => head.push(("printer".into(), J::Null)),
    }
    match (plan.fix.as_str(), &p) {
        ("use-online", Some(p)) => apply_online(svc, &plan, p, &mut claim, head),
        ("clear-my-jobs", Some(p)) => apply_jobs(svc, &plan, p, &snap, &me, svc.elevated != Some(false), &mut claim, head),
        _ => apply_admin(svc, &plan, p.as_ref(), &mut claim, head),
    }
}

/// use-online: the printer still exactly as planned (its attributes, the Use Printer Offline bit
/// set), the pending entry, the window's call, the outcome.
fn apply_online(svc: &Services, plan: &PlanFile, p: &Printer, claim: &mut Claim, mut head: Vec<(String, J)>) -> Result<Outcome<J>, Failure> {
    if p.attributes != plan.attributes || !p.work_offline() {
        return Err(Failure::new("changed", "The printer's settings are not what the plan saw, so nothing was changed.").with_items(vec![obj! { "what" => "attributes", "planned" => plan.attributes, "now" => p.attributes }]));
    }
    let entry = Entry {
        at: svc.now() / 1000,
        fix: "printer-online".into(),
        printer: p.name_string(),
        old: map_of(&[("offline", "on".into()), ("plan", plan.id.clone()), ("plan_digest", plan.digest.clone())]),
        new: map_of(&[("offline", "off".into())]),
        state: "pending".into(),
        owner: crate::journal::Owner::me(),
        ..Entry::default()
    };
    let eid = journal_pending(svc, entry.clone())?;
    let mut marked = claim.started(eid);
    let r = svc.pc.set_online(&p.name);
    let after = svc.pc.read();
    let now_offline = match &after.list {
        List::Printers(v) => v.iter().find(|x| x.name == p.name).map(Printer::work_offline),
        _ => None,
    };
    let shown = quoted(&p.name);
    let (state, note, failure) = match r {
        Ok(()) if now_offline == Some(true) => ("done", format!("Done, but Windows still has {shown} set to use offline."), None),
        Ok(()) => ("done", format!("{shown} is no longer set to use offline."), None),
        Err(ERROR_ACCESS_DENIED) => ("refused", "Not done: Windows refused it without administrator rights.".to_string(), Some(Failure::refused("Windows refused it to this account without administrator rights, so nothing was changed.", "needs_admin"))),
        Err(c) => ("failed", format!("Setting it online failed: {}.", code_words(c)), Some(Failure::new("io", "Windows did not set the printer online; detail says why.").with_detail(code_words(c)))),
    };
    let written = journal_outcome(svc, Entry { id: eid, state: state.into(), note: crate::text::clean_max(&note, 300), ..entry });
    marked &= claim.done(eid, state);
    head.push(("entry".into(), J::from(eid)));
    head.push(("state".into(), J::from(state)));
    head.push(("plan_marked".into(), J::from(marked)));
    let summary = match (state, now_offline) {
        ("done", Some(true)) => format!("Use online was done for {shown}, but Windows still has it set to use offline."),
        ("done", _) => format!("Use online: {shown} is no longer set to use offline."),
        ("refused", _) => format!("Not done: Windows refused to set {shown} online without administrator rights."),
        _ => format!("Not done: Windows did not set {shown} online."),
    };
    let result = J::result(summary, vec![("applied", J::Obj(head)), ("work_offline", J::from(now_offline)), ("journal_written", J::from(written)), ("withheld", core::withheld(false, &[]))]);
    let error = failure.or_else(|| (!written).then(|| Failure::new("partial", "The change was made, but its outcome could not be written to the journal: the entry stays pending until the next plan, apply or test-page settles it.").with_state("journal_unavailable")));
    Ok(Outcome { result: Some(result), error })
}

/// clear-my-jobs: each planned job judged again against the queue as it is now (still there,
/// still exactly as planned, still this account's), the pending entry, one delete per job that
/// passed, the outcome. On a connection the queue is the one the PC sharing it handed over, and
/// the deletes go to it through Windows, as the window's Clear my jobs sends them.
#[allow(clippy::too_many_arguments)]
fn apply_jobs(svc: &Services, plan: &PlanFile, p: &Printer, snap: &Snapshot, me: &Me, elevated: bool, claim: &mut Claim, mut head: Vec<(String, J)>) -> Result<Outcome<J>, Failure> {
    let queue = match snap.queues.get(&p.name) {
        Some(Ok(q)) => q,
        _ if checkup_code(snap, p) == Some(ERROR_ACCESS_DENIED) => return Err(Failure::refused("Windows lets only an administrator read that queue, so nothing was changed.", "needs_admin")),
        _ => return Err(Failure::new("io", "The printer's queue could not be read, so nothing was changed.")),
    };
    let mut rows: HashMap<u32, (&'static str, Option<&'static str>)> = HashMap::new();
    let mut todo: Vec<u32> = Vec::new();
    for b in &plan.jobs {
        let Some(j) = queue.iter().find(|j| j.id == b.id) else {
            rows.insert(b.id, ("gone", None));
            continue;
        };
        let differs = if fnv(&units_of(&j.document)) != b.document {
            Some("document")
        } else if j.owner != b.owner || j.machine != b.machine {
            Some("owner")
        } else if j.submitted != b.submitted {
            Some("submitted")
        } else if j.size != b.size {
            Some("size")
        } else if j.status != b.status {
            Some("status")
        } else {
            None
        };
        if let Some(why) = differs {
            rows.insert(b.id, ("changed", Some(why)));
            continue;
        }
        match owned(j, me, || svc.pc.job_owner(&p.name, j.id), elevated) {
            Owned::Mine(sid) if sid == b.sid => todo.push(b.id),
            Owned::Mine(_) | Owned::Other => {
                rows.insert(b.id, ("changed", Some("not_mine")));
            }
            Owned::Unconfirmed => {
                rows.insert(b.id, ("not_done", Some("not_confirmed")));
            }
        }
    }
    let shown = quoted(&p.name);
    let mut eid = None;
    let mut written = true;
    let mut marked = true;
    let mut deleted = 0usize;
    if !todo.is_empty() {
        let entry = Entry {
            at: svc.now() / 1000,
            fix: "jobs-delete".into(),
            printer: p.name_string(),
            old: map_of(&[("count", todo.len().to_string()), ("jobs", todo.iter().map(u32::to_string).collect::<Vec<_>>().join(",")), ("plan", plan.id.clone()), ("plan_digest", plan.digest.clone())]),
            // `count` is the words the window's History drops into "Deleted {count} of your own
            // jobs" whatever the state: "up to N" while pending, the exact number at
            // the outcome; the plain planned number is in `planned`, which the window ignores.
            new: map_of(&[("count", format!("up to {}", todo.len())), ("planned", todo.len().to_string())]),
            state: "pending".into(),
            owner: crate::journal::Owner::me(),
            ..Entry::default()
        };
        let id = journal_pending(svc, entry.clone())?;
        marked = claim.started(id);
        eid = Some(id);
        for jid in &todo {
            let r = svc.pc.delete_job(&p.name, *jid);
            rows.insert(
                *jid,
                match r {
                    Ok(()) => {
                        deleted += 1;
                        ("done", None)
                    }
                    Err(ERROR_INVALID_PARAMETER) => ("gone", None),
                    Err(ERROR_ACCESS_DENIED) => ("not_done", Some("denied")),
                    Err(_) => ("not_done", Some("failed")),
                },
            );
        }
        let state = if deleted == todo.len() { "done" } else { "failed" };
        let note = if deleted == todo.len() { format!("Deleted {deleted} of your own jobs from {shown}.") } else { format!("Deleted {deleted} of {} of your own jobs from {shown}; the others could not be deleted.", todo.len()) };
        written = journal_outcome(svc, Entry { id, state: state.into(), note: crate::text::clean_max(&note, 300), new: map_of(&[("count", deleted.to_string()), ("planned", todo.len().to_string())]), ..entry });
        marked &= claim.done(id, state);
    }
    let planned = plan.jobs.len();
    let row_list: Vec<J> = plan.jobs.iter().map(|b| {
        let (outcome, reason) = rows.get(&b.id).copied().unwrap_or(("not_done", Some("failed")));
        obj! { "id" => b.id, "outcome" => outcome, "reason" => reason }
    }).collect();
    let state = if deleted == planned {
        "done"
    } else if deleted > 0 {
        "partial"
    } else if todo.is_empty() {
        "changed"
    } else if rows.values().any(|r| r.1 == Some("denied")) {
        "refused"
    } else {
        "failed"
    };
    head.push(("entry".into(), J::from(eid)));
    head.push(("state".into(), J::from(state)));
    head.push(("plan_marked".into(), J::from(marked)));
    let left = planned - deleted;
    let summary = if deleted == planned {
        format!("Deleted {} of this account's jobs from {shown}.", deleted)
    } else {
        format!("Deleted {deleted} of the {planned} planned jobs from {shown}; {} not deleted (rows say why).", crate::text::count(left, "job was", "jobs were"))
    };
    let result = J::result(summary, vec![("applied", J::Obj(head)), ("rows", J::Arr(row_list)), ("rows_total", J::from(planned)), ("journal_written", J::from(written)), ("withheld", core::withheld(false, &[]))]);
    let error = match state {
        "done" if written => None,
        "done" => Some(Failure::new("partial", "The jobs were deleted, but the outcome could not be written to the journal: the entry stays pending until the next plan, apply or test-page settles it.").with_state("journal_unavailable")),
        "partial" => Some(Failure::new("partial", "Some planned jobs were deleted and some were not; rows say which.")),
        "changed" => Some(Failure::new("changed", "None of the planned jobs is still as the plan saw it, so nothing was deleted.").with_state("nothing_changed")),
        "refused" => Some(Failure::refused("Windows refused to delete the planned jobs to this account, so nothing was deleted.", "needs_admin")),
        _ => Some(Failure::new("io", "No planned job could be deleted; rows say why.")),
    };
    Ok(Outcome { result: Some(result), error })
}

/// An administrator fix: the window's own run (`run_fix`) on what the plan was planned on, the
/// plan's id and digest in its journal entry, the plan's marks around it.
fn apply_admin(svc: &Services, plan: &PlanFile, p: Option<&Printer>, claim: &mut Claim, mut head: Vec<(String, J)>) -> Result<Outcome<J>, Failure> {
    let kind = plan_kind(plan).ok_or_else(|| Failure::refused("That plan is damaged or was changed by hand, so nothing was changed.", "plan_damaged"))?;
    let sink = CliSink::new(svc, Some((plan.id.clone(), plan.digest.clone())));
    let port = p.map(|p| p.first_port().to_string()).unwrap_or_default();
    let entries = journal_for_change(svc)?;
    let ran = run_fix(svc, entries, &kind, p.map(|p| p.name.as_slice()), &port, plan.sharing.as_deref(), &plan.old_address, &plan.device, &sink)?;
    let mut marked = true;
    if let Some(e) = ran.entry {
        marked = claim.started(e);
        marked &= claim.done(e, &ran.state);
    }
    // A fix that was done is recorded in the administrator-only store by its journal entry, so an
    // undo later rests on that record, never on the journal's word alone.
    let recorded = ran.state == "done" && ran.outcome.as_ref().is_some_and(|e| Some(e.id) == ran.entry && record_fix(svc, e));
    let state = ran_state(&ran);
    head.push(("entry".into(), J::from(ran.entry)));
    head.push(("state".into(), J::from(state)));
    head.push(("plan_marked".into(), J::from(marked)));
    head.push(("undo_record".into(), J::from(recorded)));
    let what = match p {
        Some(p) => format!("{} on {}", plan.fix, quoted(&p.name)),
        None => plan.fix.clone(),
    };
    let summary = match state {
        "done" => format!("Applied {what}: done (note says what is true now)."),
        "changed" => format!("Not done: {what}: Windows is not what the plan saw any more (note says what)."),
        "refused" => format!("Not done: {what}: the helper's own check refused it (note says why)."),
        "unknown" => format!("{what}: the step did not finish within its time, so whether it went through is not known."),
        _ => format!("Not done: {what} failed (note says why)."),
    };
    let result = J::result(
        summary,
        vec![
            ("applied", J::Obj(head)),
            ("note", J::Str(said(&ran.words, 400))),
            ("background", J::from(ran.background.clone())),
            ("journal_written", J::from(ran.written)),
            ("withheld", core::withheld(false, &[])),
        ],
    );
    Ok(Outcome { result: Some(result), error: ran_error(&ran) })
}

/// The fix of journal entry `e` recorded in the administrator-only store (`fix-<id>`, the SHA-256
/// of the outcome entry the sink itself wrote). False when it could not be.
fn record_fix(svc: &Services, e: &Entry) -> bool {
    let Some(sha) = entry_digest(e) else { return false };
    svc.pc.record_put(&fix_record(e.id), &bound_value(&sha, svc.now())).is_ok()
}

// ---------- undo ----------

fn undo_cmd(entry: u64, svc: &Services) -> Outcome<J> {
    match undo_run(entry, svc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

/// `undo <entry>`: the window's Journal Undo. The entry must be this PC's and still undoable
/// against a fresh read (`journal::undo`, the window's own check); then, from an elevated shell,
/// the window's own run of `FixKind::Undo` (which checks again and journals the undo, and marks
/// the entry it undid). One undo of an entry at a time (`undo-<id>.lock` in the plans folder).
fn undo_run(id: u64, svc: &Services) -> Result<Outcome<J>, Failure> {
    let missing = || Failure::new("not_found", "The journal holds no fix of this PC with that id.").with_value(OsStr::new(&id.to_string()));
    let snap = svc.pc.read();
    settle_interrupted(svc, &snap);
    if svc.bound() {
        prune_records(svc);
    }
    let entries = journal_for_change(svc)?;
    let e = entries.iter().find(|x| x.id == id).cloned().ok_or_else(missing)?;
    if !spooler_up(&snap) {
        return Err(Failure::refused("The Print Spooler is not running, so nothing was undone.", "spooler_not_running"));
    }
    undo_check(&e, &entries, &snap).map_err(|w| Failure::refused("That fix cannot be undone now; detail has the window's words for why.", "cannot_undo").with_detail(said(&w, DESCR_CAP)))?;
    if !svc.admin() {
        return Err(Failure::refused("Undo needs administrator rights, and this shell is not elevated (or its token could not be told), so nothing was undone.", "needs_admin"));
    }
    // The elevated-shell rule: what an undo puts back comes from the journal, which any program of
    // the account can write; so the fix must be one this command line recorded in the
    // administrator-only store when it made it, and the entry must still be what it recorded.
    if !record_binds(svc, &fix_record(id), entry_digest(&e).as_deref()) {
        return Err(Failure::refused("VibePrint-cli.exe holds no administrator-side record of that fix as the journal has it (the window's own fixes are undone in the window), so nothing was undone.", "no_record"));
    }
    let plans = plans_folder(svc, true)?.ok_or_else(|| Failure::new("io", "VibePrint's plans folder could not be made, so nothing was undone."))?;
    let _lock = match plans.lock(&format!("undo-{id}.lock")) {
        Ok(l) => l,
        Err(guard::AtError::Busy) => return Err(Failure::new("busy", "Another undo of that entry is running, so nothing was undone.").with_state("running")),
        Err(e) => return Err(plans_at(e)),
    };
    let sink = CliSink::new(svc, None);
    let printer = (!e.printer.is_empty()).then(|| units_of(&e.printer));
    // The very entries checked above (the record bound THIS entry) are the ones the
    // window's run undoes from; the journal is not read again before the change.
    let ran = run_fix(svc, entries, &FixKind::Undo { entry: id }, printer.as_deref(), "", None, "", &std::collections::BTreeMap::new(), &sink)?;
    if ran.state == "done" {
        let _ = svc.pc.record_drop(&fix_record(id));
    }
    let state = ran_state(&ran);
    let fix = HISTORY_FIXES.iter().find(|f| **f == e.fix && **f != "other").copied().unwrap_or("other");
    let mut undone: Vec<(String, J)> = vec![("entry".into(), J::from(id)), ("fix".into(), J::from(fix))];
    match &printer {
        Some(u) => undone.extend(printer_pairs(u)),
        None => undone.push(("printer".into(), J::Null)),
    }
    undone.push(("undo_entry".into(), J::from(ran.entry)));
    undone.push(("state".into(), J::from(state)));
    let summary = match state {
        "done" => format!("Undone: {fix} (entry {id}); the journal marks it undone."),
        "changed" => format!("Not undone: {fix} (entry {id}): what it set changed since (note says what)."),
        "refused" => format!("Not undone: {fix} (entry {id}): the helper's own check refused it (note says why)."),
        "unknown" => format!("{fix} (entry {id}): the undo did not finish within its time, so whether it went through is not known."),
        _ => format!("Not undone: {fix} (entry {id}) failed (note says why)."),
    };
    let result = J::result(summary, vec![("undone", J::Obj(undone)), ("note", J::Str(said(&ran.words, 400))), ("journal_written", J::from(ran.written)), ("withheld", core::withheld(false, &[]))]);
    Ok(Outcome { result: Some(result), error: ran_error(&ran) })
}

// ---------- test-page ----------

/// Words that make a driver or a port monitor a virtual printer's, whatever its port: the
/// window's `ports::classify` list (pdf, xps document writer, onenote, fax; a monitor's virtual)
/// with send to, print to, image writer and document writer added. Matched case-blind.
const VIRTUAL_WORDS: &[&str] = &["pdf", "xps document writer", "onenote", "fax", "send to", "print to", "image writer", "document writer"];

/// The printer's driver or its port's monitor names a virtual printer (`VIRTUAL_WORDS`; a monitor
/// also by "virtual").
fn virtual_driver(driver: &str, monitor: &str) -> bool {
    let (d, m) = (driver.to_lowercase(), monitor.to_lowercase());
    VIRTUAL_WORDS.iter().any(|w| d.contains(w) || m.contains(w)) || m.contains("virtual")
}

/// Pages per printer and per port in 24 hours at most.
const PAGE_DAY_MAX: usize = 12;
const DAY_MS: i64 = 86_400_000;

/// The test page's daily ceiling (kept as built): under `cli-page.lock`, the record
/// `cli-page-floor.json` (each key with the times of its pages in the last 24 hours) read through
/// the data folder held as itself; refused `too_soon` when any key has had 12 in the last 24
/// hours (`retry_after_ms`); otherwise this page is recorded under every key and written before
/// the lock is handed back, so a killed command counts too. A record of the older shape (one time
/// per key) reads as that one time.
fn take_page_floor(svc: &Services, keys: &[String]) -> Result<NetLock, Failure> {
    svc.make_data_root()?;
    let own = guard::own_folder(&svc.paths.local_data, &[], true).map_err(folder_refused)?;
    let lock = match own.lock(PAGE_LOCK) {
        Ok(l) => l,
        Err(guard::AtError::Busy) => return Err(Failure::new("busy", "Another VibePrint command line is printing a test page right now, so nothing was sent.").with_state("in_use")),
        Err(e) => return Err(at_refused(e)),
    };
    let bytes = read_floor_in(&own, PAGE_FILE)?;
    let now = svc.now();
    let raw: std::collections::BTreeMap<String, serde_json::Value> = serde_json::from_slice(&bytes).unwrap_or_default();
    let mut record: std::collections::BTreeMap<String, Vec<i64>> = raw
        .into_iter()
        .map(|(k, v)| {
            let mut times: Vec<i64> = match v {
                serde_json::Value::Number(n) => n.as_i64().into_iter().collect(),
                serde_json::Value::Array(a) => a.iter().filter_map(serde_json::Value::as_i64).collect(),
                _ => Vec::new(),
            };
            times.retain(|t| *t <= now && now - *t < DAY_MS);
            times.sort_unstable();
            (k, times)
        })
        .filter(|(_, t)| !t.is_empty())
        .collect();
    let mut wait = 0i64;
    for k in keys {
        let times = record.get(k).map(Vec::as_slice).unwrap_or_default();
        if times.len() >= PAGE_DAY_MAX {
            wait = wait.max(times[times.len() - PAGE_DAY_MAX] + DAY_MS - now);
        }
    }
    if wait > 0 {
        return Err(Failure::new("busy", "12 test pages went to that printer or its port in the last 24 hours, so nothing was sent this time.").with_state("too_soon").with_items(vec![obj! { "retry_after_ms" => wait as u64 }]));
    }
    for k in keys {
        record.entry(k.clone()).or_default().push(now);
    }
    own.write(PAGE_FILE, &serde_json::to_vec(&record).unwrap_or_default(), true).map_err(at_refused)?;
    Ok(NetLock { _lock: lock, _folder: own })
}

fn test_page_cmd(name: &[u16], svc: &Services) -> Outcome<J> {
    match test_page_run(name, svc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

fn test_page_run(name: &[u16], svc: &Services) -> Result<Outcome<J>, Failure> {
    let snap = svc.pc.read();
    settle_interrupted(svc, &snap);
    if svc.bound() {
        prune_records(svc);
    }
    if !spooler_up(&snap) {
        return Err(Failure::refused("The Print Spooler is not running, so nothing was sent.", "spooler_not_running"));
    }
    let p = pick_one(&snap, name)?;
    if is_connection(&p) {
        return Err(Failure::refused("That printer is a connection to another PC's printer, where the window prints no test page either; nothing was sent.", "needs_window"));
    }
    // A real device only, told by its port and driver as the window tells them (`ports::classify`).
    let Some(port) = checkup::port_of(&snap, &p).cloned() else { return Err(Failure::refused("That printer's port is not in Windows' list of ports, so nothing was sent.", "no_port")) };
    let kind = checkup::kind_of(&snap, &p);
    match kind {
        Kind::Wsd | Kind::Tcp | Kind::Ipp | Kind::Usb | Kind::Cable => {}
        Kind::Virtual => return Err(Failure::refused("That printer writes a file or asks where to (a virtual printer), so nothing was sent.", "virtual_printer")),
        Kind::Cloud => return Err(Failure::refused("That printer is a cloud printer, so nothing was sent.", "cloud_printer")),
        Kind::Shared => return Err(Failure::refused("That printer is a connection to another PC's printer, where the window prints no test page either; nothing was sent.", "needs_window")),
        Kind::Other => return Err(Failure::refused("That printer's port is of a kind VibePrint does not know, so nothing was sent.", "not_a_device")),
    }
    // A fax, PDF, XPS or similar driver (or monitor) on a real device's port too
    // (`classify` decides by the port first): such a driver may open a dialog.
    if virtual_driver(&p.driver, &port.monitor) {
        return Err(Failure::refused("That printer writes a file, sends a fax or asks where to (a virtual printer by its driver), so nothing was sent.", "virtual_printer"));
    }
    // The daily ceiling, by the printer and by its port, recorded before the page is sent: a
    // killed command counts too.
    let _floor = take_page_floor(svc, &[format!("page:{}", fnv(&p.name)), format!("port:{}", p.first_port().to_lowercase())])?;
    let now = svc.now();
    let entry = Entry { at: now / 1000, fix: "test-page".into(), printer: p.name_string(), state: "pending".into(), owner: crate::journal::Owner::me(), ..Entry::default() };
    let eid = journal_pending(svc, entry.clone())?;
    // The window's page, word for word (`fixes::run`'s TestPage step): nothing of the caller's.
    let address = match crate::ports::address(kind, &port) {
        Address::Ip(ip) => ip.to_string(),
        Address::Host(h) => h,
        _ => String::new(),
    };
    let when = crate::host::date_time(now / 1000, i64::from((svc.offset)(now / 1000).unwrap_or(0)) * 60);
    let lines = crate::testpage::lines(&p.display(), &p.driver, p.first_port(), &address, &svc.pc.me().computer, &when);
    let (tx, rx) = channel();
    let (pc, units) = (svc.pc.clone(), p.name.clone());
    let _ = std::thread::Builder::new().spawn(move || {
        let _ = tx.send(pc.test_page(&units, &lines));
    });
    let shown = quoted(&p.name);
    let (state, note, job, failure) = match rx.recv_timeout(Duration::from_millis(svc.limits.page_ms)) {
        Ok(Ok(job)) => ("done", format!("The test page went to {shown} (job {job})."), Some(job), None),
        Ok(Err(e)) => ("failed", format!("Printing a test page failed: {}.", crate::text::clean_max(&e, 200)), None, Some(Failure::new("io", "The test page was not printed; detail says why.").with_detail(said(&e, 300)))),
        Err(_) => ("unknown", "Printing a test page: the printer's driver did not finish in time, so whether the page went is not known.".to_string(), None, Some(Failure::new("partial", "The printer's driver did not finish the test page within its time, so whether it went is not known.").with_state("deadline"))),
    };
    let mut new = std::collections::BTreeMap::new();
    if let Some(j) = job {
        new.insert("job".to_string(), j.to_string());
    }
    let written = journal_outcome(svc, Entry { id: eid, state: state.into(), note: crate::text::clean_max(&note, 300), new, ..entry });
    let summary = match job {
        Some(j) => format!("The test page was handed to the spooler for {shown} as job {j}; whether it came out of the printer is not known here."),
        None if state == "unknown" => format!("The test page for {shown} did not finish within its time; whether it reached the spooler is not known."),
        None => format!("The test page was not printed on {shown}."),
    };
    let mut rest: Vec<(String, J)> = vec![("summary".into(), J::Str(summary))];
    rest.extend(printer_pairs(&p.name));
    rest.push(("queued".into(), J::from(job.is_some())));
    rest.push(("job".into(), J::from(job)));
    rest.push(("entry".into(), J::from(eid)));
    rest.push(("journal_written".into(), J::from(written)));
    let error = failure.or_else(|| (!written).then(|| Failure::new("partial", "The page was handed to the spooler, but the outcome could not be written to the journal: the entry stays pending until the next plan, apply or test-page settles it.").with_state("journal_unavailable")));
    Ok(Outcome { result: Some(J::Obj(rest)), error })
}

// ---------- the dev seam: a fake PC in a file (dev-hooks builds only) ----------

/// Live checks of the writers never touch a real printer (BRIEF-WRITER, "Testing a writer"): in a
/// dev-hooks build, VIBEPRINT_DEV_PC names a JSON file in the checker's scratch folder that stands
/// in for this PC as `Pc`, reads and writes alike: its printers (name, port, monitor, driver,
/// attributes, status, a connection or not, a WSD device's address), their jobs (owner, PC, SID,
/// size, submitted, status), its ports beside the printers', its installed drivers, the Print
/// Spooler's state, the devices that answer on its make-believe network, and who this account is.
/// `set_online`, `delete_job` and `test_page` are applied to that file's state, and so is every
/// administrator step: the helper's own job function (`helper::work`) runs over the file's state
/// as its spooler (`FileSpool`, a `helper::Spool`), so the real job code, its checks and its
/// answer frames are what a live check exercises; every change is recorded in `calls`. With the
/// seam no call reaches the spooler, a service or the network: `net` answers from the file's
/// `devices` and sends nothing (a host name is never looked up), the adapters are the file's own
/// list (none when it lists none). A `pause` holds a change before or after it is made, or with the
/// spooler stopped inside a restart (`spooler_stopped`), so a kill test can stop the exe in each
/// place. Without the seam (or without VIBEPRINT_DEV_HOME) a dev-hooks build changes nothing
/// (`Services::writes`). The module is compiled only with the dev-hooks feature (tests/pe.rs: a
/// shipped exe holds none of its names).
#[cfg(feature = "dev-hooks")]
pub mod seam {
    use super::{Me, Pc, Services};
    use crate::checkup::Snapshot;
    use crate::helper::{Job, Local, Params, PortConfig, Spool};
    use crate::net::{Adapter, Mac};
    use crate::ports::{Port, TcpConfig, WsdDevice};
    use crate::printers::ATTR_WORK_OFFLINE as WORK_OFFLINE;
    use crate::printers::{List, Printer, Read, Spooler};
    use crate::probe::{Net, Ping, PortState};
    use crate::queue::Job as QJob;
    use serde::{Deserialize, Serialize};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// The fake PC, as its file holds it.
    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(default)]
    pub struct World {
        /// This PC's MachineGuid as the journal keys it (None: the real one).
        pub machine: Option<String>,
        /// The token's elevation (None: the real token's).
        pub elevated: Option<bool>,
        pub user: String,
        pub sid: Option<String>,
        pub computer: String,
        /// "running" (or empty), "stopped", "disabled"; anything else unknown.
        pub spooler: String,
        pub printers: Vec<FakePrinter>,
        /// Ports beside the ones the printers' own fields make (a port a switch left behind, one
        /// a job made); a port named here is this one, whatever a printer's fields say.
        pub ports: Vec<FakePort>,
        /// The installed printer drivers.
        pub drivers: Vec<String>,
        /// The devices that answer on the make-believe network (no packet is ever sent).
        pub devices: Vec<FakeDevice>,
        /// The up IPv4 adapters the own-network rule judges by (none: no own network).
        pub adapters: Vec<FakeAdapter>,
        pub pause: Option<Pause>,
        /// The administrator-only record store's values (`HKLM\SOFTWARE\VibePrint\Companion` on a
        /// real PC); written only while `elevated` is true, as on a real PC.
        pub hklm: std::collections::BTreeMap<String, String>,
        /// Every change asked of the fake PC, in order.
        pub calls: Vec<serde_json::Value>,
        pub next_job: u32,
    }

    /// An adapter as `net::Adapter` has it (Ethernet is if_type 6, Wi-Fi 71).
    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(default)]
    pub struct FakeAdapter {
        pub name: String,
        pub addr: String,
        pub prefix: u8,
        pub desc: String,
        pub if_type: u32,
        pub hardware: bool,
    }

    /// Hold a change `ms` long at `at`: "before_change", "after_change", or "spooler_stopped".
    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(default)]
    pub struct Pause {
        pub at: String,
        pub ms: u64,
    }

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(default)]
    pub struct FakePrinter {
        pub name: String,
        pub port: String,
        pub monitor: String,
        /// A Standard TCP/IP port's address.
        pub host: String,
        /// The SNMP check of that port.
        pub snmp: bool,
        /// A WSD port's device address.
        pub wsd_ip: String,
        pub driver: String,
        pub status: u32,
        pub attributes: u32,
        pub connection: bool,
        pub server: String,
        pub default: bool,
        /// Windows' answer to use-online and to a delete (an error code), and a test page's error.
        pub refuse_online: Option<u32>,
        pub refuse_delete: Option<u32>,
        pub page_error: Option<String>,
        pub jobs: Vec<FakeJob>,
    }

    /// A port as the file holds it (a Standard TCP/IP port's settings when `monitor` is that).
    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(default)]
    pub struct FakePort {
        pub name: String,
        pub monitor: String,
        pub host: String,
        pub protocol: u32,
        pub port_number: u32,
        pub queue: String,
        pub snmp: bool,
        pub community: String,
    }

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(default)]
    pub struct FakeJob {
        pub id: u32,
        pub document: String,
        pub owner: String,
        pub machine: String,
        pub sid: Option<String>,
        pub size: u64,
        pub submitted: i64,
        pub status: u32,
        pub total_pages: u32,
        pub pages_printed: u32,
        pub position: u32,
    }

    /// A device on the make-believe network: what it answers when asked (no packet is sent).
    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(default)]
    pub struct FakeDevice {
        pub ip: String,
        /// The TCP ports that answer (9100, 515, 631).
        pub ports: Vec<u16>,
        /// What it says it is (IPP's make and model when 631 answers, SNMP's sysDescr when `snmp`).
        pub model: String,
        pub snmp: bool,
        /// Its hardware address ("1C:7D:22:A1:B2:C3").
        pub mac: String,
    }

    /// The fake PC in its file.
    pub struct FilePc {
        file: PathBuf,
    }

    /// The fake PC in place of this PC, when both VIBEPRINT_DEV_PC and VIBEPRINT_DEV_HOME are set:
    /// its reads and writes, its MachineGuid and elevation where the file gives them, and the
    /// writers allowed. Otherwise the writers refuse (`writes` false) and the readers read this PC.
    pub fn fit(s: &mut Services, file: Option<PathBuf>, home: bool) {
        match file {
            Some(f) if home => {
                let pc = FilePc { file: f };
                let w = pc.load();
                if let Some(m) = w.machine {
                    s.machine = m;
                }
                if let Some(e) = w.elevated {
                    s.elevated = Some(e);
                    s.protect_system = e;
                }
                s.pc = Arc::new(pc);
                s.writes = true;
            }
            _ => s.writes = false,
        }
    }

    impl FilePc {
        fn load(&self) -> World {
            std::fs::read(&self.file).ok().filter(|b| b.len() <= 4 << 20).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_else(|| World { spooler: "unreadable".into(), ..World::default() })
        }

        /// `f` on the file's state, written back whole (a temporary file renamed over it), under a
        /// lock file beside it so two exes never lose each other's change.
        fn change<R>(&self, f: impl FnOnce(&mut World) -> R) -> R {
            let lock = PathBuf::from(format!("{}.lock", self.file.display()));
            let t0 = Instant::now();
            loop {
                match std::fs::OpenOptions::new().write(true).create_new(true).open(&lock) {
                    Ok(_) => break,
                    Err(_) if t0.elapsed() > Duration::from_secs(10) => {
                        // A lock left by a killed exe.
                        let _ = std::fs::remove_file(&lock);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
            let mut w = self.load();
            let r = f(&mut w);
            let tmp = PathBuf::from(format!("{}.{}.tmp", self.file.display(), super::this_pid()));
            if std::fs::write(&tmp, serde_json::to_vec_pretty(&w).unwrap_or_default()).is_ok() {
                let _ = std::fs::rename(&tmp, &self.file);
            }
            let _ = std::fs::remove_file(&lock);
            r
        }

        fn pause(&self, at: &str) {
            if let Some(p) = self.load().pause.filter(|p| p.at == at) {
                std::thread::sleep(Duration::from_millis(p.ms.min(600_000)));
            }
        }
    }

    fn units(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    /// Every port of the fake PC: the file's own first, then the ones its printers' fields make
    /// (a TCP/IP port to `host`, a WSD port to `wsd_ip`), each name once.
    pub fn all_ports(w: &World) -> Vec<FakePort> {
        let mut out: Vec<FakePort> = w.ports.clone();
        for f in &w.printers {
            if f.port.is_empty() || f.monitor.is_empty() || out.iter().any(|p| p.name.eq_ignore_ascii_case(&f.port)) {
                continue;
            }
            out.push(FakePort { name: f.port.clone(), monitor: f.monitor.clone(), host: f.host.clone(), protocol: 1, port_number: 9100, queue: String::new(), snmp: f.snmp, community: if f.snmp { "public".into() } else { String::new() } });
        }
        out
    }

    fn tcp_of(p: &FakePort) -> Option<TcpConfig> {
        (p.monitor == crate::ports::MONITOR_TCP).then(|| TcpConfig { host_name: p.host.clone(), protocol: p.protocol.max(1), port_number: if p.port_number == 0 { 9100 } else { p.port_number }, queue: p.queue.clone(), snmp: p.snmp, community: p.community.clone(), snmp_index: u32::from(p.snmp), ..TcpConfig::default() })
    }

    /// The file's state as one read of the spooler (`checkup::read_now`'s shape: a connection's
    /// queue as its server would hand it over, no driver of its own).
    pub fn snapshot(w: &World) -> Snapshot {
        let spooler = match w.spooler.as_str() {
            "" | "running" => Spooler::Running,
            "stopped" => Spooler::Stopped,
            "disabled" => Spooler::Disabled,
            s => Spooler::Unknown(format!("the fake PC says {s}")),
        };
        if !spooler.running() {
            return Snapshot { spooler, list: List::NoSpooler, ..Snapshot::default() };
        }
        let mut snap = Snapshot { spooler, ..Snapshot::default() };
        let ports = all_ports(w);
        let mut printers = Vec::new();
        for f in &w.printers {
            let name = units(&f.name);
            printers.push(Printer { name: name.clone(), port: f.port.clone(), driver: f.driver.clone(), server: f.server.clone(), status: f.status, attributes: f.attributes, jobs: f.jobs.len() as u32, default: f.default, connection: f.connection, read: Read::Ok, ..Printer::default() });
            if let Some(p) = ports.iter().find(|p| p.name.eq_ignore_ascii_case(&f.port))
                && !snap.ports.iter().any(|x: &Port| x.name.eq_ignore_ascii_case(&p.name))
            {
                let wsd = (p.monitor == crate::ports::MONITOR_WSD).then(|| WsdDevice { ips: w.printers.iter().filter(|x| x.port.eq_ignore_ascii_case(&p.name)).filter_map(|x| x.wsd_ip.parse().ok()).collect(), mac: None, uuid: String::new(), ipp_url: None, present: true });
                snap.ports.push(Port { name: p.name.clone(), monitor: p.monitor.clone(), description: String::new(), tcp: tcp_of(p), wsd });
            }
            let jobs = f
                .jobs
                .iter()
                .map(|j| QJob {
                    id: j.id,
                    document: j.document.clone(),
                    owner: j.owner.clone(),
                    machine: j.machine.clone(),
                    pages_printed: j.pages_printed,
                    total_pages: j.total_pages,
                    size: j.size,
                    status: j.status,
                    status_text: String::new(),
                    submitted: j.submitted,
                    position: j.position,
                    mine: !w.user.is_empty() && j.owner.eq_ignore_ascii_case(&w.user),
                })
                .collect();
            snap.queues.insert(name.clone(), Ok(jobs));
            if f.connection {
                continue;
            }
            snap.drivers.insert(name, Ok(crate::drivers::Driver { name: f.driver.clone(), ..crate::drivers::Driver::default() }));
        }
        snap.list = List::Printers(printers);
        snap
    }

    /// A network that sends nothing: it answers from the file's `devices` only.
    pub struct FileNet {
        devices: Vec<FakeDevice>,
    }

    impl FileNet {
        fn device(&self, ip: IpAddr) -> Option<&FakeDevice> {
            self.devices.iter().find(|d| d.ip.parse::<IpAddr>().ok() == Some(ip))
        }
    }

    impl Net for FileNet {
        fn ping(&self, ip: IpAddr) -> Ping {
            Ping { sent: 3, replies: if self.device(ip).is_some() { vec![900, 1000, 1100] } else { Vec::new() }, error: None }
        }
        fn connect(&self, a: SocketAddr, _: Duration) -> PortState {
            match self.device(a.ip()) {
                Some(d) if d.ports.contains(&a.port()) => PortState::Open,
                Some(_) => PortState::Closed,
                None => PortState::Silent,
            }
        }
        fn ipp(&self, a: SocketAddr, _: &str) -> crate::ipp::Outcome {
            match self.device(a.ip()) {
                Some(d) if d.ports.contains(&631) && !d.model.is_empty() => crate::ipp::Outcome::Answered(crate::ipp::Attrs { state: Some(3), make_model: Some(d.model.clone()), ..crate::ipp::Attrs::default() }),
                _ => crate::ipp::Outcome::NoAnswer("the dev seam sends nothing".into()),
            }
        }
        fn snmp(&self, a: SocketAddr, _: &str) -> crate::snmp::Outcome {
            match self.device(a.ip()) {
                Some(d) if d.snmp => crate::snmp::Outcome::Answered(crate::snmp::Answer { descr: Some(d.model.clone()), status: Some(3), ..crate::snmp::Answer::default() }),
                _ => crate::snmp::Outcome::Silent,
            }
        }
        fn arp(&self, ip: Ipv4Addr) -> Option<Mac> {
            self.device(IpAddr::V4(ip)).and_then(|d| crate::net::parse_mac(&d.mac))
        }
        fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
            Err(format!("{host} was not looked up (the dev seam sends nothing)"))
        }
    }

    fn now_s() -> i64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64 / 1000)
    }

    impl Pc for FilePc {
        fn read(&self) -> Snapshot {
            snapshot(&self.load())
        }
        fn net(&self) -> Arc<dyn Net> {
            Arc::new(FileNet { devices: self.load().devices })
        }
        fn adapters(&self) -> Result<Vec<Adapter>, String> {
            let w = self.load();
            Ok(w.adapters
                .iter()
                .enumerate()
                .filter_map(|(i, a)| Some(Adapter { index: i as u32 + 1, name: a.name.clone(), addr: a.addr.parse().ok()?, prefix: a.prefix.min(32), metric: 10, desc: a.desc.clone(), if_type: a.if_type, hardware: a.hardware }))
                .collect())
        }
        fn me(&self) -> Me {
            let w = self.load();
            Me { user: w.user, sid: w.sid, computer: w.computer }
        }
        fn job_owner(&self, printer: &[u16], id: u32) -> Result<Option<String>, u32> {
            let name = String::from_utf16_lossy(printer);
            let w = self.load();
            let p = w.printers.iter().find(|p| p.name == name).ok_or(1801u32)?;
            p.jobs.iter().find(|j| j.id == id).map(|j| j.sid.clone()).ok_or(87)
        }
        fn set_online(&self, printer: &[u16]) -> Result<(), u32> {
            self.pause("before_change");
            let name = String::from_utf16_lossy(printer);
            let r = self.change(|w| {
                let r = match w.printers.iter_mut().find(|p| p.name == name) {
                    None => Err(1801),
                    Some(p) => match p.refuse_online {
                        Some(c) => Err(c),
                        None => {
                            p.attributes &= !WORK_OFFLINE;
                            Ok(())
                        }
                    },
                };
                w.calls.push(serde_json::json!({ "call": "SetPrinterW", "printer": name, "level": 2, "cleared": WORK_OFFLINE, "error": r.err() }));
                r
            });
            self.pause("after_change");
            r
        }
        fn delete_job(&self, printer: &[u16], id: u32) -> Result<(), u32> {
            self.pause("before_change");
            let name = String::from_utf16_lossy(printer);
            let r = self.change(|w| {
                let r = match w.printers.iter_mut().find(|p| p.name == name) {
                    None => Err(1801),
                    Some(p) => match (p.refuse_delete, p.jobs.iter().position(|j| j.id == id)) {
                        (_, None) => Err(87),
                        (Some(c), _) => Err(c),
                        (None, Some(k)) => {
                            p.jobs.remove(k);
                            Ok(())
                        }
                    },
                };
                w.calls.push(serde_json::json!({ "call": "SetJobW", "printer": name, "job": id, "command": "JOB_CONTROL_DELETE", "error": r.err() }));
                r
            });
            self.pause("after_change");
            r
        }
        fn test_page(&self, printer: &[u16], lines: &[String]) -> Result<u32, String> {
            self.pause("before_change");
            let name = String::from_utf16_lossy(printer);
            let n = lines.len();
            let r = self.change(|w| {
                let (user, machine) = (w.user.clone(), format!("\\\\{}", w.computer));
                let next = w.next_job.max(1000);
                let r = match w.printers.iter_mut().find(|p| p.name == name) {
                    None => Err("the printer's driver did not open (the fake PC has no such printer)".to_string()),
                    Some(p) => match &p.page_error {
                        Some(e) => Err(e.clone()),
                        None => {
                            let position = p.jobs.len() as u32 + 1;
                            p.jobs.push(FakeJob { id: next, document: super::PAGE_DOCUMENT.into(), owner: user, machine, sid: None, size: 4096, submitted: now_s(), status: 0, total_pages: 1, pages_printed: 0, position });
                            Ok(next)
                        }
                    },
                };
                if r.is_ok() {
                    w.next_job = next + 1;
                }
                w.calls.push(serde_json::json!({ "call": "TestPage", "printer": name, "lines": n, "job": r.as_ref().ok() }));
                r
            });
            self.pause("after_change");
            r
        }
        fn drivers(&self) -> Result<Vec<String>, u32> {
            Ok(self.load().drivers)
        }
        fn admin_work(&self, job: Job, nonce: &[u8; 16], p: &Params) -> Vec<u8> {
            self.pause("before_change");
            self.change(|w| w.calls.push(serde_json::json!({ "call": "HelperJob", "job": job.name(), "in": "this process" })));
            let r = crate::helper::work(&FileSpool { pc: self }, job, nonce, p);
            self.pause("after_change");
            r
        }
        fn record_put(&self, name: &str, value: &str) -> Result<(), u32> {
            self.change(|w| {
                if w.elevated != Some(true) {
                    return Err(5);
                }
                w.hklm.insert(name.into(), value.into());
                Ok(())
            })
        }
        fn record_get(&self, name: &str) -> Result<Option<String>, u32> {
            Ok(self.load().hklm.get(name).cloned())
        }
        fn record_drop(&self, name: &str) -> Result<(), u32> {
            self.change(|w| {
                if w.elevated != Some(true) {
                    return Err(5);
                }
                w.hklm.remove(name);
                Ok(())
            })
        }
        fn record_names(&self) -> Result<Vec<String>, u32> {
            Ok(self.load().hklm.keys().take(super::RECORDS_MAX).cloned().collect())
        }
        fn record_writable(&self) -> bool {
            self.load().elevated == Some(true)
        }
    }

    /// The fake PC's state as the helper's jobs see a spooler (`helper::Spool`): what the real
    /// job code (`helper::work`) reads and changes in a live check, each change recorded.
    pub struct FileSpool<'a> {
        pc: &'a FilePc,
    }

    impl FileSpool<'_> {
        fn record(&self, w: &mut World, call: &str, what: serde_json::Value) {
            w.calls.push(serde_json::json!({ "call": call, "what": what }));
        }
    }

    impl Spool for FileSpool<'_> {
        fn printers(&self) -> Result<Vec<Local>, u32> {
            let w = self.pc.load();
            if !snapshot(&w).spooler.running() {
                return Err(1722);
            }
            Ok(w.printers.iter().map(|p| Local { name: units(&p.name), port: p.port.clone(), attributes: p.attributes, shared: p.connection }).collect())
        }
        fn ports(&self) -> Result<Vec<(String, String)>, u32> {
            Ok(all_ports(&self.pc.load()).into_iter().map(|p| (p.name, p.monitor)).collect())
        }
        fn tcp_config(&self, port: &str) -> Option<TcpConfig> {
            all_ports(&self.pc.load()).iter().find(|p| p.name.eq_ignore_ascii_case(port)).and_then(tcp_of)
        }
        fn drivers(&self) -> Vec<String> {
            self.pc.load().drivers
        }
        fn add_port(&self, c: &PortConfig) -> Result<(), u32> {
            self.pc.change(|w| {
                w.ports.push(FakePort { name: c.name.clone(), monitor: crate::ports::MONITOR_TCP.into(), host: c.host.clone(), protocol: c.protocol, port_number: c.port_number, queue: c.queue.clone(), snmp: c.snmp, community: c.community.clone() });
                self.record(w, "AddPort", serde_json::json!({ "port": c.name, "host": c.host }));
                Ok(())
            })
        }
        fn config_port(&self, c: &PortConfig) -> Result<(), u32> {
            self.pc.change(|w| {
                let mut all = all_ports(w);
                let at = all.iter().position(|p| p.name.eq_ignore_ascii_case(&c.name)).ok_or(1796u32)?;
                all[at] = FakePort { name: c.name.clone(), monitor: crate::ports::MONITOR_TCP.into(), host: c.host.clone(), protocol: c.protocol, port_number: c.port_number, queue: c.queue.clone(), snmp: c.snmp, community: c.community.clone() };
                w.ports = all;
                self.record(w, "ConfigurePort", serde_json::json!({ "port": c.name, "host": c.host, "snmp": c.snmp }));
                Ok(())
            })
        }
        fn set_port(&self, printer: &[u16], port: &str) -> Result<(), u32> {
            self.pc.change(|w| {
                // The ports the printers' fields made stay (a WSD port a switch leaves behind).
                w.ports = all_ports(w);
                let name = String::from_utf16_lossy(printer);
                let p = w.printers.iter_mut().find(|p| p.name == name).ok_or(1801u32)?;
                p.port = port.into();
                self.record(w, "SetPrinterW", serde_json::json!({ "printer": name, "port": port }));
                Ok(())
            })
        }
        fn clear_attributes(&self, printer: &[u16], bits: u32) -> Result<(), u32> {
            self.pc.change(|w| {
                let name = String::from_utf16_lossy(printer);
                let p = w.printers.iter_mut().find(|p| p.name == name).ok_or(1801u32)?;
                p.attributes &= !bits;
                self.record(w, "SetPrinterW", serde_json::json!({ "printer": name, "cleared": bits }));
                Ok(())
            })
        }
        fn add_printer(&self, name: &[u16], port: &str, driver: &str) -> Result<(), u32> {
            self.pc.change(|w| {
                w.ports = all_ports(w);
                let name = String::from_utf16_lossy(name);
                w.printers.push(FakePrinter { name: name.clone(), port: port.into(), driver: driver.into(), attributes: crate::printers::ATTR_LOCAL, ..FakePrinter::default() });
                self.record(w, "AddPrinterW", serde_json::json!({ "printer": name, "port": port, "driver": driver }));
                Ok(())
            })
        }
        fn delete_printer(&self, name: &[u16]) -> Result<(), u32> {
            self.pc.change(|w| {
                w.ports = all_ports(w);
                let name = String::from_utf16_lossy(name);
                w.printers.retain(|p| p.name != name);
                self.record(w, "DeletePrinter", serde_json::json!({ "printer": name }));
                Ok(())
            })
        }
        fn purge(&self, printer: &[u16]) -> Result<(), u32> {
            self.pc.change(|w| {
                let name = String::from_utf16_lossy(printer);
                if let Some(p) = w.printers.iter_mut().find(|p| p.name == name) {
                    p.jobs.clear();
                }
                self.record(w, "SetPrinterW", serde_json::json!({ "printer": name, "command": "PRINTER_CONTROL_PURGE" }));
                Ok(())
            })
        }
        fn job_count(&self, printer: &[u16]) -> Result<u32, u32> {
            let name = String::from_utf16_lossy(printer);
            Ok(self.pc.load().printers.iter().find(|p| p.name == name).map_or(0, |p| p.jobs.len() as u32))
        }
        fn spooler(&self) -> Spooler {
            snapshot(&self.pc.load()).spooler
        }
        fn stop_spooler(&self, _: Duration, _stopped: &mut Vec<String>) -> Result<(), u32> {
            self.pc.change(|w| {
                w.spooler = "stopped".into();
                self.record(w, "ControlService", serde_json::json!({ "service": "Spooler", "control": "stop" }));
            });
            // A kill test stops the exe here: the spooler is stopped and its restart still to come.
            self.pc.pause("spooler_stopped");
            Ok(())
        }
        fn wait_spooler_stopped(&self, _: Duration) -> Result<(), u32> {
            if snapshot(&self.pc.load()).spooler.running() { Err(1053) } else { Ok(()) }
        }
        fn start_spooler(&self, _: Duration) -> Result<(), u32> {
            self.pc.change(|w| {
                w.spooler = "running".into();
                self.record(w, "StartServiceW", serde_json::json!({ "service": "Spooler" }));
            });
            Ok(())
        }
        fn start_service(&self, _: &str, _: Duration) -> Result<(), u32> {
            Err(1058)
        }
        fn set_auto_start(&self) -> Result<(), u32> {
            self.pc.change(|w| {
                w.spooler = "stopped".into();
                self.record(w, "ChangeServiceConfigW", serde_json::json!({ "service": "Spooler", "start": "auto" }));
            });
            Ok(())
        }
        fn spool_files(&self) -> Result<crate::helper::SpoolFiles, u32> {
            Ok(Vec::new())
        }
        fn delete_spool_file(&self, _: &str) -> Result<(), u32> {
            Err(2)
        }
        fn pause(&self, _: Duration) {}
    }
}
