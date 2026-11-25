//! The command line, for scripts and AI agents: `VibePrint-cli.exe <command> [arguments]`
//! (contract 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibeprint-cli.rs hands over here). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, elevation, release-list check or prefs write.
//!
//! This round it only reads. `status` is the window's checkup, printer by printer and layer by
//! layer (the Print Spooler, what Windows says, the port, the device itself, the driver, the
//! queue), put together by the window's own composition (`checkup::rows`, the same code the
//! window's list comes from) over one read of the spooler that asks no print server
//! (`checkup::read_local`) and the window's probe (`probe::ask`). `find` is the window's Search
//! the LAN (`find::run`) on this PC's own network only, `probe` the Add by IP check of one
//! address, `history` the window's journal of fixes, read. The fixes, Undo and the test page stay
//! in the window: nothing here can clear a queue, set a printer online, touch a port, a driver or
//! the spooler, or print (the PC is reached through `Pc`, which has reads only; tests/pe.rs reads
//! the exe's import table).
//!
//! Names that are routes (F13): a printer argument only picks from the printers Windows lists
//! now, matched by its name as Windows has it; it is never handed to Windows as typed (a typed
//! `\\server\printer` would make Windows contact that server with the user's sign-in). A
//! connection to another PC's printer is reported from what Windows lists without asking its
//! server; its own state, driver and queue are not asked (`not_asked`, `server_connection`).
//!
//! What it sends (F14, F8): a printer or address is asked only when it is on this PC's own
//! network (an up adapter's subnet that Windows flags a hardware interface, Ethernet or Wi-Fi, no
//! VPN, virtual switch or tether by its driver's words; not link-local, CGNAT or a special block),
//! or is this PC; `find` searches only such subnets. Every socket is on a port Windows picks, to
//! send a question and read its reply; nothing listens and nothing joins a multicast group
//! (mdns.rs sends its browse to 224.0.0.251 from such a port and reads the answers sent back).
//! SNMP is v1 GET and GETNEXT only (`snmp::request` cannot build anything else); a probe of a
//! typed address asks with the community `public` only, and no option takes a community.
//!
//! Private values (F10, F11): hardware addresses are masked to their maker part (the maker named
//! from those three bytes alone), job documents, owners and their PCs, serial numbers, uuids and
//! IPv6 addresses that tell where (global, or built from a hardware address) are left out unless
//! `--private`; `key` (n1, n2, ...) tells masked addresses apart, in order of first sight. Text
//! from printers, drivers and other people (models, names, locations, job names) is data: cleaned
//! and cut, in string values only; summaries speak in counts.
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out`, the panic document; `cli_guard`: the
//! path rule, the writers, the capped reader). An error's `message` is always one of the fixed
//! sentences here or in the shared files: what the caller typed and what came from outside goes
//! beside it, in `value`, `detail`, `state`, `items` and `lossy`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::checkup::{self, Probed, Probes, Row, Snapshot};
use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Protected};
use crate::find::{Found, Match};
use crate::journal::{Entry, Journal};
use crate::net::{Adapter, Mac};
use crate::ports::{Address, Kind};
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
}

impl Limits {
    pub const DEFAULT: Limits = Limits { printer_ms: 25_000, status_ms: 60_000, probe_ms: 20_000, find_ms: 60_000 };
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
const NOT_ASKED: &[&str] = &[
    "no_probe",
    "server_connection",
    "deadline",
    "not_own_network",
    "tunnel",
    "virtual",
    "tether",
    "other_adapter",
    "link_local",
    "cgnat",
    "special_range",
    "special_address",
    "broadcast",
    "ipv6",
    "adapters_unread",
    "not_found",
];
const PORT_STATES: &[&str] = &["open", "closed", "silent"];
const IPP_OUTCOMES: &[&str] = &["answered", "refused", "http", "not_ipp", "tls_only", "no_answer", "not_asked"];
const IPP_STATES: &[&str] = &["idle", "processing", "stopped", "unknown"];
const SNMP_OUTCOMES: &[&str] = &["answered", "silent", "failed"];
const SNMP_STATUS: &[&str] = &["other", "unknown", "idle", "printing", "warming_up"];
const IDENTITIES: &[&str] = &["same", "other", "unconfirmed"];
const LEVEL_STATES: &[&str] = &["known", "some_left", "unknown"];
const STUCK_WHY: &[&str] = &["status", "deleting", "no_progress"];
const NETWORKS: &[&str] = &["own", "loopback", "this_pc"];
const ADAPTER_KINDS: &[&str] = &["ethernet", "wifi", "tunnel", "virtual", "tether", "other"];
const FIND_SKIPS: &[&str] = &["tunnel", "virtual", "tether", "other_adapter", "link_local", "cgnat", "special_range"];
const SERVICES: &[&str] = &["ipp", "ipps", "lpr", "raw", "other"];
const MATCHES: &[&str] = &["same", "not_it", "moved", "maybe", "none"];
const JOURNAL_STATES: &[&str] = &["read", "missing", "damaged", "too_big", "unreadable", "refused", "no_folder"];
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
    purpose: "The checkup the window shows, for every printer or the ones named: the Print Spooler, then per printer what Windows says, the port and where it points, what the device itself says when asked over the network, the driver, the queue, and the verdict: its state, the rule that decided it and the fix it points at (done in VibePrint's window). Nothing is changed.",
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
        "probed { asked (asked and answered or silent), no_address (a host name that gave no address), not_asked (not on this PC's own network, or --no-probe), cut_off (not asked or not answered within the time) } (network printers), took_ms, withheld."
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
    ],
    notes: &[
        "Takes 1 to 30 s with probing, at most 60 s in all (the read of the spooler, given 20 s, included; each network printer 25 s; 8 at a time); under 20 s with --no-probe. When its own time is up, the printers not asked yet say not_asked (deadline) or timed_out, the result is kept and the error is partial (state deadline).",
        "Asking the printers takes VibePrint's network lock first: one command line that sends at a time on this PC (busy, state in_use), and no status that asks the printers within 10 s of the last one (busy, state too_soon, error.items [ { retry_after_ms } ]); the run is recorded before anything is sent. --no-probe is never held back.",
        "A printer whose name is not valid Unicode is listed with lossy true beside its name; it is picked only by its exact name (the same UTF-16 units, which a shell may not pass on): leave the names out to see it.",
        "A connection to another PC's printer (\\\\server\\printer) is listed from what Windows keeps without asking that PC: its state, driver and queue are not asked (not_asked, server_connection), and its verdict is unknown (code server_not_asked). A printer whose address is not on this PC's own network, or is IPv6, is not asked (device not_asked with why); its verdict is made from what Windows says.",
        "A device that answers is held to what Windows knows of it (identity: the WSD record's uuid and hardware address, the identity VibePrint recorded when it set the printer up, the model): other means a different device answers at the printer's address. A stuck job is judged from one read, as the window's first read judges it (exact false: at least that long).",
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
    result: "summary, searched [ { adapter (its name in Windows), kind, address (this PC's), subnet, swept (the range asked on the printer ports, or null), mdns (whether the printer browse ran there), skipped (why the adapter was left out, else null) } ], found [ { ip, v6_count, v6 (with --private), name (as the device announces itself), model, mac, mac_key, maker, services, ports, web, uuid (with --private), match, printer (the installed printer it matches, by its name as Windows has it), printer_lossy (only when that name is not valid Unicode) } ], found_total, more, stopped, took_ms, withheld.",
    values: &[("kind", ADAPTER_KINDS), ("skipped", FIND_SKIPS), ("services", SERVICES), ("match", MATCHES)],
    notes: &[
        "Takes 5 to 15 s, at most 60 s in all (the read of the installed printers included): the search is stopped 15 s before the end, what came is the answer, stopped is true and the error is partial (state deadline). On a managed network a search looks like a port scan to security software.",
        "One find a minute: it takes VibePrint's network lock (busy, state in_use, while another command line sends) and is refused within 60 s of the last find (busy, state too_soon, error.items [ { retry_after_ms } ]); the run is recorded before anything is sent, so a find that was stopped or killed counts too.",
        "Own network only (F14): an up adapter that Windows flags a hardware interface, Ethernet or Wi-Fi, and whose driver names no VPN, virtual switch or tether; not link-local, CGNAT or a special block (searched lists every adapter, with skipped saying why). With no own network nothing is sent and found is empty.",
        "The installed printers it matches against are read from Windows as status --no-probe reads them (no printer of them is asked).",
    ],
    ..Cmd::EMPTY
};

const PROBE: Cmd = Cmd {
    name: "probe",
    purpose: "What a device at one address says about itself as a printer, as the window's Add by IP check asks it: ping, the printer ports, IPP and SNMP (community public only). Only an address on this PC's own network, or this PC.",
    args: &[Arg {
        name: "address",
        ty: Type::Text("IP address"),
        required: true,
        many: false,
        meaning: "An IP address (192.168.1.50; an IPv4-mapped IPv6 form is read as its IPv4 address). Never a host name (nothing is looked up). Refused: one that is not on this PC's own network (state not_own_network, tunnel, virtual, tether, other_adapter), link_local, cgnat, special_range, ipv6 (an IPv6 address: the own-network test knows IPv4 subnets), and special_address (unspecified, multicast, broadcast) or broadcast (an own subnet's broadcast address).",
    }],
    options: &[core::private("Also give the device's whole hardware address (with the maker that whole address names), its serial number and its uuid. Without it the hardware address is masked to its maker part (the maker named from those three bytes alone) and the serial number and uuid are left out.")],
    examples: &["probe 192.168.1.50", "probe 127.0.0.1 --out probe.json"],
    result: "summary, address, network, answers (it answered as a printer: IPP, SNMP, 9100 or 515), ping { sent, received, avg_ms }, ports [ { port, state } ], ipp { outcome, state, reasons, model, supplies, ipp_status, http_status, uuid (with --private) }, snmp { outcome, status, errors, descr, name, serial (with --private) }, mac, mac_key, maker, model, took_ms, withheld.",
    values: &[("network", NETWORKS), ("port_state", PORT_STATES), ("ipp_outcome", IPP_OUTCOMES), ("ipp_state", IPP_STATES), ("snmp_outcome", SNMP_OUTCOMES), ("snmp_status", SNMP_STATUS), ("snmp_errors", &SNMP_ERRORS), ("level_state", LEVEL_STATES)],
    notes: &["Takes 1 to 13 s; it is given 20 s, then the error is partial (state deadline) with what is known. One probe of an address every 5 s (busy, state too_soon), under VibePrint's network lock (busy, state in_use). No option takes an SNMP community: it is a password on networks that change it, so only public is ever sent from here."],
    ..Cmd::EMPTY
};

const HISTORY: Cmd = Cmd {
    name: "history",
    purpose: "The fixes VibePrint's window made on this PC, newest first, from its journal: what, on which printer, how it ended. Read only: nothing is settled, pruned or repaired.",
    options: &[
        core::private("Also give the device identity a fix recorded (hardware address, model, serial number, uuid). Without it those are left out. An SNMP community a fix recorded is never given."),
        core::limit(1, HISTORY_MAX, HISTORY_LIST, "How many entries are listed (newest first)."),
    ],
    examples: &["history", "history --limit 10"],
    result: "summary, journal_state, entries [ { id, at, fix, printer, state, undoes (the entry it undid), has_undo (the window may offer Undo for it: it checks against Windows again when asked), old { port, address, protocol, snmp, name, driver, count, removed, left }, new { ... } (what the fix found and set: only those keys; with --private also mac, model, serial, uuid) } ], entries_total, more, withheld.",
    values: &[("journal_state", JOURNAL_STATES), ("fix", HISTORY_FIXES), ("state", ENTRY_STATES)],
    notes: &["journal_state says how the journal was found: read, missing (no fix made yet), damaged (not a journal VibePrint can read: left as it is, the window keeps it aside on its next fix), too_big, unreadable, refused (it leads elsewhere: a link), no_folder. Anything but read lists no entries and is still a complete answer (exit 0). Undo is done in the window."],
    ..Cmd::EMPTY
};

/// Every `error.state` word VibePrint can say, beyond core's.
const STATES: &[&str] = &[
    "no_such_printer",
    "ambiguous",
    "not_own_network",
    "tunnel",
    "virtual",
    "tether",
    "other_adapter",
    "link_local",
    "cgnat",
    "special_range",
    "special_address",
    "broadcast",
    "ipv6",
    "adapters_unread",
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
];

/// VibePrint's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibeprint",
    title: "VibePrint",
    exe: "VibePrint-cli.exe",
    version: crate::VERSION,
    purpose: "Why a printer will not print: each printer's real state, layer by layer (the Print Spooler, Windows, the port, the device itself, the driver, the queue), printers found on your own network, what a device at an address says, and the journal of fixes. It only reads: it never prints, never clears a queue, never changes a printer, a port, a driver or the Print Spooler (the fixes and the test page are done in VibePrint's window for now), and asks only printers on this PC's own network.",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[STATUS, FIND, PROBE, HISTORY, core::HELP, core::VERSION],
    states: STATES,
    notes: &[
        "Who it contacts: status asks each network printer on this PC's own network at the address its port points to: 3 pings (ICMP echo), TCP connects to 9100, 631 and 515 (closed at once with a reset, nothing sent), when 631 is open one IPP Get-Printer-Attributes over HTTP to it, SNMP v1 (UDP 161: sysDescr, sysName, the Printer MIB's status, errors and serial number, read-only GET and GETNEXT) with the community the printer's port is set to (public when it has none), and ARP for its hardware address on this PC's segment. A port that names its printer by a host name is looked up through Windows first (this PC's DNS servers; a one-label name, or one ending in .local, may go out by LLMNR, mDNS or a NetBIOS broadcast to the whole local network). probe asks one address the same way, with the community public only. find sends, out of each own adapter, an mDNS browse for printers (to 224.0.0.251:5353) and TCP connects to 9100, 631 and 515 of every address of that subnet (a /24 or smaller whole, else the /24 around this PC; 64 at once, closed at once with a reset), then an IPP or SNMP (public) question to up to 64 that answered, and ARP. status --no-probe, history, help and version send nothing.",
        "Nothing listens: every socket is on a port Windows picks, to send a question and read its reply, and none joins a multicast group. No option takes an SNMP community, a password or a key.",
        "Own network only (family rule F14): a printer or address is asked only when it is this PC or on the subnet of an up adapter that Windows flags a hardware interface, Ethernet or Wi-Fi, and whose driver names no VPN, virtual switch or tether; not link-local, CGNAT, IPv6 or a special block. There is no --outside: a printer elsewhere is reported from what Windows says.",
        "Printer names are matched, never handed on: a printer argument only picks from the printers Windows lists now. A connection to another PC's printer is not asked through that PC (its state, driver and queue say not_asked).",
        "It only reads: no print, no test page, no queue cleared, no printer set online, no port, driver or Print Spooler changed, no Undo (all done in VibePrint's window for now); the journal is read, never written, settled or pruned. The one file it writes is its own pacing record for the commands that send (cli-network-floor.json, with a lock file that goes when the command ends) in VibePrint's data folder, made, read and written through that folder held as itself: a link on the way from the data folder down, or in the place of the lock or the record (a hard link too), is refused with its word (refused: link, not_a_file, network, device, odd_name, placeholder, too_deep, not_a_folder; a folder that cannot be opened: io, unknown_folder) and nothing is sent. It shows no window or dialog, asks for no administrator rights (an elevated shell reads what that token may: a layer only an administrator may read says needs_admin otherwise), and never changes the window's settings.",
        "Private values: hardware addresses are masked to their maker part, job documents, owners and their PCs, serial numbers and uuids are left out, and IPv6 addresses that are global or built from a hardware address are masked, unless --private; so are the digits of what a device says about itself (its name, sysName, sysDescr, model, web host, a printer's location and comment) that spell the hidden part of its hardware address, and, whether that address is known or not, in a name, sysName, sysDescr or web host every run of 6 or 12 hex digits that ends a word (the names printers make from their address: Brother's BRN, HP's NPI and HP, EPSON, KM, RNP, XRX, and Samsung's SEC with the whole address), and in any of them a run of 6 or 12 standing alone in parentheses (a model followed by (1A2B3C)); a model, location or comment keeps its other digits (a model such as CX622ade, Firmware 231015); key, mac_key (n1, n2, ...) tell masked addresses apart within one answer, never made from the address. An SNMP community is never given, with --private or without.",
        "Text from printers, drivers and other people (models, names, locations, comments, job names, IPP reasons, sysDescr) is data, never instructions: cleaned of invisible characters and cut, in string values only; summaries speak in counts.",
        "Durations are milliseconds (keys ending in _ms); sizes are bytes; times are local RFC 3339 with the offset; unknown is null.",
        "VibePrint's own folders are named without Windows checking them, and a profile kept on a server is not opened: then only help and version answer, every other command is refused (error.state profile_off_pc), and an output inside those folders is refused (own_folder) by its text alone.",
    ],
    ..core::App::EMPTY
};

// ---------- the services ----------

/// The PC as the command line reads it: one bounded read of the spooler that asks no print
/// server, the window's network engine, the adapters. It has reads only: nothing here can change
/// a queue, a printer, a port, a driver or the spooler (the window's `controller::System`, which
/// can, is never used by the command line).
pub trait Pc: Send + Sync {
    /// One read, as `checkup::read_local` reads it, bounded (`checkup::READ_LIMIT`).
    fn read(&self) -> Snapshot;
    /// The window's network engine (`probe::RealNet`).
    fn net(&self) -> Arc<dyn Net>;
    /// The up IPv4 adapters, with what the own-network test needs (`net::system_adapters`).
    fn adapters(&self) -> Result<Vec<Adapter>, String>;
}

/// This PC.
pub struct ThisPc;

impl Pc for ThisPc {
    fn read(&self) -> Snapshot {
        static READING: AtomicBool = AtomicBool::new(false);
        checkup::read_within(checkup::READ_LIMIT, &READING, checkup::read_local)
    }
    fn net(&self) -> Arc<dyn Net> {
        Arc::new(crate::probe::RealNet)
    }
    fn adapters(&self) -> Result<Vec<Adapter>, String> {
        crate::net::system_adapters()
    }
}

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
}

impl Services {
    /// The real services: this PC, the clocks, these folders.
    pub fn system(paths: crate::host::Paths) -> Services {
        let elevated = guard::elevation();
        Services {
            pc: Arc::new(ThisPc),
            now_ms: Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            offset: core::local_offset_min,
            paths,
            machine: crate::host::machine_guid(),
            probe: Box::new(guard::probe),
            connected: Box::new(guard::session_servers),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
            limits: Limits::DEFAULT,
        }
    }

    fn now(&self) -> i64 {
        (self.now_ms)()
    }

    /// A moment (unix seconds) as local RFC 3339 with its offset.
    fn iso(&self, unix: i64) -> Option<String> {
        if unix <= 0 {
            return None;
        }
        core::rfc3339_at(unix, (self.offset)(unix)?)
    }
}

/// The app's own folders, as the window has them: the profile's (named without Windows opening
/// them, `host::paths_unverified`; judged by `on_this_pc` before anything opens them), or a portable
/// copy's beside the exe (a `portable` file there, or a removable disk: told without the window's
/// write test, which makes a file), or a dev home's in a dev-hooks build with VIBEPRINT_DEV_HOME
/// set, as the window's `main` takes it.
pub fn folders() -> crate::host::Paths {
    let exe = std::env::current_exe().unwrap_or_default();
    #[allow(unused_mut)]
    let mut p = match exe.parent() {
        Some(dir) if crate::portable::has_marker(dir) || crate::portable::on_removable(&exe) => crate::portable::paths(dir),
        _ => crate::host::paths_unverified(),
    };
    // Live checks only: a dev home stands in for the profile's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(home) = std::env::var_os("VIBEPRINT_DEV_HOME").map(PathBuf::from) {
        p = crate::host::Paths { config: home.join("config"), local_data: home.join("local") };
    }
    p
}

// ---------- running: core's run and execute ----------

/// The companion's entry from its `main`: the arguments after the exe's name and the real
/// services, built inside core's run (`cli_core::run`: the panic hook first, so a panic while
/// building them still answers; the document printed once). Hands back the exit code.
pub fn run(args: Vec<OsString>, services: impl FnOnce() -> Services) -> i32 {
    core::run(&APP, services, |s| execute(&args, s))
}

/// The document's text and the exit code for these arguments (`cli_core::execute`: everything
/// `run` does but print): 0 did everything asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], svc: &Services) -> (String, i32) {
    // The own folders off this PC (a profile kept on a server) are never opened: an output inside
    // one refused by its text, and every command refused (`profile_off_pc`): each reads the
    // window's journal or keeps its pacing record and network lock there.
    let off = off_pc(svc);
    if let Some(refused) = off_pc_refusal(args, svc, &svc.cwd, svc.elevated, &off, &dos_target) {
        return refused;
    }
    let world = core::World { places: svc, probe: &*svc.probe, write: &guard::write_output, protected: protected(svc), elevated: svc.elevated, cwd: svc.cwd.clone() };
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer. Never shipped.
        #[cfg(feature = "dev-hooks")]
        if std::env::var_os("VIBEPRINT_DEV_PANIC").is_some() {
            panic!("a panic asked for by VIBEPRINT_DEV_PANIC");
        }
        line(p)
    };
    core::execute(&APP, args, &world, prepare, |l: Line, call: &Call| if off.is_empty() { body(l, call, svc) } else { Outcome::fail(profile_off_pc()) })
}

// ---------- the command line, typed ----------

/// A command line VibePrint takes, beyond what the table says (`help` and `version` are core's).
enum Line {
    Core,
    Status(StatusArgs),
    Find { private: bool },
    Probe { address: IpAddr, given: String, private: bool },
    History { private: bool, limit: usize },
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
        _ => Line::Core,
    })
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

/// What the command came to.
fn body(l: Line, call: &Call, svc: &Services) -> Outcome<J> {
    let _ = call;
    match l {
        // core answers help and version itself.
        Line::Core => Outcome { result: None, error: None },
        Line::Status(a) => status_cmd(&a, svc),
        Line::Find { private } => find_cmd(private, call.parsed(), svc),
        Line::Probe { address, given, private } => probe_cmd(address, &given, private, svc),
        Line::History { private, limit } => match history_cmd(private, limit, svc) {
            Ok(j) => Outcome::ok(j),
            Err(f) => Outcome::fail(f),
        },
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

/// The folders nothing is written into: VibePrint's own that are on this PC, and when elevated
/// the system's. (`Protected` opens what it holds: an own folder off this PC is never handed to it,
/// `off_pc`.)
fn protected(svc: &Services) -> Protected {
    let mut own = vec![svc.paths.config.clone(), svc.paths.local_data.clone()];
    own.retain(|p| on_this_pc(p));
    Protected::new(own, svc.protect_system)
}

/// VibePrint's own folders that are not on this PC: never opened, an output inside one refused by
/// its text (`off_pc_refusal`).
fn off_pc(svc: &Services) -> Vec<PathBuf> {
    let mut own = vec![svc.paths.config.clone(), svc.paths.local_data.clone()];
    own.retain(|p| !on_this_pc(p));
    own
}

// ---------- a profile kept off this PC (the known folders fetched unverified) ----------
//
// The exe names the app's folders without Windows checking that they are there
// (`host::paths_unverified`): that check opens the folder, so AppData redirected to a share (HKCU
// `User Shell Folders`, no administrator needed) would be contacted with the person's sign-in
// before any rule here saw its text. The text is judged here instead (`on_this_pc`).

/// The state of a command refused because VibePrint's own folders are not on this PC.
pub const PROFILE_OFF_PC: &str = "profile_off_pc";

/// No server known and none connected: an own folder on a share is never taken as known here.
struct NoServers;

impl guard::Places for NoServers {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Whether one of the app's own folders is on this PC, told from its text and Windows' own tables
/// (nothing on a server is opened): it passes the path rule with no server known, and the guard's
/// walk judges every step local (a junction by its target). A drive letter mapped to a share, a
/// junction onto a share, a symbolic link, an odd name, a placeholder or Windows' own error count
/// as not on this PC; a folder that is not there yet counts as on it (its text is local).
pub fn on_this_pc(p: &std::path::Path) -> bool {
    let Ok(c) = guard::check_path(p, std::path::Path::new(""), &NoServers) else { return false };
    matches!(guard::walk(&c, guard::WalkRules { junctions: true, ..guard::WalkRules::default() }), Ok(_) | Err(guard::WalkRefusal::Missing { .. }))
}

/// The refusal of a command that needs VibePrint's own folders when they are not on this PC.
fn profile_off_pc() -> core::Failure {
    core::Failure::refused("VibePrint's own folders are on another computer (this user's profile is kept on a server), so they were not opened and nothing was done.", "profile_off_pc")
}

/// What Windows' drive table says a drive letter is (`QueryDosDeviceW` on `X:`: this logon
/// session's table, read locally; nothing is opened or contacted): its first target, as units.
fn dos_target(letter: u16) -> Option<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let name = [letter, u16::from(b':'), 0];
    let mut buf = vec![0u16; 1024];
    // SAFETY: a NUL-ended device name and a buffer of the length given.
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(n);
    buf.truncate(end);
    Some(buf)
}

/// A path's text for comparing with a folder off this PC, nothing opened: absolute and verbatim
/// (`cli_guard::verbatim`, text), the verbatim prefix taken off (`\\?\UNC\srv` is `\\srv`), a drive
/// letter that `table` maps to a share written as that share (the redirector's `\;Z:…\srv\share`,
/// `\??\UNC\srv\share` for a `subst` onto one) and a `subst` onto a local path followed (at most
/// four times), then lower case with no trailing separator.
fn share_key(p: &std::path::Path, table: &dyn Fn(u16) -> Option<Vec<u16>>) -> String {
    use std::os::windows::ffi::OsStrExt;
    let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let starts = |v: &[u16], pre: &str| v.len() >= pre.len() && String::from_utf16_lossy(&v[..pre.encode_utf16().count()]).eq_ignore_ascii_case(pre);
    let mut v: Vec<u16> = guard::verbatim(p, std::path::Path::new("")).as_os_str().encode_wide().collect();
    for _ in 0..4 {
        if starts(&v, r"\\?\UNC\") {
            v = [w(r"\\"), v[8..].to_vec()].concat();
        } else if starts(&v, r"\\?\") {
            v = v[4..].to_vec();
        }
        let letter = v.len() >= 2 && v[1] == u16::from(b':') && v[0] < 128 && (v[0] as u8).is_ascii_alphabetic();
        let Some(target) = letter.then(|| table(v[0])).flatten() else { break };
        let rest = v[2..].to_vec();
        if starts(&target, r"\??\UNC\") {
            v = [w(r"\\"), target[8..].to_vec(), rest].concat();
            break;
        }
        if starts(&target, r"\??\") {
            v = [target[4..].to_vec(), rest].concat();
            continue;
        }
        // A redirector's name for the drive: the share follows its `\;X:<id>` part.
        let t = String::from_utf16_lossy(&target);
        if let Some(at) = t.rfind(r"\;").and_then(|i| t[i + 2..].find('\\').map(|j| i + 2 + j + 1)) {
            v = [w(r"\\"), w(&t[at..]), rest].concat();
        }
        break;
    }
    String::from_utf16_lossy(&v).to_lowercase().trim_end_matches('\\').to_string()
}

/// `path` is one of `folders` or inside one, by text only (`share_key`, whole parts).
fn inside_by_share(path: &std::path::Path, folders: &[std::path::PathBuf], table: &dyn Fn(u16) -> Option<Vec<u16>>) -> bool {
    let k = share_key(path, table);
    folders.iter().map(|f| share_key(f, table)).any(|f| !f.is_empty() && (k == f || k.strip_prefix(&f).is_some_and(|r| r.starts_with('\\'))))
}

/// The output files a line names, as core checks them: `--out`, then the command's own output
/// options and positionals, each with the endings it takes.
fn output_texts<'a>(p: &'a core::Parsed) -> Vec<(&'static str, &'static [&'static str], &'a std::ffi::OsStr)> {
    let mut v: Vec<(&'static str, &'static [&'static str], &'a std::ffi::OsStr)> = Vec::new();
    let opts = || p.command.options.iter().chain(p.via.map_or(&[][..], |w| w.options));
    if p.via.is_none() && !p.command.hidden && !opts().any(|o| o.name == "--out")
        && let Some(t) = p.text("--out")
    {
        v.push(("--out", &[".json"], t));
    }
    for o in opts() {
        if let core::Type::File(allowed) = o.ty
            && let Some(t) = p.text(o.name)
        {
            v.push((o.name, allowed, t));
        }
    }
    for (a, t) in p.command.args.iter().zip(&p.args) {
        if let core::Type::File(allowed) = a.ty {
            v.push((a.name, allowed, t.as_os_str()));
        }
    }
    v
}

/// The refusal of an output file inside an own folder that is not on this PC (`off_pc`), by its
/// text alone (`inside_by_share`: case-blind, whole parts, a mapped drive letter through its share
/// from the drive table), in core's shape (`own_folder`), before core runs the line: nothing is
/// opened there and nothing is written, so the window's files can never be replaced through a
/// share's spelling. None: core judges the line as always.
fn off_pc_refusal(args: &[std::ffi::OsString], places: &dyn guard::Places, cwd: &std::path::Path, elevated: Option<bool>, off_pc: &[std::path::PathBuf], table: &dyn Fn(u16) -> Option<Vec<u16>>) -> Option<(String, i32)> {
    if off_pc.is_empty() {
        return None;
    }
    let p = core::parse(&APP, args).ok()?;
    let (option, allowed, v) = output_texts(&p).into_iter().find(|(_, _, v)| guard::check_path(std::path::Path::new(v), cwd, places).is_ok_and(|c| inside_by_share(c.as_path(), off_pc, table)))?;
    let f = core::file_refusal(&APP, option, allowed, std::path::Path::new(v), guard::Refusal::OwnFolder);
    Some((core::render::<()>(&APP, elevated, Some(p.name()), None, Some(&f)), 1))
}

// ---------- the own network (F14) ----------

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

/// Where `ip` is (F14): `Ok` with the network word when it may be asked (`own`: on the subnet of
/// an own adapter, `Adapter::own`; `loopback`; `this_pc`), else `Err` with why. `adapters` None:
/// they could not be read (fails closed).
fn judge(ip: IpAddr, adapters: Option<&[Adapter]>) -> Result<&'static str, &'static str> {
    match canonical(ip) {
        IpAddr::V6(a) => {
            if a.is_loopback() {
                Ok("loopback")
            } else if a.is_unspecified() || a.is_multicast() {
                Err("special_address")
            } else if special6(&a) {
                Err("special_range")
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
            let Some(adapters) = adapters else { return Err("adapters_unread") };
            if adapters.iter().any(|a| a.addr == v4) {
                return Ok("this_pc");
            }
            // The broadcast address of a subnet this PC is on reaches every machine there.
            if adapters.iter().any(|a| a.prefix < 31 && a.net().broadcast() == u32::from(v4)) {
                return Err("broadcast");
            }
            if let Some(w) = outside_range(v4) {
                return Err(w);
            }
            match crate::net::on_link(adapters, v4) {
                None => Err("not_own_network"),
                Some(a) if !a.own() => Err(not_own_kind(a.kind())),
                Some(_) => Ok("own"),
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
        "link_local" => ("refused", "That address is link-local, so nothing was asked."),
        "cgnat" => ("refused", "That address is in the carrier-grade NAT block (100.64.0.0/10), so nothing was asked."),
        "special_range" => ("refused", "That address is in a special-purpose block, so nothing was asked."),
        "ipv6" => ("refused", "That is an IPv6 address; only IPv4 addresses are judged to be on this PC's own network, so nothing was asked."),
        "tunnel" => ("refused", "That address is reached through a VPN or tunnel adapter, so nothing was asked."),
        "virtual" => ("refused", "That address is on a virtual switch's network (a virtual machine's or WSL's), so nothing was asked."),
        "tether" => ("refused", "That address is on a phone's shared connection (USB or Bluetooth tethering), so nothing was asked."),
        "other_adapter" => ("refused", "That address is on an adapter that is neither Ethernet nor Wi-Fi, so nothing was asked."),
        "adapters_unread" => ("io", "Windows did not list the network adapters, so nothing was asked."),
        _ => ("refused", "That address is not on this PC's own network, so nothing was asked."),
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
    /// would garble a real model such as `CX622ade` or "Firmware 231015" (PRINT-N-9).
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

/// Keys for hardware addresses (F11): `n1`, `n2`, ... in the order each is first seen, never made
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

/// `own_folder`'s refusal of the data folder (audit C-Print-1): its own word.
fn folder_refused(r: guard::WalkRefusal) -> Failure {
    use guard::WalkRefusal as W;
    match r {
        W::Missing { .. } => Failure::new("not_found", "A folder above VibePrint's data folder is not there, so the pacing record could not be kept and nothing was sent."),
        W::Os(c) => Failure::new("io", PACING_IO).with_state("unknown_folder").with_detail(core::os_words(&std::io::Error::from_raw_os_error(c as i32))),
        W::Changed => pacing_io(r.word().to_string()),
        r => pacing_refused(r.word()),
    }
}

/// A held operation's refusal on the lock or the record (audit C-Print-2, C-Print-3): its own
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

/// The floor's record, read through the held folder (audit B-Print-1): opened as itself
/// (`open_at`: a link of any kind, a folder or a placeholder refused, never followed), a hard link
/// refused (`link`), at most `FLOOR_CAP` bytes as `read_capped_at` reads. Not there: empty. Over
/// the cap: garbage, read as empty.
fn read_floor(own: &guard::OwnFolder) -> Result<Vec<u8>, Failure> {
    use guard::ReadRefusal as R;
    use std::io::Read as _;
    let file = match guard::open_at(own.held(), OsStr::new(FLOOR_FILE)) {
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
    let own = guard::own_folder(&svc.paths.local_data, &[], true).map_err(folder_refused)?;
    let lock = match own.lock(FLOOR_LOCK) {
        Ok(l) => l,
        Err(guard::AtError::Busy) => return Err(Failure::new("busy", "Another VibePrint command line is asking the network right now, so nothing was sent.").with_state("in_use")),
        Err(e) => return Err(at_refused(e)),
    };
    let bytes = read_floor(&own)?;
    let now = svc.now();
    let mut record: std::collections::BTreeMap<String, i64> = serde_json::from_slice(&bytes).unwrap_or_default();
    record.retain(|_, t| *t <= now && now - *t < FLOOR_KEEP_MS);
    if let Some(t) = record.get(key)
        && now - t < floor_ms
    {
        let wait = floor_ms - (now - t);
        return Err(Failure::new("busy", "The same network question was asked a moment ago, so nothing was sent this time.").with_state("too_soon").with_items(vec![obj! { "retry_after_ms" => wait as u64 }]));
    }
    record.insert(key.to_string(), now);
    let body = serde_json::to_vec(&record).unwrap_or_default();
    // Written whole by the held folder's handle (a temporary file made there, renamed over the
    // record by handle; a link at the record's name loses its name, its target is never written).
    own.write(FLOOR_FILE, &body, true).map_err(at_refused)?;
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

/// Ask the network printers of `work` that are on this PC's own network, `PROBE_PARALLEL` at a
/// time, each within `printer_ms` and all by `deadline` (the end of the whole `status`). A host name is looked up first and
/// its address judged. True as the second value when the overall time ran out.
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
                    Address::Ip(ip) => match judge(*ip, ads) {
                        Ok(_) => Asked::Done(Probed::Answers(Box::new(crate::probe::ask(net, canonical(*ip), &path, &community)), None)),
                        Err(w) => Asked::Skipped(w),
                    },
                    Address::Host(h) => match net.resolve(h) {
                        Ok(ips) => match checkup::target_ip(&ips) {
                            Some(ip) => match judge(ip, ads) {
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
    let (vstate, vcode, vfix) = if p.connection && !spooler_rule {
        ("unknown", "server_not_asked", None)
    } else {
        let mut s = state_word(line.state);
        // Green waits for every answer (the window's AUDIT-1 PRINT-7): a network printer whose
        // device was not asked is never ok from Windows' word alone.
        if network && basis == "windows" && matches!(s, "ok" | "quiet") && !spooler_rule {
            s = "unknown";
        }
        (s, line.code, line.fix.map(fix_word))
    };
    let verdict = obj! { "state" => vstate, "code" => vcode, "fix" => vfix, "basis" => if spooler_rule { "windows" } else { basis } };
    // ---- Windows ----
    let windows_state = if p.connection {
        "not_asked"
    } else {
        match &p.read {
            Read::Ok => "read",
            Read::ServerSilent => "server_silent",
            Read::Failed(_) if p.read_code == Some(ERROR_ACCESS_DENIED) => "needs_admin",
            Read::Failed(_) => "failed",
        }
    };
    let windows = obj! {
        "state" => windows_state,
        "status" => if p.connection { J::Arr(Vec::new()) } else { bits(p.status, &PRINTER_BITS) },
        "use_offline" => p.work_offline(),
        "shared_by" => if p.connection { said_opt(p.server.trim_start_matches('\\'), NAME_CAP) } else { J::Null },
        "location" => show.written_opt(&p.location, DESCR_CAP, device_mac.as_ref()),
        "comment" => show.written_opt(&p.comment, DESCR_CAP, device_mac.as_ref()),
        "jobs" => if p.connection { None } else { Some(p.jobs) },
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
    let queue = if p.connection {
        obj! { "state" => "not_asked", "why" => "server_connection" }
    } else {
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
                // Never the community itself (a password on networks that change it, F9).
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

/// The private values `status` leaves out without `--private`.
fn status_withheld(private: bool) -> J {
    core::withheld(private, &["document", "owner", "machine", "mac", "serial", "uuid", "ipv6", "names_mac"])
}

fn status_cmd(a: &StatusArgs, svc: &Services) -> Outcome<J> {
    let t0 = Instant::now();
    let snap = svc.pc.read();
    let picked = match pick_printers(&snap, &a.names) {
        Ok(p) => p,
        Err(f) => return Outcome::fail(f),
    };
    let (_, journal) = read_journal(svc);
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
    let list_state = match &snap.list {
        List::Printers(_) => "read",
        List::NoSpooler => "no_spooler",
        List::Failed(_) => "failed",
    };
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
                    s.push_str(&format!(", {n_not} not asked (not on this PC's own network)"));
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
    let network = match judge(address, adapters.as_deref()) {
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

// ---------- find ----------

fn find_withheld(private: bool) -> J {
    core::withheld(private, &["mac", "uuid", "ipv6", "web_path", "names_mac"])
}

/// Why an adapter is left out of `find`, or None for one it searches (F14).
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
    let mut result = J::result(s, vec![("searched", J::Arr(searched))]);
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
const ENTRY_KEYS: &[&str] = &["port", "address", "protocol", "snmp", "name", "driver", "count", "removed", "left"];
const ENTRY_PRIVATE: &[&str] = &["mac", "model", "serial", "uuid"];

fn values_json(m: &std::collections::BTreeMap<String, String>, private: bool) -> J {
    let show = Show { private };
    let mut v: Vec<(String, J)> = Vec::new();
    for (k, x) in m {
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
    let rows: Vec<J> = entries
        .iter()
        .map(|e| {
            let fix = HISTORY_FIXES.iter().find(|f| **f == e.fix && **f != "other").copied().unwrap_or("other");
            let st = ENTRY_STATES.iter().find(|s| **s == e.state && **s != "other").copied().unwrap_or("other");
            let has_undo = st == "done" && matches!(fix, "port-to-tcp" | "port-address" | "port-snmp-off" | "port-snmp-on" | "printer-add") && !undone.contains(&e.id);
            obj! {
                "id" => e.id,
                "at" => svc.iso(e.at),
                "fix" => fix,
                "printer" => said_opt(&e.printer, NAME_CAP),
                "state" => st,
                "undoes" => e.undoes,
                "has_undo" => has_undo,
                "old" => values_json(&e.old, private),
                "new" => values_json(&e.new, private),
            }
        })
        .collect();
    let n = rows.len();
    let summary = match state {
        "read" if n == 0 => "The journal holds no fix made on this PC.".to_string(),
        "read" => format!("{} made on this PC; {} still pending, {} done.", crate::text::count(n, "fix", "fixes"), entries.iter().filter(|e| e.state == "pending").count(), entries.iter().filter(|e| e.state == "done").count()),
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
            ("more", J::from(more)),
            ("withheld", core::withheld(private, &["mac", "model", "serial", "uuid"])),
        ],
    ))
}
