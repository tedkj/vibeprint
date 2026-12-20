//! The checkup of every printer, without the window: one read of the spooler (`Snapshot`), what
//! each printer's port is and where it points, what Windows (and VibePrint's journal) knows of its
//! device, the asking of the network printers, and the real-status line per printer
//! (`status::real_status`). Both the window (`controller`) and the command line (`cli`) put their
//! printers together here, so they cannot tell different stories: the window keeps its state
//! (the probes, the stuck-job tracker, the journal) and hands it in.
//!
//! Lifted out of `controller.rs` unchanged for the command line (the window's rows are held to
//! what the old code made by a golden test over the fakes, `checkup_before.rs`). One opening is
//! new: `read_local`, the read that asks no print server (a connection to another PC's printer
//! keeps what Windows lists without asking its server, and its queue is not read).

use crate::drivers::Driver;
use crate::find::Installed;
use crate::journal::Entry;
use crate::net::Mac;
use crate::ports::{self, Address, Kind, Port};
use crate::printers::{Group, List, Printer, Read, Spooler};
use crate::probe::{Answers, Net, Probe};
use crate::queue::{Job as QJob, Stuck};
use crate::status::{self, Facts, Line};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Probes run at most this many printers at once.
pub const PROBE_PARALLEL: usize = 8;

/// One read of the spooler: its state, the printers, the ports they use (with their TCP/IP
/// settings and WSD devices), each printer's driver and queue, and the neighbour cache.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub spooler: Spooler,
    pub list: List,
    pub ports: Vec<Port>,
    pub drivers: HashMap<Vec<u16>, Result<Driver, String>>,
    pub queues: HashMap<Vec<u16>, Result<Vec<QJob>, String>>,
    pub neighbours: Vec<(IpAddr, Mac)>,
    /// Windows' own error code of each printer's driver and queue read that failed (driver,
    /// queue): the command line tells a read only an administrator may make (5, access denied)
    /// by the number, not by the words. The window shows the words above.
    pub codes: HashMap<Vec<u16>, (Option<u32>, Option<u32>)>,
}

impl Default for Spooler {
    fn default() -> Self {
        Spooler::Unknown("not read yet".into())
    }
}

/// How long one read of the spooler may take before the window says it did not answer.
/// A healthy read takes a second or two; the PCs sharing printers get 5 s for the
/// list and 3 s for all their queues together, so slow print servers stay well inside it.
pub const READ_LIMIT: Duration = Duration::from_secs(20);

impl Snapshot {
    /// What is known when a read did not come back within `limit`: nothing but that.
    pub fn silent(limit: Duration) -> Snapshot {
        let secs = limit.as_secs();
        Snapshot { spooler: Spooler::Silent(secs), list: List::Failed(format!("the Print Spooler did not answer in {secs} s")), ..Snapshot::default() }
    }
}

/// `read` on a thread of its own, waited for at most `limit`; past it, a silent snapshot, and the
/// thread ends on its own once the spooler answers. One read at a time (`busy`): one still stuck
/// from before is waited for within the same limit, never joined by a second.
pub fn read_within(limit: Duration, busy: &'static AtomicBool, read: impl FnOnce() -> Snapshot + Send + 'static) -> Snapshot {
    let deadline = Instant::now() + limit;
    while busy.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        if Instant::now() >= deadline {
            return Snapshot::silent(limit);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(read());
        busy.store(false, Ordering::SeqCst);
    });
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now())).unwrap_or_else(|_| Snapshot::silent(limit))
}

impl Default for List {
    fn default() -> Self {
        List::Printers(Vec::new())
    }
}

/// One read of this PC's spooler, unbounded (`controller::Real::read` bounds it).
pub fn read_now() -> Snapshot {
    read_with(true)
}

/// One read of this PC's spooler that asks no other computer, unbounded (the command line bounds
/// it with `read_within`): the printers as `read_now` reads them, except that a connection to
/// another PC's printer keeps what Windows lists without asking its server (`list_reading(false)`)
/// and its queue is not read (asking it opens the printer on its server). Its port, driver and
/// queue stay unknown; everything else is read as the window reads it.
pub fn read_local() -> Snapshot {
    read_with(false)
}

/// `read_now`, with the connections' servers asked (`connections`) or not.
fn read_with(connections: bool) -> Snapshot {
    let spooler = crate::printers::sys::spooler();
    let list = crate::printers::sys::list_reading(connections);
    let mut snap = Snapshot { spooler, list, neighbours: crate::net::system_neighbours(), ..Snapshot::default() };
    let List::Printers(printers) = &snap.list else { return snap };
    let all_ports = crate::ports::sys::list().unwrap_or_default();
    let me = crate::queue::sys::user_name();
    let mut remote: Vec<Vec<u16>> = Vec::new();
    for p in printers {
        let first = p.first_port().to_string();
        if let Some(port) = all_ports.iter().find(|x| x.name.eq_ignore_ascii_case(&first))
            && !snap.ports.iter().any(|x| x.name.eq_ignore_ascii_case(&first))
        {
            let mut port = port.clone();
            let kind = ports::classify(&port.name, &port.monitor, &p.driver);
            if port.monitor.eq_ignore_ascii_case(ports::MONITOR_TCP) {
                port.tcp = crate::ports::sys::tcp_config(&port.name);
            }
            if matches!(kind, Kind::Wsd | Kind::Ipp) && port.monitor.eq_ignore_ascii_case(ports::MONITOR_WSD) {
                port.wsd = crate::ports::sys::wsd_device(&port.name);
            }
            snap.ports.push(port);
        }
        if p.connection {
            // A connection's driver and queue ask its server: never here when it is silent;
            // its queue below, with the others', within one shared 3 s. Not at all when the
            // servers are not to be asked.
            if connections && p.read == Read::Ok {
                remote.push(p.name.clone());
            }
            continue;
        }
        let driver = crate::drivers::sys::of(&p.name);
        let queue = crate::queue::sys::jobs(&p.name, &me);
        if driver.is_err() || queue.is_err() {
            snap.codes.insert(p.name.clone(), (driver.as_ref().err().copied(), queue.as_ref().err().copied()));
        }
        snap.drivers.insert(p.name.clone(), driver.map_err(|e| format!("not read ({})", crate::helper::code_words(e))));
        snap.queues.insert(p.name.clone(), queue.map_err(|e| format!("the queue could not be read ({})", crate::helper::code_words(e))));
    }
    if remote.is_empty() {
        return snap;
    }
    let me = Arc::new(me);
    for (name, q) in connection_queues(remote, CONNECTION_WAIT, move |n| crate::queue::sys::jobs(n, &me)) {
        snap.queues.insert(name, q);
    }
    snap
}

/// How long the PCs sharing printers get to hand over their queues, all of them together.
pub const CONNECTION_WAIT: Duration = Duration::from_secs(3);

/// Each shared printer's queue asked on a thread of its own, all within one shared `wait`:
/// asked one after another, six slow print-server connections took 18 s, which
/// with the list's own wait ran past READ_LIMIT and read as a hung spooler. A queue not back in
/// time says its server did not answer.
pub fn connection_queues<T: Send + 'static>(names: Vec<Vec<u16>>, wait: Duration, ask: impl Fn(&[u16]) -> Result<T, u32> + Send + Sync + 'static) -> Vec<(Vec<u16>, Result<T, String>)> {
    let ask = Arc::new(ask);
    let deadline = Instant::now() + wait;
    let asked: Vec<_> = names
        .into_iter()
        .map(|n| {
            let (tx, rx) = channel();
            let (ask, n2) = (ask.clone(), n.clone());
            let _ = std::thread::Builder::new().stack_size(256 * 1024).spawn(move || {
                let _ = tx.send(ask(&n2));
            });
            (n, rx)
        })
        .collect();
    asked
        .into_iter()
        .map(|(n, rx)| {
            let q = match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(Ok(j)) => Ok(j),
                Ok(Err(e)) => Err(format!("the queue could not be read ({})", crate::helper::code_words(e))),
                Err(_) => Err(format!("the PC sharing it did not answer in {} s", wait.as_secs())),
            };
            (n, q)
        })
        .collect()
}

/// What one probe of one printer came back with.
#[derive(Clone, Debug)]
pub enum Probed {
    Answers(Box<Answers>, Option<Vec<IpAddr>>),
    /// The host name did not resolve.
    NoAddress(String),
}

/// One row of the list: a printer with its kind, group, port, address and real status.
#[derive(Clone, Debug)]
pub struct Row {
    pub printer: Printer,
    pub kind: Kind,
    pub group: Group,
    pub port: Option<Port>,
    pub address: Address,
    pub line: Line,
}

/// What each printer said when asked, by name: the probe and the addresses its host name
/// resolved to.
pub type Probes = HashMap<Vec<u16>, (Probe, Option<Vec<IpAddr>>)>;

pub fn port_of<'a>(snap: &'a Snapshot, p: &Printer) -> Option<&'a Port> {
    let first = p.first_port();
    snap.ports.iter().find(|x| x.name.eq_ignore_ascii_case(first))
}

pub fn kind_of(snap: &Snapshot, p: &Printer) -> Kind {
    if p.connection {
        return Kind::Shared;
    }
    let monitor = port_of(snap, p).map(|x| x.monitor.clone()).unwrap_or_default();
    ports::classify(p.first_port(), &monitor, &p.driver)
}

/// Every printer's address: (name, address, IPP path, SNMP community).
pub fn addresses(snap: &Snapshot) -> Vec<(Vec<u16>, Address, String, String)> {
    let List::Printers(v) = &snap.list else { return Vec::new() };
    v.iter()
        .map(|p| {
            let kind = kind_of(snap, p);
            let port = port_of(snap, p).cloned().unwrap_or(Port { name: p.first_port().to_string(), ..Port::default() });
            (p.name.clone(), ports::address(kind, &port), ports::ipp_path(kind, &port), community(Some(&port)))
        })
        .collect()
}

/// The SNMP community a printer is asked with: its TCP/IP port's own (what Windows' SNMP
/// check uses), else `public`.
pub fn community(port: Option<&Port>) -> String {
    port.and_then(|p| p.tcp.as_ref()).map(|t| t.community.as_str()).filter(|c| !c.is_empty() && c.len() <= 255).unwrap_or(crate::snmp::COMMUNITY).to_string()
}

/// "192.168.1.50", "printer.local (192.168.1.50)", "WSD device, address unknown".
pub fn address_text(a: &Address, resolved: Option<&[IpAddr]>) -> String {
    match a {
        Address::Ip(ip) => ip.to_string(),
        Address::Host(h) => match resolved {
            Some(r) if !r.is_empty() => format!("{h} ({})", r.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")),
            _ => h.clone(),
        },
        Address::Unknown(w) => w.clone(),
        Address::None => String::new(),
    }
}

/// What Windows knows of a printer's device: the WSD record's MAC and
/// printer-uuid, the identity recorded when VibePrint set it up on its current port (the
/// journal, this PC's entries), an mDNS name as its address, its driver's maker.
pub fn known_of(journal: &[Entry], p: &Printer, port: Option<&Port>, address: &Address) -> status::Known {
    let name = p.name_string();
    // The newest setup that still stands: an undo records no device, and the entry it undid
    // is "undone" (after Undo of a Point at, the identity the Switch
    // recorded is what Windows knows again). One settled done from a pending entry that carried no
    // device (0.2.5 wrote none there) is passed over, as when it was settled unknown: the identity
    // recorded before still counts.
    let no_device = |j: &Entry| j.note.starts_with(crate::journal::SETTLED_NOTE) && !["mac", "uuid", "serial", "model"].iter().any(|k| j.new.get(*k).is_some_and(|v| !v.is_empty()));
    let setup = journal
        .iter()
        .filter(|j| j.state == "done" && j.undoes.is_none() && matches!(j.fix.as_str(), "port-to-tcp" | "port-address" | "printer-add") && j.printer == name && j.new.get("port").is_some_and(|x| x.eq_ignore_ascii_case(p.first_port())) && !no_device(j))
        .max_by_key(|j| j.id);
    let rec = |k: &str| setup.and_then(|j| j.new.get(k)).filter(|v| !v.is_empty()).cloned();
    let wsd = port.and_then(|x| x.wsd.as_ref());
    status::Known {
        mac: wsd.and_then(|w| w.mac).or_else(|| rec("mac").and_then(|m| crate::net::parse_mac(&m))),
        // The WSD record's uuid is the IPP printer-uuid.
        uuid: wsd.map(|w| w.uuid.trim().to_string()).filter(|u| !u.is_empty()).or_else(|| rec("uuid")),
        serial: rec("serial"),
        model: rec("model"),
        mdns_name: matches!(address, Address::Host(h) if h.trim_end_matches('.').to_ascii_lowercase().ends_with(".local")),
        driver_maker: crate::drivers::maker_of(&p.driver),
    }
}

/// The list as the window shows it: every printer with its kind, group, address and real
/// status, in display order. `probes`: what each network printer said (a network printer not
/// in it is being checked); `stuck`: each printer's stuck job; `journal`: this PC's entries;
/// `now`: unix seconds.
pub fn rows(snap: &Snapshot, probes: &Probes, stuck: &HashMap<Vec<u16>, Stuck>, journal: &[Entry], now: i64) -> Vec<Row> {
    let List::Printers(v) = &snap.list else { return Vec::new() };
    let mut out: Vec<Row> = v
        .iter()
        .map(|p| {
            let kind = kind_of(snap, p);
            let port = port_of(snap, p).cloned();
            let address = ports::address(kind, port.as_ref().unwrap_or(&Port { name: p.first_port().into(), ..Port::default() }));
            let (probe, resolved) = match (&address, probes.get(&p.name)) {
                (Address::Ip(_) | Address::Host(_), Some((pr, r))) => (pr.clone(), r.clone()),
                (Address::Ip(_) | Address::Host(_), None) => (Probe::Checking, None),
                (Address::Unknown(why), _) => (Probe::NoAddress(why.clone()), None),
                (Address::None, _) => (Probe::NotNetwork, None),
            };
            let shown = address_text(&address, resolved.as_deref());
            let ipv4 = match &probe {
                Probe::Done(a) => a.at.is_ipv4(),
                _ => matches!(address, Address::Ip(IpAddr::V4(_))),
            };
            let snmp_on = port.as_ref().and_then(|x| x.tcp.as_ref()).is_some_and(|t| t.snmp);
            let known = known_of(journal, p, port.as_ref(), &address);
            let line = status::real_status(&Facts { spooler: &snap.spooler, printer: p, kind, address: &shown, ipv4, snmp_on, known: &known, probe: &probe, stuck: stuck.get(&p.name), now });
            Row { printer: p.clone(), kind, group: Group::of(kind, p.connection), port, address, line }
        })
        .collect();
    // A total order: group, default first, the lower-cased name, the exact units.
    out.sort_by_key(|e| crate::printers::sort_key(&e.printer, e.kind));
    out
}

/// The installed printers as Find's matching sees them.
pub fn installed(rows: &[Row], probes: &Probes, journal: &[Entry], snap: Option<&Snapshot>) -> Vec<Installed> {
    rows.iter()
        .map(|e| {
            let probe = probes.get(&e.printer.name).map(|p| &p.0);
            let known = known_of(journal, &e.printer, e.port.as_ref(), &e.address);
            // A different device at its address is not this printer answering, and its MAC
            // and model are not this printer's.
            let other = match probe {
                Some(Probe::Done(a)) => matches!(status::ident(&known, &status::Device::of(a, a.model().as_deref())), status::Ident::Other(_)),
                _ => false,
            };
            let (answers, model) = match probe {
                Some(Probe::Done(_)) if other => (Some(false), None),
                Some(Probe::Done(a)) => (Some(a.answers()), a.model()),
                _ => (None, None),
            };
            let ip = match probe {
                Some(Probe::Done(a)) => Some(a.at),
                _ => e.address.ip(),
            };
            // The MAC: WSD's PnP-X, else the ARP answer, else the neighbour cache.
            let mac = known
                .mac
                .or(match probe {
                    Some(Probe::Done(a)) if !other => a.mac,
                    _ => None,
                })
                .or_else(|| ip.filter(|_| !other).and_then(|ip| snap.and_then(|s| s.neighbours.iter().find(|n| n.0 == ip).map(|n| n.1))));
            let mut models = vec![e.printer.driver.clone()];
            models.extend(model);
            Installed { name: e.printer.name.clone(), display: e.printer.display(), ip, mac, models, answers, pointable: matches!(e.kind, Kind::Tcp | Kind::Wsd) && !e.printer.connection, known }
        })
        .collect()
}

/// The address a host name's printer is asked at: its first IPv4 address, else its first.
pub fn target_ip(ips: &[IpAddr]) -> Option<IpAddr> {
    ips.iter().find(|a| a.is_ipv4()).or(ips.first()).copied()
}

/// One network printer asked (a host name resolved first): None for a port with no address to
/// ask (`Address::Unknown`, `Address::None`).
pub fn probe_one(net: Arc<dyn Net>, addr: &Address, path: &str, community: &str) -> Option<Probed> {
    Some(match addr {
        Address::Ip(ip) => Probed::Answers(Box::new(crate::probe::ask(net, *ip, path, community)), None),
        Address::Host(h) => match net.resolve(h) {
            Ok(ips) => {
                let ip = target_ip(&ips)?;
                Probed::Answers(Box::new(crate::probe::ask(net, ip, path, community)), Some(ips))
            }
            Err(e) => Probed::NoAddress(e),
        },
        _ => return None,
    })
}

/// Ask every printer of `work` (name, address, IPP path, community), at most `PROBE_PARALLEL` at
/// once; each batch's answers go to `send` as one wake-up. `stop` ends it before the next batch.
pub fn probe_all(net: Arc<dyn Net>, work: &[(Vec<u16>, Address, String, String)], stop: &AtomicBool, send: &dyn Fn(Vec<(Vec<u16>, Probed)>)) {
    let results = Mutex::new(Vec::new());
    for chunk in work.chunks(PROBE_PARALLEL) {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        std::thread::scope(|sc| {
            for (name, addr, path, community) in chunk {
                let net = net.clone();
                let results = &results;
                sc.spawn(move || {
                    let Some(r) = probe_one(net, addr, path, community) else { return };
                    results.lock().unwrap_or_else(|e| e.into_inner()).push((name.clone(), r));
                });
            }
        });
        // One wake-up per batch.
        let batch = std::mem::take(&mut *results.lock().unwrap_or_else(|e| e.into_inner()));
        send(batch);
    }
}
