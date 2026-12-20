//! The journal (`journal.json`): every fix with its old and new values, written
//! before it runs ("pending") and after ("done", "failed", ...), per PC by its MachineGuid (a
//! portable stick's journal holds several PCs; each sees its own). It follows the state-file
//! rules through `prefs::Store`: an unreadable file is never written over (the changes wait in
//! memory), a garbled one is kept aside as `journal.json.broken` and told, every write reads the
//! file afresh and puts this window's changes onto it, whole or not at all.
//!
//! Undo is offered only while what the fix set is still what Windows has (checked against the
//! newest read, and again by the helper). Driver installs and deletes are never done.
//!
//! The window and VibePrint-cli.exe may both write the file: the store takes the journal's
//! lock across processes around every write (`open`: a `locked` store), a new entry's id is chosen
//! under it from the file as it is then (`add`, `add_new`), and a pending entry names the program
//! making its change (`owner`), so nobody else settles it while that program runs.

pub use crate::store_lock::Owner;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// The most entries kept per PC (the oldest go).
pub const KEEP: usize = 500;

/// How the note of an entry settled by VibePrint-cli after its command was stopped begins (the
/// outcome was never written, so the entry has only what its pending form had).
pub const SETTLED_NOTE: &str = "Settled after the command that made it was stopped: ";

/// One fix.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    /// Unique within this PC's entries (unix milliseconds, bumped on a clash).
    pub id: u64,
    /// Unix seconds.
    pub at: i64,
    /// The job's name ("port-to-tcp", ...), or "jobs-delete" and "test-page" for the
    /// unelevated ones.
    pub fix: String,
    /// The printer's name (empty for the spooler).
    pub printer: String,
    /// What was there before, and what the fix set ("port", "address", "snmp", "name").
    pub old: BTreeMap<String, String>,
    pub new: BTreeMap<String, String>,
    /// "pending", "done", "failed", "declined", "refused", "unknown" (the helper went away),
    /// "undone".
    pub state: String,
    /// The outcome in words.
    pub note: String,
    /// For an undo: the entry it undid.
    pub undoes: Option<u64>,
    /// While pending: the program making the change (pid and start), so nobody else settles
    /// it while that program runs. None once it has an outcome, and in entries from before it was
    /// kept; never written when None, so other entries keep their old shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
}

/// The file: each PC's entries under its MachineGuid.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Journal {
    pub pcs: BTreeMap<String, Vec<Entry>>,
}

impl Journal {
    pub fn of(&self, pc: &str) -> Vec<Entry> {
        self.pcs.get(pc).cloned().unwrap_or_default()
    }

    /// Add or replace (by id) one entry of `pc`'s; at most `KEEP` stay.
    pub fn put(&mut self, pc: &str, e: Entry) {
        let v = self.pcs.entry(pc.to_string()).or_default();
        match v.iter_mut().find(|x| x.id == e.id) {
            Some(x) => *x = e,
            None => v.push(e),
        }
        if v.len() > KEEP {
            let n = v.len() - KEEP;
            v.drain(..n);
        }
    }

    /// A new entry of `pc`'s, its id chosen from the entries there now (`next_id`: past every id
    /// `pc` has, at least `now_ms`): the id. Called on the file as read under the journal's lock,
    /// so another program's entry of the same millisecond keeps its own id.
    pub fn add(&mut self, pc: &str, e: Entry, now_ms: u64) -> u64 {
        let id = next_id(&self.of(pc), now_ms);
        self.put(pc, Entry { id, ..e });
        id
    }

    /// A pending entry replaced by its settled form (`settled`, same id), only while THIS journal
    /// (the file as read just now, under the journal's lock) still holds it pending and its writer
    /// is gone (`gone` on its owner; an entry without one was written before owners were kept):
    /// an entry another program is still working on, or one it finished meanwhile, is never
    /// written over, and one no longer there is not put back. True when replaced. (The
    /// window settles nothing today: a pending entry stays pending in the Journal.)
    pub fn settle_orphan(&mut self, pc: &str, settled: Entry, gone: &dyn Fn(&Owner) -> bool) -> bool {
        match self.pcs.get_mut(pc).and_then(|v| v.iter_mut().find(|x| x.id == settled.id)) {
            Some(x) if x.state == "pending" && x.owner.as_ref().is_none_or(gone) => {
                *x = Entry { owner: None, ..settled };
                true
            }
            _ => false,
        }
    }

    /// Room for about `over` more bytes of the written file: the oldest entries of the
    /// other PCs go first (by time, then id), never one of `me`'s, so this PC's pending fixes
    /// and Undo history stay. How many went; 0 when no other PC has any left.
    pub fn make_room(&mut self, me: &str, over: usize) -> usize {
        let mut others: Vec<(i64, u64, &str, usize)> = Vec::new();
        for (pc, v) in self.pcs.iter().filter(|(pc, _)| pc.as_str() != me) {
            for e in v {
                // Its size as written: pretty, three levels in, and the comma after it.
                let b = serde_json::to_vec_pretty(e).unwrap_or_default();
                let lines = b.iter().filter(|&&c| c == b'\n').count() + 1;
                others.push((e.at, e.id, pc.as_str(), b.len() + 6 * lines + 2));
            }
        }
        others.sort_unstable();
        let mut gone: BTreeMap<String, std::collections::BTreeSet<u64>> = BTreeMap::new();
        let mut freed = 0;
        let mut n = 0;
        for (_, id, pc, size) in others {
            if freed >= over {
                break;
            }
            gone.entry(pc.to_string()).or_default().insert(id);
            freed += size;
            n += 1;
        }
        for (pc, ids) in gone {
            if let Some(v) = self.pcs.get_mut(&pc) {
                v.retain(|e| !ids.contains(&e.id));
                if v.is_empty() {
                    self.pcs.remove(&pc);
                }
            }
        }
        n
    }
}

/// The journal file's store.
pub type Store = crate::prefs::Store<Journal>;

/// The journal file's store for this PC (`me`, its MachineGuid): a write that would pass
/// `prefs::MAX_FILE` drops the oldest entries of other PCs first (`Journal::make_room`), so the
/// app never writes a journal it would then call garbled. Every write under the
/// journal's lock (`locked`): VibePrint-cli.exe may write the file too.
pub fn open(path: std::path::PathBuf, me: &str) -> Store {
    let me = me.to_string();
    Store::new(path).with_fit(std::sync::Arc::new(move |j: &mut Journal, over| j.make_room(&me, over))).locked()
}

/// The window's change that adds `e` under `pc` (`Journal::add`) when it is written: the id is
/// chosen then, under the journal's lock, from the file as it is at that moment, and is in the
/// returned cell once the change is in the file (a refused one was taken back). Once the cell
/// holds an id (chosen, or set by the caller for a change left waiting in memory) every later
/// application of the change puts the entry under that same id.
pub fn add_new(pc: &str, e: Entry, now_ms: u64) -> (crate::prefs::Change<Journal>, Arc<AtomicU64>) {
    let chosen = Arc::new(AtomicU64::new(0));
    let (k, c) = (pc.to_string(), chosen.clone());
    let change: crate::prefs::Change<Journal> = Arc::new(move |j: &mut Journal| match c.load(Ordering::SeqCst) {
        0 => c.store(j.add(&k, e.clone(), now_ms), Ordering::SeqCst),
        id => j.put(&k, Entry { id, ..e.clone() }),
    });
    (change, chosen)
}

/// The toast when a write made room.
pub fn trimmed_words(n: usize) -> String {
    format!("journal.json was getting too large to read back: removed the oldest {} of other PCs. This PC's fixes are all kept.", crate::text::count(n, "entry", "entries"))
}

/// A new entry's id: unix milliseconds, past every id `pc` has.
pub fn next_id(existing: &[Entry], now_ms: u64) -> u64 {
    existing.iter().map(|e| e.id + 1).max().unwrap_or(0).max(now_ms)
}

/// A TCP/IP port as the undo check needs it: (address, SNMP check on, community).
pub type TcpNow = (String, bool, String);

/// What Windows has now, as the undo check needs it.
pub struct Now<'a> {
    /// The printer's current port, if it exists.
    pub port_of: &'a dyn Fn(&str) -> Option<String>,
    /// A TCP/IP port's current address, SNMP check and community, if it exists.
    pub tcp_of: &'a dyn Fn(&str) -> Option<TcpNow>,
    /// A port exists.
    pub port_exists: &'a dyn Fn(&str) -> bool,
}

/// How to undo an entry: the job and its parameters' values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Undo {
    /// port-set: point `printer` back at `port`.
    PortSet { printer: String, port: String },
    /// port-address: `port` back to `address`.
    PortAddress { port: String, address: String },
    /// port-snmp-on / -off; turning it on puts back the community recorded when it was turned
    /// off (an entry from before that was recorded: what the port kept, else `public`), one the
    /// helper takes.
    Snmp { port: String, on: bool, community: String },
    /// printer-delete: the printer this app added, while it still uses `port`.
    Delete { printer: String, port: String },
}

/// Whether `e` can be undone now, and how; or why not, in words.
pub fn undo(e: &Entry, all: &[Entry], now: &Now) -> Result<Undo, String> {
    if e.state != "done" {
        return Err("only a fix that was done can be undone".into());
    }
    if all.iter().any(|x| x.undoes == Some(e.id) && x.state == "done") {
        return Err("it was undone already".into());
    }
    let new = |k: &str| e.new.get(k).cloned().unwrap_or_default();
    let old = |k: &str| e.old.get(k).cloned().unwrap_or_default();
    match e.fix.as_str() {
        "port-to-tcp" => {
            let cur = (now.port_of)(&e.printer).ok_or("the printer is not there any more")?;
            if !cur.eq_ignore_ascii_case(&new("port")) {
                return Err(format!("the printer no longer uses {} (it uses {cur} now)", new("port")));
            }
            if !(now.port_exists)(&old("port")) {
                return Err(format!("its old port {} is not there any more", old("port")));
            }
            Ok(Undo::PortSet { printer: e.printer.clone(), port: old("port") })
        }
        "port-address" => {
            // The helper sets an IPv4 address only: a port that pointed at a host name before
            // cannot be set back from here, so Undo is not offered for it.
            let was = old("address");
            if crate::helper::valid_ipv4(&was).is_none() {
                return Err(if was.is_empty() { "its old address is not in the journal".into() } else { format!("it pointed at {} before, and Undo can only set an address back: set that again in Windows' port settings", crate::text::clean_max(&was, 60)) });
            }
            let (addr, _, _) = (now.tcp_of)(&new("port")).ok_or("the port is not there any more")?;
            if addr != new("address") {
                return Err(format!("the port points at {addr} now, not {}", new("address")));
            }
            Ok(Undo::PortAddress { port: new("port"), address: old("address") })
        }
        "port-snmp-off" | "port-snmp-on" => {
            let on = e.fix == "port-snmp-on";
            let (_, snmp, kept) = (now.tcp_of)(&new("port")).ok_or("the port is not there any more")?;
            if snmp != on {
                return Err("the port's SNMP check was changed since".into());
            }
            if on {
                return Ok(Undo::Snmp { port: new("port"), on: false, community: String::new() });
            }
            // Turning it back on: never offered for a community the helper would refuse
            // (a vendor tool can set one longer or not ASCII).
            let community = [old("community"), kept, "public".into()].into_iter().find(|c| !c.is_empty()).unwrap_or_default();
            if !crate::helper::valid_community(&community) {
                return Err(format!("its SNMP community ('{}') is not one VibePrint can set (1 to 32 plain characters): turn the check on in the port's settings", crate::text::clean_max(&community, 40)));
            }
            Ok(Undo::Snmp { port: new("port"), on: true, community })
        }
        "printer-add" => {
            let cur = (now.port_of)(&new("name")).ok_or("the printer is not there any more")?;
            if !cur.eq_ignore_ascii_case(&new("port")) {
                return Err(format!("the printer uses {cur} now, not the port it was added with"));
            }
            Ok(Undo::Delete { printer: new("name"), port: new("port") })
        }
        _ => Err("this fix has no undo".into()),
    }
}

/// An entry in words for the journal list: "Switched to TCP/IP (IP_192.168.1.142)".
pub fn words(e: &Entry) -> String {
    let new = |k: &str| e.new.get(k).cloned().unwrap_or_default();
    let old = |k: &str| e.old.get(k).cloned().unwrap_or_default();
    let what = match e.fix.as_str() {
        "port-to-tcp" => format!("Switched to a TCP/IP port ({} → {})", old("port"), new("port")),
        "port-set" => format!("Pointed back at {}", new("port")),
        "port-address" => format!("Pointed {} at {} (was {})", new("port"), new("address"), old("address")),
        "port-snmp-off" => format!("Turned the SNMP check off on {}", new("port")),
        "port-snmp-on" => format!("Turned the SNMP check on on {}", new("port")),
        "printer-add" => format!("Added '{}' at {} ({})", new("name"), new("address"), new("port")),
        "printer-delete" => format!("Deleted '{}'", old("name")),
        "printer-online" => "Use online".to_string(),
        "queue-clear" => "Cleared the queue".to_string(),
        "jobs-delete" => format!("Deleted {} of your own jobs", new("count")),
        "spooler-restart" => "Restarted the Print Spooler".to_string(),
        "test-page" => "Printed a test page".to_string(),
        f => f.to_string(),
    };
    crate::text::clean_max(&what, 200)
}
