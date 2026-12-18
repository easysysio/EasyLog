// =============================================================================
// logtype/windows.rs — Windows event logs, forwarded by NXLog or Snare
//
// Windows can't send syslog itself; an agent on each machine reads the event
// log and forwards it. Three shapes arrive, and all of them are understood:
//
//   NXLog, JSON   `Exec $Message = to_json(); to_syslog_bsd();` — every field
//                 of the event, EventData included (TargetUserName, IpAddress,
//                 LogonType …), as a JSON object after the syslog header. The
//                 recommended setup: exact values for every column.
//   Snare         "MSWinEventLog⇥criticality⇥Security⇥counter⇥date⇥4625⇥…" —
//                 tab-separated, from the Snare agent or NXLog's
//                 to_syslog_snare(). ID, channel, provider, user, level and
//                 computer are fields; the rest is read out of the event's
//                 English message text.
//   NXLog, plain  `to_syslog_bsd()` — provider as the tag and the message
//                 text alone. The event ID is recognised from the message's
//                 first sentence, then read like Snare.
//
// Every event is stored, with its ID, channel, provider and level, the way the
// Linux type keeps every line. The events that matter for security are also
// read into structured columns (see EVENTS): failed and successful logons,
// lockouts, account and group changes, cleared logs, new services and process
// creation. Logons by machine and service accounts (WS01$, SYSTEM, logon type
// 5) are routine and stay unclassified, so "logons" means people.
//
// The address a logon came from is geolocated. The time is Windows' own when
// it carries a zone and agrees with the arrival time (NXLog's EventTime with
// an offset); otherwise — Snare's and NXLog's default zoneless local time — it
// is the arrival time.
//
// Text extraction relies on Windows' English message templates; a machine in
// another language still has every event stored, with ID, channel and level,
// but the columns read from the text stay empty. NXLog JSON is unaffected.
// =============================================================================

use std::net::IpAddr;
use std::sync::OnceLock;

use anyhow::Result;
use chrono::{DateTime, NaiveDateTime};
use duckdb::{Connection, params};
use regex::Regex;
use serde_json::{Map, Value};

use super::firewall::event_time;
use super::{Category, LogType, Meta};

/// Windows event-log handler (zero-sized).
pub struct Windows;

/// Every security event the parser recognises, as stored in `event`, in the
/// order the dashboard lists them. Other events keep "".
pub const EVENTS: [&str; 10] = [
    "logon_failed",
    "lockout",
    "logon_ok",
    "logon_explicit",
    "privileged",
    "account",
    "group",
    "log_cleared",
    "service",
    "process",
];

/// One event, normalised from whichever format it arrived in.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WinEvent {
    /// Windows' own time, in UTC, when it carried a zone.
    pub time: Option<NaiveDateTime>,
    /// The machine that logged it (Computer / Hostname).
    pub computer: String,
    /// Security, System, Application, Microsoft-Windows-Sysmon/Operational …
    pub channel: String,
    /// The event's source (provider), e.g. Microsoft-Windows-Security-Auditing.
    pub provider: String,
    pub event_id: Option<i32>,
    /// Information, Warning, Error, Critical, Verbose, Audit Success or Audit
    /// Failure.
    pub level: String,
    /// One of EVENTS, or "".
    pub event: &'static str,
    /// "success", "failure", or "".
    pub outcome: &'static str,
    /// The account the event is about: who logged on, was locked out, created,
    /// added to a group.
    pub user: String,
    pub domain: String,
    /// Who did it, when that is someone else: the admin who created the
    /// account, added the member, cleared the log.
    pub actor: String,
    pub logon_type: Option<i32>,
    /// The address a logon came from.
    pub client: String,
    pub port: Option<i32>,
    /// The client's computer name, or the caller of a lockout.
    pub workstation: String,
    /// The process involved, the new service's program, or a new process.
    pub process: String,
    /// Why a logon failed, the group, the service name, the command line …
    pub detail: String,
    /// The message's first line: what happened, in Windows' words.
    pub message: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// re(cell, pattern)
// Compiles a pattern once into its static cell and hands back the regex.
// ─────────────────────────────────────────────────────────────────────────────
fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("windows log regex is valid"))
}

// ─────────────────────────────────────────────────────────────────────────────
// full_line(raw, meta)
// The line as the agent sent it, after the syslog header. The body keeps the
// tag the syslog parser strips. A Snare line without a syslog header starts
// "host⇥MSWinEventLog", which the parser may take apart as hostname and tag;
// the hostname is put back in front when the body has lost the marker.
// ─────────────────────────────────────────────────────────────────────────────
fn full_line(raw: &str, meta: &Meta) -> String {
    let body = if meta.body.trim().is_empty() { raw } else { meta.body.as_str() };
    match meta.hostname.as_deref() {
        Some(host) if host.contains("MSWinEventLog") && !body.contains("MSWinEventLog") => {
            format!("{host} {body}")
        }
        _ => body.to_string(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// parse_line(raw, meta)
// Recognises the format, reads the event, and classifies it. Never fails: a
// line in no known shape is still kept, as its text.
// ─────────────────────────────────────────────────────────────────────────────
pub fn parse_line(raw: &str, meta: &Meta) -> WinEvent {
    let line = full_line(raw, meta);
    let line = line.trim();
    if let Some(i) = line.find("MSWinEventLog\t") {
        return snare(&line[i..], meta);
    }
    if let Some(i) = line.find('{')
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&line[i..])
    {
        return nxlog_json(&map, meta);
    }
    plain(raw, meta)
}

// ─────────────────────────────────────────────────────────────────────────────
// nxlog_json(map, meta)
// NXLog's im_msvistalog record as JSON. EventData fields arrive under their own
// names (TargetUserName, IpAddress …), which is what makes this format exact.
// ─────────────────────────────────────────────────────────────────────────────
fn nxlog_json(map: &Map<String, Value>, meta: &Meta) -> WinEvent {
    let fields = JsonFields(map);
    let mut ev = WinEvent {
        time: map.get("EventTime").and_then(Value::as_str).and_then(zoned_time),
        computer: fields.get("Hostname"),
        channel: fields.get("Channel"),
        provider: fields.get("SourceName"),
        event_id: fields.get("EventID").parse().ok(),
        level: nxlog_level(&fields.get("EventType")),
        message: first_line(&fields.get("Message")),
        ..Default::default()
    };
    if ev.computer.is_empty() {
        ev.computer = meta.hostname.clone().unwrap_or_default();
    }
    classify(&mut ev, &fields);
    ev
}

// ─────────────────────────────────────────────────────────────────────────────
// snare(line, meta)
// "MSWinEventLog⇥criticality⇥logname⇥counter⇥date⇥id⇥source⇥user⇥sidtype⇥
// type⇥computer⇥category⇥data⇥expanded message[⇥counter⇥…]". Snare's date has
// no zone, so the arrival time is used. The message has had its newlines and
// tabs turned into spaces.
// ─────────────────────────────────────────────────────────────────────────────
fn snare(line: &str, meta: &Meta) -> WinEvent {
    let f: Vec<&str> = line.split('\t').collect();
    let at = |i: usize| f.get(i).map(|s| s.trim()).unwrap_or_default().to_string();
    let message = at(13);
    let mut ev = WinEvent {
        channel: at(2),
        event_id: at(5).parse().ok(),
        provider: at(6),
        level: snare_level(&at(9)),
        computer: at(10),
        message: first_line(&message),
        ..Default::default()
    };
    if ev.computer.is_empty() {
        ev.computer = meta.hostname.clone().unwrap_or_default();
    }
    let fields = TextFields { id: ev.event_id.unwrap_or(0), msg: &message };
    classify(&mut ev, &fields);
    // Snare's own user field ("DOMAIN\user") stands in when the message names
    // no one.
    if ev.user.is_empty() && ev.actor.is_empty() {
        let user = at(7);
        if user != "N/A" && !user.is_empty() {
            let (domain, name) = user.split_once('\\').unwrap_or(("", &user));
            ev.user = name.to_string();
            ev.domain = domain.to_string();
        }
    }
    ev
}

// ─────────────────────────────────────────────────────────────────────────────
// plain(raw, meta)
// NXLog's to_syslog_bsd() without JSON: the provider is the syslog tag, the
// message follows. The event ID isn't sent, so it is recognised from the
// message's first sentence; anything unrecognised is kept as text.
// ─────────────────────────────────────────────────────────────────────────────
fn plain(raw: &str, meta: &Meta) -> WinEvent {
    // NXLog writes spaces in provider names as underscores in the tag.
    let provider = meta.tag.clone().unwrap_or_default().replace('_', " ");
    let message = raw.trim().to_string();
    let mut ev = WinEvent {
        computer: meta.hostname.clone().unwrap_or_default(),
        event_id: id_from_text(&message, &provider),
        provider,
        message: first_line(&message),
        ..Default::default()
    };
    if ev.event_id.is_some() {
        let fields = TextFields { id: ev.event_id.unwrap_or(0), msg: &message };
        classify(&mut ev, &fields);
    }
    ev
}

/// Where classify() reads an event's values: NXLog's JSON fields, or the
/// labelled lines of the message text (Snare, plain NXLog).
trait Fields {
    /// An EventData value by its Windows field name ("TargetUserName"), or ""
    /// when the event has none. "-" (Windows' "nothing") reads as "".
    fn get(&self, name: &str) -> String;
}

/// NXLog JSON: EventData fields under their own names.
struct JsonFields<'a>(&'a Map<String, Value>);

impl Fields for JsonFields<'_> {
    // ─────────────────────────────────────────────────────────────────────────
    // JsonFields::get(name)
    // Strings as they are, numbers as text (EventID is a number, LogonType a
    // string — it depends on the field).
    // ─────────────────────────────────────────────────────────────────────────
    fn get(&self, name: &str) -> String {
        let v = match self.0.get(name) {
            Some(Value::String(s)) => s.trim().to_string(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        };
        if v == "-" { String::new() } else { v }
    }
}

/// The message text, read through the labels Windows writes in it. The same
/// label ("Account Name:") appears under several headings, so each field is
/// looked up under the heading that holds it for this event ID.
struct TextFields<'a> {
    id: i32,
    msg: &'a str,
}

impl Fields for TextFields<'_> {
    // ─────────────────────────────────────────────────────────────────────────
    // TextFields::get(name)
    // Maps a Windows field name to (heading, label) for this event and reads
    // the value after the label. Unknown names read as "".
    // ─────────────────────────────────────────────────────────────────────────
    fn get(&self, name: &str) -> String {
        let target_heading = match self.id {
            4624 => "New Logon:",
            4625 => "Account For Which Logon Failed:",
            4648 => "Account Whose Credentials Were Used:",
            4740 => "Account That Was Locked Out:",
            4720 => "New Account:",
            4771 => "Account Information:",
            4728 | 4729 | 4732 | 4733 | 4756 | 4757 => "Group:",
            _ => "Target Account:",
        };
        let subject_heading = if self.id == 4688 { "Creator Subject:" } else { "Subject:" };
        let (heading, labels): (Option<&str>, &[&str]) = match name {
            "SubjectUserName" => (Some(subject_heading), &["Account Name:"]),
            "SubjectDomainName" => (Some(subject_heading), &["Account Domain:", "Domain Name:"]),
            "TargetUserName" if self.id == 4776 => (None, &["Logon Account:"]),
            "TargetUserName" if matches!(self.id, 4728 | 4729 | 4732 | 4733 | 4756 | 4757) => {
                (Some("Group:"), &["Group Name:", "Account Name:"])
            }
            "TargetUserName" => (Some(target_heading), &["Account Name:"]),
            "TargetDomainName" if self.id == 4740 => (None, &["Caller Computer Name:"]),
            "TargetDomainName" => (Some(target_heading), &["Account Domain:", "Group Domain:"]),
            "OldTargetUserName" => (None, &["Old Account Name:"]),
            "NewTargetUserName" => (None, &["New Account Name:"]),
            "MemberName" => (Some("Member:"), &["Account Name:"]),
            "MemberSid" => (Some("Member:"), &["Security ID:"]),
            "LogonType" => (None, &["Logon Type:"]),
            "IpAddress" => (None, &["Source Network Address:", "Network Address:", "Client Address:"]),
            "IpPort" => (None, &["Source Port:", "Client Port:", "Port:"]),
            "WorkstationName" | "Workstation" => (None, &["Workstation Name:", "Source Workstation:"]),
            "Status" => (None, &["Status:", "Failure Code:", "Error Code:"]),
            "SubStatus" => (None, &["Sub Status:"]),
            "FailureReason" => (None, &["Failure Reason:"]),
            "ProcessName" => (None, &["Process Name:"]),
            "NewProcessName" => (None, &["New Process Name:"]),
            "ParentProcessName" => (None, &["Creator Process Name:"]),
            "CommandLine" => (None, &["Process Command Line:"]),
            "ServiceName" => (None, &["Service Name:"]),
            "ImagePath" | "ServiceFileName" => (None, &["Service File Name:"]),
            "TargetServerName" => (Some("Target Server:"), &["Target Server Name:"]),
            "PrivilegeList" => return rest_after(self.msg, "Privileges:"),
            _ => return String::new(),
        };
        let start = heading.and_then(|h| self.msg.find(h).map(|i| i + h.len())).unwrap_or(0);
        labels
            .iter()
            .map(|label| text_value(&self.msg[start..], label))
            .find(|v| !v.is_empty())
            .unwrap_or_default()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// text_value(text, label)
// The value after the first `label` in `text`: up to the next run of two or
// more spaces, which is where Windows had a line break or tab. "-" is "".
// ─────────────────────────────────────────────────────────────────────────────
fn text_value(text: &str, label: &str) -> String {
    let Some(i) = text.find(label) else { return String::new() };
    let rest = text[i + label.len()..].trim_start();
    let end = rest.find("  ").unwrap_or(rest.len());
    let v = rest[..end].trim();
    if v == "-" { String::new() } else { v.to_string() }
}

// ─────────────────────────────────────────────────────────────────────────────
// rest_after(text, label)
// Everything after `label`, spaces collapsed: for a list that is the last
// thing in the message, like 4672's privileges.
// ─────────────────────────────────────────────────────────────────────────────
fn rest_after(text: &str, label: &str) -> String {
    text.find(label)
        .map(|i| text[i + label.len()..].split_whitespace().collect::<Vec<_>>().join(" "))
        .unwrap_or_default()
}

// ─────────────────────────────────────────────────────────────────────────────
// classify(ev, f)
// Fills the security columns for the events in EVENTS, by event ID. An event
// it doesn't know keeps only what every event has.
// ─────────────────────────────────────────────────────────────────────────────
fn classify(ev: &mut WinEvent, f: &dyn Fields) {
    let id = ev.event_id.unwrap_or(0);
    let subject = || f.get("SubjectUserName");
    match id {
        // Logons: 4624 succeeded, 4625 failed. Machine and service logons are
        // routine and stay unclassified.
        4624 | 4625 => {
            logon_fields(ev, f);
            ev.process = f.get("ProcessName");
            if id == 4625 {
                ev.event = "logon_failed";
                ev.detail = failure_reason(f);
            } else if !is_system_logon(&ev.user, ev.logon_type) {
                ev.event = "logon_ok";
            }
        }
        // Domain controller: Kerberos pre-authentication failed.
        4771 => {
            logon_fields(ev, f);
            ev.event = "logon_failed";
            ev.detail = kerberos_reason(&f.get("Status"));
        }
        // Domain controller: NTLM credential check, success or failure.
        4776 => {
            ev.user = f.get("TargetUserName");
            ev.workstation = f.get("Workstation");
            let status = f.get("Status");
            if !status.is_empty() && !is_zero(&status) {
                ev.event = "logon_failed";
                ev.detail = ntlm_reason(&status);
            }
        }
        4648 => {
            logon_fields(ev, f);
            ev.actor = subject();
            ev.process = f.get("ProcessName");
            ev.detail = f.get("TargetServerName");
            if !(is_system_account(&ev.actor) && is_system_account(&ev.user)) {
                ev.event = "logon_explicit";
            }
        }
        4672 => {
            ev.user = subject();
            ev.domain = f.get("SubjectDomainName");
            ev.detail = f.get("PrivilegeList").split_whitespace().collect::<Vec<_>>().join(" ");
            if !is_system_account(&ev.user) {
                ev.event = "privileged";
            }
        }
        4740 => {
            // The subject is always the domain controller's own account, so
            // there is no "who" to record.
            ev.user = f.get("TargetUserName");
            ev.workstation = f.get("TargetDomainName");
            ev.event = "lockout";
        }
        4720 | 4722 | 4723 | 4724 | 4725 | 4726 | 4738 | 4767 | 4781 => {
            ev.user = f.get("TargetUserName");
            ev.domain = f.get("TargetDomainName");
            ev.actor = subject();
            ev.event = "account";
            ev.detail = account_action(id).to_string();
            if id == 4781 {
                ev.user = f.get("NewTargetUserName");
                ev.detail = format!("renamed from {}", f.get("OldTargetUserName"));
            }
        }
        4728 | 4729 | 4732 | 4733 | 4756 | 4757 => {
            let member = f.get("MemberName");
            ev.user = if member.is_empty() { f.get("MemberSid") } else { short_dn(&member) };
            ev.actor = subject();
            let group = f.get("TargetUserName");
            let added = matches!(id, 4728 | 4732 | 4756);
            ev.detail = format!("{} {group}", if added { "added to" } else { "removed from" });
            ev.event = "group";
        }
        1102 | 104 => {
            ev.actor = subject();
            ev.event = "log_cleared";
            ev.detail = if id == 1102 { "Security log cleared".to_string() } else { ev.message.clone() };
        }
        7045 | 4697 => {
            ev.actor = if id == 4697 { subject() } else { String::new() };
            ev.detail = f.get("ServiceName");
            ev.process = f.get(if id == 7045 { "ImagePath" } else { "ServiceFileName" });
            ev.event = "service";
        }
        4688 => {
            ev.user = subject();
            ev.domain = f.get("SubjectDomainName");
            ev.process = f.get("NewProcessName");
            ev.detail = f.get("CommandLine");
            if ev.detail.is_empty() {
                ev.detail = f.get("ParentProcessName");
            }
            ev.event = "process";
        }
        _ => {}
    }
    ev.outcome = match (ev.level.as_str(), ev.event) {
        (_, "logon_failed" | "lockout") | ("Audit Failure", _) => "failure",
        ("Audit Success", _) | (_, "logon_ok" | "logon_explicit") => "success",
        _ => "",
    };
}

// ─────────────────────────────────────────────────────────────────────────────
// logon_fields(ev, f)
// The fields every logon event shares: account, logon type and where from.
// ─────────────────────────────────────────────────────────────────────────────
fn logon_fields(ev: &mut WinEvent, f: &dyn Fields) {
    ev.user = f.get("TargetUserName");
    ev.domain = f.get("TargetDomainName");
    ev.logon_type = f.get("LogonType").parse().ok();
    ev.client = client_address(&f.get("IpAddress"));
    ev.port = f.get("IpPort").parse().ok().filter(|p| *p > 0);
    ev.workstation = f.get("WorkstationName");
}

// ─────────────────────────────────────────────────────────────────────────────
// client_address(v)
// An address Windows logged: "::ffff:203.0.113.5" (Kerberos) unwrapped, and
// anything that isn't an address ("-", a name) dropped.
// ─────────────────────────────────────────────────────────────────────────────
fn client_address(v: &str) -> String {
    let v = v.trim().trim_start_matches("::ffff:");
    if v.parse::<IpAddr>().is_ok() { v.to_string() } else { String::new() }
}

// ─────────────────────────────────────────────────────────────────────────────
// is_system_account(name)
// Accounts that are the machine itself rather than a person: computer accounts
// (WS01$), the built-in service identities, and the per-session window and
// font-driver accounts.
// ─────────────────────────────────────────────────────────────────────────────
pub fn is_system_account(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    upper.is_empty()
        || upper.ends_with('$')
        || matches!(upper.as_str(), "SYSTEM" | "LOCAL SERVICE" | "NETWORK SERVICE" | "ANONYMOUS LOGON")
        || upper.starts_with("DWM-")
        || upper.starts_with("UMFD-")
}

// ─────────────────────────────────────────────────────────────────────────────
// is_system_logon(user, logon_type)
// A logon by the machine itself: a system account, or the system (0) and
// service (5) logon types.
// ─────────────────────────────────────────────────────────────────────────────
fn is_system_logon(user: &str, logon_type: Option<i32>) -> bool {
    is_system_account(user) || matches!(logon_type, Some(0) | Some(5))
}

// ─────────────────────────────────────────────────────────────────────────────
// failure_reason(f)
// Why a logon failed, from the status code: the sub-status when there is one,
// since it is the specific reason ("Unknown user name" where the status and
// the message only say "unknown user name or bad password"). The message's
// wording is the fallback, without its full stop; NXLog's FailureReason is an
// unresolved "%%2313" and never used. Every format gives the same answer for
// the same event.
// ─────────────────────────────────────────────────────────────────────────────
fn failure_reason(f: &dyn Fields) -> String {
    let sub = f.get("SubStatus");
    let code = if sub.is_empty() || is_zero(&sub) { f.get("Status") } else { sub };
    if !code.is_empty() {
        return ntlm_reason(&code);
    }
    let text = f.get("FailureReason");
    if text.starts_with("%%") { String::new() } else { text.trim_end_matches('.').to_string() }
}

// ─────────────────────────────────────────────────────────────────────────────
// is_zero(code)
// A status of 0x0 / 0: success.
// ─────────────────────────────────────────────────────────────────────────────
fn is_zero(code: &str) -> bool {
    u64::from_str_radix(code.trim().trim_start_matches("0x").trim_start_matches("0X"), 16) == Ok(0)
}

// ─────────────────────────────────────────────────────────────────────────────
// ntlm_reason(code)
// The NTSTATUS codes logon failures report, by meaning. An unknown code is
// shown as itself.
// ─────────────────────────────────────────────────────────────────────────────
fn ntlm_reason(code: &str) -> String {
    let upper = code.trim().to_ascii_uppercase();
    let reason = match upper.trim_start_matches("0X") {
        "C0000064" => "Unknown user name",
        "C000006A" => "Wrong password",
        "C000006D" => "Unknown user name or bad password",
        "C000006E" => "Account restriction",
        "C000006F" => "Outside allowed logon hours",
        "C0000070" => "Workstation not allowed",
        "C0000071" => "Password expired",
        "C0000072" => "Account disabled",
        "C0000133" => "Clock out of sync with the domain controller",
        "C000015B" => "Logon type not granted",
        "C0000193" => "Account expired",
        "C0000224" => "Password must be changed",
        "C0000234" => "Account locked out",
        "C0000413" => "Authentication firewall",
        "" => "",
        _ => return code.trim().to_string(),
    };
    reason.to_string()
}

// ─────────────────────────────────────────────────────────────────────────────
// kerberos_reason(code)
// The Kerberos failure codes 4771 reports, by meaning.
// ─────────────────────────────────────────────────────────────────────────────
fn kerberos_reason(code: &str) -> String {
    let n = u32::from_str_radix(code.trim().trim_start_matches("0x").trim_start_matches("0X"), 16);
    let reason = match n {
        Ok(0x6) => "Unknown user name",
        Ok(0x12) => "Account disabled, expired or locked out",
        Ok(0x17) => "Password expired",
        Ok(0x18) => "Wrong password",
        Ok(0x25) => "Clock out of sync with the domain controller",
        _ => return code.trim().to_string(),
    };
    reason.to_string()
}

// ─────────────────────────────────────────────────────────────────────────────
// account_action(id)
// What an account-management event did, in words.
// ─────────────────────────────────────────────────────────────────────────────
fn account_action(id: i32) -> &'static str {
    match id {
        4720 => "created",
        4722 => "enabled",
        4723 => "password change attempted",
        4724 => "password reset",
        4725 => "disabled",
        4726 => "deleted",
        4738 => "changed",
        4767 => "unlocked",
        4781 => "renamed",
        _ => "",
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// short_dn(dn)
// "CN=Jane Roe,OU=Staff,DC=corp,DC=example" → "Jane Roe"; anything else as is.
// ─────────────────────────────────────────────────────────────────────────────
fn short_dn(dn: &str) -> String {
    dn.strip_prefix("CN=")
        .map(|rest| rest.split(',').next().unwrap_or(rest).to_string())
        .unwrap_or_else(|| dn.to_string())
}

// ─────────────────────────────────────────────────────────────────────────────
// id_from_text(message, provider)
// The event ID of a plain-text event, from its first sentence, for the events
// classify() knows. 7045 and 4697 share their wording; the provider tells
// them apart.
// ─────────────────────────────────────────────────────────────────────────────
fn id_from_text(message: &str, provider: &str) -> Option<i32> {
    const SENTENCES: [(&str, i32); 25] = [
        ("An account was successfully logged on.", 4624),
        ("An account failed to log on.", 4625),
        ("A logon was attempted using explicit credentials.", 4648),
        ("Special privileges assigned to new logon.", 4672),
        ("A user account was locked out.", 4740),
        ("A user account was unlocked.", 4767),
        ("A user account was created.", 4720),
        ("A user account was enabled.", 4722),
        ("An attempt was made to change an account's password.", 4723),
        ("An attempt was made to reset an account's password.", 4724),
        ("A user account was disabled.", 4725),
        ("A user account was deleted.", 4726),
        ("A user account was changed.", 4738),
        ("The name of an account was changed", 4781),
        ("A member was added to a security-enabled global group.", 4728),
        ("A member was removed from a security-enabled global group.", 4729),
        ("A member was added to a security-enabled local group.", 4732),
        ("A member was removed from a security-enabled local group.", 4733),
        ("A member was added to a security-enabled universal group.", 4756),
        ("A member was removed from a security-enabled universal group.", 4757),
        ("The audit log was cleared.", 1102),
        ("Kerberos pre-authentication failed.", 4771),
        ("attempted to validate the credentials for an account.", 4776),
        ("A new process has been created.", 4688),
        ("A service was installed in the system.", 7045),
    ];
    static CLEARED: OnceLock<Regex> = OnceLock::new();
    let head = message.trim_start();
    let id = SENTENCES
        .iter()
        .find(|(s, _)| head.starts_with(s) || (s.starts_with("attempted") && head.contains(s)))
        .map(|(_, id)| *id)
        .or_else(|| re(&CLEARED, r"^The \S+ log file was cleared\.").is_match(head).then_some(104))?;
    if id == 7045 && !provider.to_ascii_lowercase().contains("service control manager") {
        return Some(4697);
    }
    Some(id)
}

// ─────────────────────────────────────────────────────────────────────────────
// nxlog_level(event_type) / snare_level(event_log_type)
// Both formats' level names, as one set: Information, Warning, Error,
// Critical, Verbose, Audit Success, Audit Failure.
// ─────────────────────────────────────────────────────────────────────────────
fn nxlog_level(event_type: &str) -> String {
    match event_type.to_ascii_uppercase().as_str() {
        "AUDIT_SUCCESS" => "Audit Success",
        "AUDIT_FAILURE" => "Audit Failure",
        "CRITICAL" => "Critical",
        "ERROR" => "Error",
        "WARNING" => "Warning",
        "INFO" | "INFORMATION" => "Information",
        "VERBOSE" | "DEBUG" => "Verbose",
        "" => "",
        _ => return event_type.to_string(),
    }
    .to_string()
}

fn snare_level(event_log_type: &str) -> String {
    match event_log_type {
        "Success Audit" => "Audit Success".to_string(),
        "Failure Audit" => "Audit Failure".to_string(),
        other => other.to_string(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// zoned_time(s)
// NXLog's EventTime in UTC, but only when it states its zone
// ("2026-12-18T10:00:00.123+01:00"). NXLog's default "2026-12-18 10:00:00" is
// the machine's local time with no zone, which can't be placed, so it reads
// as None and the arrival time is used.
// ─────────────────────────────────────────────────────────────────────────────
fn zoned_time(s: &str) -> Option<NaiveDateTime> {
    DateTime::parse_from_rfc3339(s.trim())
        .ok()
        .map(|t| t.naive_utc())
}

// ─────────────────────────────────────────────────────────────────────────────
// first_line(message)
// What happened, in Windows' words: the message up to its first line break —
// or, in flattened text, its first run of spaces — at most 300 characters.
// ─────────────────────────────────────────────────────────────────────────────
fn first_line(message: &str) -> String {
    let m = message.trim_start();
    let end = [m.find('\r'), m.find('\n'), m.find('\t'), m.find("  ")]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(m.len());
    m[..end].trim().chars().take(300).collect()
}

impl LogType for Windows {
    fn name(&self) -> &'static str {
        "windows"
    }

    fn category(&self) -> Category {
        Category::System
    }

    fn label(&self) -> &'static str {
        "Windows"
    }

    fn icon(&self) -> &'static str {
        "bi-windows"
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Windows::init_schema(conn)
    // Creates the `windows` table if absent. Every event gets a row; the
    // security columns stay empty for events outside EVENTS.
    // ─────────────────────────────────────────────────────────────────────────
    fn init_schema(&self, conn: &Connection) -> Result<()> {
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS windows (
                source_ip    VARCHAR,
                ts           TIMESTAMP,
                hostname     VARCHAR,
                channel      VARCHAR,
                provider     VARCHAR,
                event_id     INTEGER,
                level        VARCHAR,
                event        VARCHAR,
                outcome      VARCHAR,
                "user"       VARCHAR,
                domain       VARCHAR,
                actor        VARCHAR,
                logon_type   INTEGER,
                client       VARCHAR,
                port         INTEGER,
                workstation  VARCHAR,
                process      VARCHAR,
                detail       VARCHAR,
                message      VARCHAR,
                country      VARCHAR,
                country_code VARCHAR,
                received_at  TIMESTAMP,
                raw          VARCHAR
            );
            "#,
        )?;
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Windows::ingest(raw, meta, conn)
    // Stores the event, with its security columns when it has them. Only an
    // empty line is refused. The address a logon came from is geolocated; an
    // event with none has no country (NULL), so it never counts toward one.
    // ─────────────────────────────────────────────────────────────────────────
    fn ingest(&self, raw: &str, meta: &Meta, conn: &Connection) -> Result<bool> {
        let line = full_line(raw, meta);
        if line.trim().is_empty() {
            return Ok(false);
        }
        let ev = parse_line(raw, meta);
        let (country_code, country) = if ev.client.is_empty() {
            (None, None)
        } else {
            let (code, name) = crate::geo::lookup(&ev.client);
            (Some(code), Some(name))
        };
        let received = meta.received_at.naive_utc();
        conn.execute(
            r#"INSERT INTO windows
               (source_ip, ts, hostname, channel, provider, event_id, level, event, outcome,
                "user", domain, actor, logon_type, client, port, workstation, process, detail,
                message, country, country_code, received_at, raw)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"#,
            params![
                meta.source_ip,
                event_time(ev.time, received),
                ev.computer,
                ev.channel,
                ev.provider,
                ev.event_id,
                ev.level,
                ev.event,
                ev.outcome,
                ev.user,
                ev.domain,
                ev.actor,
                ev.logon_type,
                ev.client,
                ev.port,
                ev.workstation,
                ev.process,
                ev.detail,
                ev.message,
                country,
                country_code,
                received,
                line.trim(),
            ],
        )?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logtype::Registry;
    use chrono::{Duration, FixedOffset, Utc};
    use serde_json::json;

    // ─────────────────────────────────────────────────────────────────────────
    // envelope(line)
    // A received line split exactly as the syslog layer splits real traffic.
    // ─────────────────────────────────────────────────────────────────────────
    fn envelope(line: &str) -> (String, Meta) {
        crate::syslog::envelope(line, "10.0.0.30".into())
    }

    // ─────────────────────────────────────────────────────────────────────────
    // parse(line)
    // Parses a received line as the ingest path would.
    // ─────────────────────────────────────────────────────────────────────────
    fn parse(line: &str) -> WinEvent {
        let (raw, meta) = envelope(line);
        parse_line(&raw, &meta)
    }

    // ─────────────────────────────────────────────────────────────────────────
    // nxlog(record)
    // NXLog's recommended output: `$Message = to_json(); to_syslog_bsd();`.
    // ─────────────────────────────────────────────────────────────────────────
    fn nxlog(record: serde_json::Value) -> String {
        format!("<14>Dec 18 10:00:00 WS01 Microsoft-Windows-Security-Auditing[612]: {record}")
    }

    // ─────────────────────────────────────────────────────────────────────────
    // flatten(message)
    // What Snare (and NXLog's documented plain-syslog setup) does to a message:
    // every line break and tab becomes a space.
    // ─────────────────────────────────────────────────────────────────────────
    fn flatten(message: &str) -> String {
        message.replace(['\r', '\n', '\t'], " ")
    }

    // ─────────────────────────────────────────────────────────────────────────
    // snare(id, user, kind, message)
    // A Snare line from WS01 with a syslog header and the optional trailing
    // event-log counter.
    // ─────────────────────────────────────────────────────────────────────────
    fn snare_line(id: i32, user: &str, kind: &str, message: &str) -> String {
        format!(
            "<13>Dec 18 10:00:00 WS01 MSWinEventLog\t1\tSecurity\t4711\tFri Dec 18 10:00:00 2026\t{id}\t\
             Microsoft-Windows-Security-Auditing\t{user}\tN/A\t{kind}\tWS01.corp.example\tLogon\t\t{}\t812",
            flatten(message)
        )
    }

    const FAILED_LOGON: &str = "An account failed to log on.\r\n\r\nSubject:\r\n\tSecurity ID:\t\tS-1-0-0\r\n\tAccount Name:\t\t-\r\n\tAccount Domain:\t\t-\r\n\tLogon ID:\t\t0x0\r\n\r\nLogon Type:\t\t\t3\r\n\r\nAccount For Which Logon Failed:\r\n\tSecurity ID:\t\tS-1-0-0\r\n\tAccount Name:\t\tadministrator\r\n\tAccount Domain:\t\tWS01\r\n\r\nFailure Information:\r\n\tFailure Reason:\t\tUnknown user name or bad password.\r\n\tStatus:\t\t\t0xC000006D\r\n\tSub Status:\t\t0xC000006A\r\n\r\nProcess Information:\r\n\tCaller Process ID:\t0x0\r\n\tCaller Process Name:\t-\r\n\r\nNetwork Information:\r\n\tWorkstation Name:\tATTACKER-PC\r\n\tSource Network Address:\t203.0.113.50\r\n\tSource Port:\t\t0\r\n\r\nDetailed Authentication Information:\r\n\tLogon Process:\t\tNtLmSsp \r\n\tAuthentication Package:\tNTLM";

    const RDP_LOGON: &str = "An account was successfully logged on.\r\n\r\nSubject:\r\n\tSecurity ID:\t\tS-1-5-18\r\n\tAccount Name:\t\tWS01$\r\n\tAccount Domain:\t\tCORP\r\n\tLogon ID:\t\t0x3E7\r\n\r\nLogon Information:\r\n\tLogon Type:\t\t10\r\n\tRestricted Admin Mode:\tNo\r\n\tVirtual Account:\t\tNo\r\n\tElevated Token:\t\tYes\r\n\r\nImpersonation Level:\t\tImpersonation\r\n\r\nNew Logon:\r\n\tSecurity ID:\t\tS-1-5-21-1-2-3-1104\r\n\tAccount Name:\t\talice\r\n\tAccount Domain:\t\tCORP\r\n\tLogon ID:\t\t0x8F2A1\r\n\r\nProcess Information:\r\n\tProcess ID:\t\t0x4c4\r\n\tProcess Name:\t\tC:\\Windows\\System32\\svchost.exe\r\n\r\nNetwork Information:\r\n\tWorkstation Name:\tLAPTOP-7\r\n\tSource Network Address:\t198.51.100.23\r\n\tSource Port:\t\t0";

    const MEMBER_ADDED: &str = "A member was added to a security-enabled local group.\r\n\r\nSubject:\r\n\tSecurity ID:\t\tS-1-5-21-1-2-3-500\r\n\tAccount Name:\t\tadmin\r\n\tAccount Domain:\t\tCORP\r\n\tLogon ID:\t\t0x1F4A2\r\n\r\nMember:\r\n\tSecurity ID:\t\tCORP\\bob\r\n\tAccount Name:\t\t-\r\n\r\nGroup:\r\n\tSecurity ID:\t\tBUILTIN\\Administrators\r\n\tGroup Name:\t\tAdministrators\r\n\tGroup Domain:\t\tBuiltin\r\n\r\nAdditional Information:\r\n\tPrivileges:\t\t-";

    const LOG_CLEARED: &str = "The audit log was cleared.\r\nSubject:\r\n\tSecurity ID:\tS-1-5-21-1-2-3-500\r\n\tAccount Name:\tadmin\r\n\tDomain Name:\tCORP\r\n\tLogon ID:\t0x1F4A2";

    // NXLog JSON carries every field, so a failed logon comes out exact: who,
    // from where, and why — the status code read by name, since NXLog's
    // FailureReason is an unresolved "%%2313".
    #[test]
    fn reads_a_failed_logon_from_nxlog_json() {
        let ev = parse(&nxlog(json!({
            "EventTime": "2026-12-18 10:00:00", "Hostname": "WS01.corp.example",
            "EventType": "AUDIT_FAILURE", "EventID": 4625, "Channel": "Security",
            "SourceName": "Microsoft-Windows-Security-Auditing", "Message": FAILED_LOGON,
            "SubjectUserName": "-", "TargetUserName": "administrator", "TargetDomainName": "WS01",
            "Status": "0xc000006d", "SubStatus": "0xc000006a", "FailureReason": "%%2313",
            "LogonType": "3", "WorkstationName": "ATTACKER-PC", "IpAddress": "203.0.113.50", "IpPort": "0"
        })));
        assert_eq!(ev.event_id, Some(4625));
        assert_eq!(ev.event, "logon_failed");
        assert_eq!(ev.outcome, "failure");
        assert_eq!(ev.level, "Audit Failure");
        assert_eq!(ev.channel, "Security");
        assert_eq!(ev.computer, "WS01.corp.example");
        assert_eq!((ev.user.as_str(), ev.domain.as_str()), ("administrator", "WS01"));
        assert_eq!(ev.logon_type, Some(3));
        assert_eq!(ev.client, "203.0.113.50");
        assert_eq!(ev.port, None);
        assert_eq!(ev.workstation, "ATTACKER-PC");
        assert_eq!(ev.detail, "Wrong password");
        assert_eq!(ev.message, "An account failed to log on.");
        // NXLog's default EventTime has no zone: the arrival time is used.
        assert_eq!(ev.time, None);
    }

    // The same event from Snare: fields from the tab-separated header, the
    // rest read from the flattened message text.
    #[test]
    fn reads_a_failed_logon_from_snare() {
        let ev = parse(&snare_line(4625, "N/A", "Failure Audit", FAILED_LOGON));
        assert_eq!(ev.event_id, Some(4625));
        assert_eq!(ev.provider, "Microsoft-Windows-Security-Auditing");
        assert_eq!(ev.channel, "Security");
        assert_eq!(ev.computer, "WS01.corp.example");
        assert_eq!(ev.level, "Audit Failure");
        assert_eq!(ev.event, "logon_failed");
        assert_eq!((ev.user.as_str(), ev.domain.as_str()), ("administrator", "WS01"));
        assert_eq!(ev.logon_type, Some(3));
        assert_eq!(ev.client, "203.0.113.50");
        assert_eq!(ev.workstation, "ATTACKER-PC");
        // The sub-status names the reason; the message only says "unknown
        // user name or bad password" — the same answer NXLog JSON gives.
        assert_eq!(ev.detail, "Wrong password");
        assert_eq!(ev.message, "An account failed to log on.");
    }

    // Snare can send without a syslog header, starting with the host name.
    #[test]
    fn reads_snare_without_a_syslog_header() {
        let line = snare_line(4625, "N/A", "Failure Audit", FAILED_LOGON);
        let bare = format!("WS01\t{}", &line[line.find("MSWinEventLog").unwrap()..]);
        let ev = parse(&bare);
        assert_eq!(ev.event_id, Some(4625));
        assert_eq!(ev.user, "administrator");
        assert_eq!(ev.client, "203.0.113.50");
    }

    // NXLog's plain to_syslog_bsd() sends no event ID; it is recognised from
    // the first sentence, and the fields read like Snare's.
    #[test]
    fn reads_plain_nxlog_by_its_wording() {
        let line = format!(
            "<14>Dec 18 10:00:00 WS01 Microsoft-Windows-Security-Auditing[612]: {}",
            flatten(FAILED_LOGON)
        );
        let ev = parse(&line);
        assert_eq!(ev.event_id, Some(4625));
        assert_eq!(ev.provider, "Microsoft-Windows-Security-Auditing");
        assert_eq!(ev.computer, "WS01");
        assert_eq!(ev.event, "logon_failed");
        assert_eq!(ev.user, "administrator");
        assert_eq!(ev.client, "203.0.113.50");

        let svc = parse("<14>Dec 18 10:00:00 WS01 Service_Control_Manager[448]: A service was installed in the system.  Service Name:  UpdaterSvc  Service File Name:  C:\\Users\\Public\\upd.exe  Service Type:  user mode service");
        assert_eq!(svc.provider, "Service Control Manager");
        assert_eq!(svc.event_id, Some(7045));
        assert_eq!(svc.event, "service");
        assert_eq!((svc.detail.as_str(), svc.process.as_str()), ("UpdaterSvc", "C:\\Users\\Public\\upd.exe"));
    }

    // "Logons" means people: an RDP logon is one; the machine account's
    // network logon and the service logon are routine.
    #[test]
    fn counts_people_logging_on_not_machines() {
        let rdp = parse(&snare_line(4624, "N/A", "Success Audit", RDP_LOGON));
        assert_eq!(rdp.event, "logon_ok");
        assert_eq!(rdp.outcome, "success");
        assert_eq!((rdp.user.as_str(), rdp.domain.as_str()), ("alice", "CORP"));
        assert_eq!(rdp.logon_type, Some(10));
        assert_eq!(rdp.client, "198.51.100.23");
        assert_eq!(rdp.workstation, "LAPTOP-7");
        assert_eq!(rdp.process, "C:\\Windows\\System32\\svchost.exe");

        let base = json!({"EventType": "AUDIT_SUCCESS", "EventID": 4624, "Channel": "Security"});
        let with = |extra: serde_json::Value| {
            let mut r = base.clone();
            r.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            parse(&nxlog(r))
        };
        let machine = with(json!({"TargetUserName": "WS01$", "LogonType": "3", "IpAddress": "10.0.0.31"}));
        assert_eq!((machine.event, machine.user.as_str()), ("", "WS01$"));
        let service = with(json!({"TargetUserName": "svc_backup", "LogonType": "5"}));
        assert_eq!(service.event, "");
        let person = with(json!({"TargetUserName": "alice", "LogonType": "2"}));
        assert_eq!(person.event, "logon_ok");
        // An unknown logon type still counts; a missing address is no address.
        assert_eq!(person.client, "");
    }

    // Changes: who was added to which group and by whom, lockouts, new
    // accounts, cleared logs, new services.
    #[test]
    fn reads_account_group_and_audit_changes() {
        let local = parse(&snare_line(4732, "CORP\\admin", "Success Audit", MEMBER_ADDED));
        assert_eq!(local.event, "group");
        assert_eq!((local.user.as_str(), local.actor.as_str()), ("CORP\\bob", "admin"));
        assert_eq!(local.detail, "added to Administrators");

        let domain = parse(&nxlog(json!({
            "EventID": 4728, "EventType": "AUDIT_SUCCESS", "Channel": "Security",
            "MemberName": "CN=Jane Roe,OU=Staff,DC=corp,DC=example", "MemberSid": "S-1-5-21-1-2-3-1201",
            "TargetUserName": "Domain Admins", "SubjectUserName": "admin"
        })));
        assert_eq!((domain.user.as_str(), domain.detail.as_str()), ("Jane Roe", "added to Domain Admins"));

        let lockout = parse(&nxlog(json!({
            "EventID": 4740, "EventType": "AUDIT_SUCCESS",
            "TargetUserName": "bob", "TargetDomainName": "WS7", "SubjectUserName": "DC01$"
        })));
        assert_eq!(lockout.event, "lockout");
        assert_eq!(lockout.outcome, "failure");
        assert_eq!((lockout.user.as_str(), lockout.workstation.as_str()), ("bob", "WS7"));
        assert_eq!(lockout.actor, "", "the DC's own account isn't a who");

        let created = parse(&nxlog(json!({
            "EventID": 4720, "EventType": "AUDIT_SUCCESS",
            "TargetUserName": "helpdesk2", "TargetDomainName": "CORP", "SubjectUserName": "admin"
        })));
        assert_eq!(created.event, "account");
        assert_eq!((created.user.as_str(), created.actor.as_str(), created.detail.as_str()), ("helpdesk2", "admin", "created"));

        let cleared = parse(&snare_line(1102, "N/A", "Success Audit", LOG_CLEARED));
        assert_eq!(cleared.event, "log_cleared");
        assert_eq!((cleared.actor.as_str(), cleared.user.as_str()), ("admin", ""));
        assert_eq!(cleared.detail, "Security log cleared");

        let service = parse(&nxlog(json!({
            "EventID": 7045, "EventType": "INFO", "Channel": "System", "SourceName": "Service Control Manager",
            "ServiceName": "UpdaterSvc", "ImagePath": "C:\\Users\\Public\\upd.exe"
        })));
        assert_eq!(service.event, "service");
        assert_eq!(service.level, "Information");
        assert_eq!((service.detail.as_str(), service.process.as_str()), ("UpdaterSvc", "C:\\Users\\Public\\upd.exe"));
    }

    // Domain controllers: Kerberos and NTLM failures, with the IPv4-mapped
    // address Kerberos logs unwrapped. A successful NTLM check is routine.
    #[test]
    fn reads_domain_controller_failures() {
        let kerberos = parse(&nxlog(json!({
            "EventID": 4771, "EventType": "AUDIT_FAILURE",
            "TargetUserName": "bob", "IpAddress": "::ffff:203.0.113.9", "IpPort": "50122", "Status": "0x18"
        })));
        assert_eq!(kerberos.event, "logon_failed");
        assert_eq!((kerberos.client.as_str(), kerberos.port), ("203.0.113.9", Some(50122)));
        assert_eq!(kerberos.detail, "Wrong password");

        let ntlm = |status: &str| {
            parse(&nxlog(json!({
                "EventID": 4776, "TargetUserName": "bob", "Workstation": "WS7", "Status": status
            })))
        };
        assert_eq!((ntlm("0xc0000064").event, ntlm("0xc0000064").detail.as_str()), ("logon_failed", "Unknown user name"));
        assert_eq!(ntlm("0x0").event, "");
    }

    // Privileges and new processes name the person, not the machine; the
    // machine's own are routine. Other events are kept with what every event
    // has.
    #[test]
    fn reads_privileges_processes_and_everything_else() {
        let admin = parse(&nxlog(json!({
            "EventID": 4672, "SubjectUserName": "admin",
            "PrivilegeList": "SeSecurityPrivilege\r\n\t\t\tSeDebugPrivilege"
        })));
        assert_eq!((admin.event, admin.detail.as_str()), ("privileged", "SeSecurityPrivilege SeDebugPrivilege"));
        assert_eq!(parse(&nxlog(json!({"EventID": 4672, "SubjectUserName": "SYSTEM"}))).event, "");

        let process = parse(&nxlog(json!({
            "EventID": 4688, "SubjectUserName": "alice", "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "cmd.exe /c whoami"
        })));
        assert_eq!(process.event, "process");
        assert_eq!((process.user.as_str(), process.detail.as_str()), ("alice", "cmd.exe /c whoami"));

        let other = parse(&nxlog(json!({
            "EventID": 7036, "EventType": "INFO", "Channel": "System", "SourceName": "Service Control Manager",
            "Message": "The Print Spooler service entered the running state."
        })));
        assert_eq!((other.event, other.event_id, other.level.as_str()), ("", Some(7036), "Information"));
        assert_eq!(other.message, "The Print Spooler service entered the running state.");

        let text = parse("<14>Dec 18 10:00:00 WS01 SomeAgent[1]: something without a known shape {not json");
        assert_eq!((text.event, text.event_id), ("", None));
        assert_eq!(text.message, "something without a known shape {not json");
    }

    // Windows' own time is used when NXLog states its zone and it agrees with
    // the arrival time; a clock hours off, or a zoneless time, is not.
    #[test]
    fn trusts_the_event_time_only_with_a_zone_that_agrees() {
        let conn = conn();
        let zone = FixedOffset::east_opt(2 * 3600).unwrap();
        let close = (Utc::now() - Duration::seconds(40)).with_timezone(&zone);
        let far = (Utc::now() - Duration::hours(5)).with_timezone(&zone);
        for (id, time) in [(1, close.to_rfc3339()), (2, far.to_rfc3339()), (3, "2026-12-18 10:00:00".into())] {
            let (raw, meta) = envelope(&nxlog(json!({"EventID": 7036, "RecordNumber": id, "EventTime": time})));
            Windows.ingest(&raw, &meta, &conn).unwrap();
        }
        let lag = |id: i32| -> i64 {
            conn.query_row(
                "SELECT epoch(received_at) - epoch(ts) FROM windows WHERE raw LIKE ?",
                [format!("%\"RecordNumber\":{id}%")],
                |r| r.get::<_, f64>(0),
            )
            .unwrap()
            .round() as i64
        };
        assert!((39..=41).contains(&lag(1)), "zoned and close: Windows' time");
        assert_eq!(lag(2), 0, "zoned but hours off: arrival time");
        assert_eq!(lag(3), 0, "no zone: arrival time");
    }

    fn conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        Registry::with_defaults().init_all(&conn).unwrap();
        conn
    }

    // Stored with its columns; the logon's address gets a country, an event
    // without one doesn't.
    #[test]
    fn stores_every_event_with_its_columns() {
        let conn = conn();
        for line in [
            snare_line(4625, "N/A", "Failure Audit", FAILED_LOGON),
            nxlog(json!({"EventID": 7036, "Channel": "System"})),
        ] {
            let (raw, meta) = envelope(&line);
            assert!(Windows.ingest(&raw, &meta, &conn).unwrap());
        }
        type Row = (Option<i32>, String, String, Option<String>, String);
        let rows: Vec<Row> = conn
            .prepare(r#"SELECT event_id, event, "user", country, raw FROM windows ORDER BY event_id DESC"#)
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!((rows[0].0, rows[0].1.as_str(), rows[0].2.as_str()), (Some(7036), "", ""));
        assert_eq!(rows[0].3, None);
        assert_eq!((rows[1].0, rows[1].1.as_str(), rows[1].2.as_str()), (Some(4625), "logon_failed", "administrator"));
        assert!(rows[1].3.is_some());
        assert!(rows[1].4.starts_with("MSWinEventLog\t1\tSecurity"));
    }
}
