//! mappers/fieldspec.py: one field under the many names the sources give it.
use crate::value::{lower, Row, Val};
use std::borrow::Cow;

/// `v not in (None, "", [], {})`
fn some(v: &Val) -> bool {
    !v.blank() && !matches!(v, Val::List(l) if l.is_empty()) && !matches!(v, Val::Dict(d) if d.is_empty())
}

/// `get`: the first of `names` with a value, as it is written, then in any case.
pub fn get<'a>(row: &'a Row, names: &[&str]) -> Option<&'a Val> {
    if let Some(v) = names.iter().find_map(|n| row.get(n).filter(|v| some(v))) {
        return Some(v);
    }
    // Two columns with the same name in another case: Python keeps the last.
    let same = |k: &str, n: &str| if k.is_ascii() && n.is_ascii() { k.eq_ignore_ascii_case(n) } else { lower(k) == lower(n) };
    names.iter().find_map(|n| row.0.iter().rev().find(|(k, _)| same(k, n)).map(|(_, v)| v).filter(|v| some(v)))
}

/// `str(v or "")`
pub fn or_empty(v: Option<&Val>) -> Cow<'_, str> {
    v.filter(|v| v.truthy()).map_or(Cow::Borrowed(""), Val::to_text)
}

pub const PID: &[&str] = &["Pid", "PID", "pid", "process_id", "ProcessId", "ProcessID"];
pub const PPID: &[&str] = &["Ppid", "PPID", "ppid", "parent_pid", "ParentPid", "ParentProcessId", "PPid"];
pub const PROC_NAME: &[&str] = &["Name", "ImageFileName", "ProcessName", "Process", "process_name", "Image", "ImagePath", "Exe", "OriginalFileName"];
pub const CMDLINE: &[&str] = &["CommandLine", "CmdLine", "Cmdline", "Args", "Arguments", "command_line"];
pub const CREATETIME: &[&str] = &["CreateTime", "Created", "CreationTime", "StartTime", "Start", "FirstSeen", "Timestamp", "EventTime"];
pub const HOSTNAME: &[&str] = &["_hostname", "Hostname", "HostName", "host", "host_name", "Computer", "ComputerName", "Fqdn", "FQDN", "Machine"];
pub const CLIENT_ID: &[&str] = &["_client_id", "ClientId", "client_id", "ClientID"];
pub const USER: &[&str] = &["User", "UserName", "user", "Account", "AccountName", "SubjectUserName", "TargetUserName", "userPrincipalName", "SourceUser"];
pub const DOMAIN: &[&str] = &["Domain", "domain", "SubjectDomainName", "TargetDomainName", "DnsDomain", "DomainName", "ConnectedDomain"];
pub const PATH: &[&str] = &["Path", "FullPath", "FileName", "Filename", "path", "OSPath", "Source", "TargetPath", "LinkTarget"];
pub const SHA256: &[&str] = &["SHA256", "Sha256", "sha256", "Hash"];
// Velociraptor writes nested fields as "Raddr.IP".
pub const LOCAL_ADDR: &[&str] = &["LocalAddr", "Laddr.IP", "Laddr", "local_address", "LocalAddress", "Local"];
pub const REMOTE_ADDR: &[&str] = &["RemoteAddr", "Raddr.IP", "Raddr", "remote_address", "ForeignAddr", "ForeignAddress", "RemoteAddress", "Foreign", "Remote"];
pub const STATE: &[&str] = &["State", "Status", "state"];
pub const IP_ADDR: &[&str] = &["IpAddress", "ClientAddress", "SourceIP", "SourceAddress"];
pub const WORKSTATION: &[&str] = &["WorkstationName", "ClientName", "SourceHost", "Workstation"];
pub const AUTH_PKG: &[&str] = &["AuthenticationPackageName", "AuthenticationPackage", "PackageName"];
pub const LOGON_PROC: &[&str] = &["LogonProcessName", "LogonProcess"];
pub const EVENT_ID: &[&str] = &["EventID", "EID", "Id", "event_id"];
// The last four are write times of a registry key or a file: only when no better time is there.
pub const TIMES: &[&str] = &["CreateTime", "Created", "TimeCreated", "EventTime", "Timestamp", "datetime", "Mtime", "LastWriteTime", "Last Updated",
    "LastUpdated", "Atime", "_ts", "KeyMTime", "KeyLastWriteTimestamp", "CreatedTime", "CreationTime"];

/// `first_ts`
pub fn first_ts(row: &Row) -> Option<Cow<'_, str>> {
    get(row, TIMES).map(Val::to_text)
}

#[cfg(feature = "module")]
mod binding {
    use super::*;
    use crate::py::{row_from, to_py};
    use pyo3::prelude::*;
    use pyo3::types::PyDict;

    #[pyfunction]
    fn _field<'p>(py: Python<'p>, row: &Bound<'p, PyDict>, names: Vec<String>) -> PyResult<Bound<'p, PyAny>> {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        to_py(py, get(&row_from(row)?, &names).unwrap_or(&Val::Null))
    }
    #[pyfunction]
    fn _first_ts(row: &Bound<'_, PyDict>) -> PyResult<Option<String>> {
        Ok(first_ts(&row_from(row)?).map(Cow::into_owned))
    }
    #[pyfunction]
    fn _field_names() -> Vec<(&'static str, Vec<&'static str>)> {
        [("PID", PID), ("PPID", PPID), ("PROC_NAME", PROC_NAME), ("CMDLINE", CMDLINE), ("CREATETIME", CREATETIME), ("HOSTNAME", HOSTNAME),
         ("CLIENT_ID", CLIENT_ID), ("USER", USER), ("DOMAIN", DOMAIN), ("PATH", PATH), ("SHA256", SHA256), ("LOCAL_ADDR", LOCAL_ADDR),
         ("REMOTE_ADDR", REMOTE_ADDR), ("STATE", STATE), ("IP_ADDR", IP_ADDR), ("WORKSTATION", WORKSTATION), ("AUTH_PKG", AUTH_PKG),
         ("LOGON_PROC", LOGON_PROC), ("EVENT_ID", EVENT_ID), ("TIMES", TIMES)].map(|(n, l)| (n, l.to_vec())).to_vec()
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(_field, m)?)?;
        m.add_function(wrap_pyfunction!(_first_ts, m)?)?;
        m.add_function(wrap_pyfunction!(_field_names, m)?)
    }
}
#[cfg(feature = "module")]
pub use binding::register;
