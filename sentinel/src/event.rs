use sentinel_common::EventKind;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MitreAttack {
    #[serde(default)]
    pub tactic: String,
    #[serde(default)]
    pub technique: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtechnique: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageOutcome {
    pub severity: String,
    pub summary: String,
    pub reasoning: String,
    pub mitre: Vec<String>,
    pub remediation: Vec<String>,
    pub false_positive_likelihood: f64,
}

/// Strongly typed event field identifier resolved once at rule compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldId {
    Kind,
    Pid,
    Ppid,
    Uid,
    Gid,
    Comm,
    ParentComm,
    Path,
    AddrFamily,
    DstAddr,
    DstPort,
    Flags,
    Host,
    Lineage,
    ContainerId,
    PodName,
    PodNamespace,
    PodImage,
}

impl FieldId {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "kind" => Some(Self::Kind),
            "pid" => Some(Self::Pid),
            "ppid" => Some(Self::Ppid),
            "uid" => Some(Self::Uid),
            "gid" => Some(Self::Gid),
            "comm" | "image" => Some(Self::Comm),
            "parent_comm" | "parent_image" => Some(Self::ParentComm),
            "path" | "filename" => Some(Self::Path),
            "addr_family" => Some(Self::AddrFamily),
            "dst_addr" | "dst" => Some(Self::DstAddr),
            "dst_port" => Some(Self::DstPort),
            "flags" => Some(Self::Flags),
            "host" => Some(Self::Host),
            "lineage" => Some(Self::Lineage),
            "container_id" => Some(Self::ContainerId),
            "pod_name" => Some(Self::PodName),
            "namespace" | "pod_namespace" => Some(Self::PodNamespace),
            "pod_image" => Some(Self::PodImage),
            _ => None,
        }
    }

    /// Returns `true` for fields whose canonical representation is an unsigned integer.
    #[inline]
    pub const fn is_numeric(self) -> bool {
        matches!(
            self,
            Self::Pid
                | Self::Ppid
                | Self::Uid
                | Self::Gid
                | Self::AddrFamily
                | Self::DstPort
                | Self::Flags
        )
    }

    /// Relative evaluation cost for condition ordering within `All` groups (lower = evaluate first).
    #[inline]
    pub const fn eval_cost(self) -> u8 {
        match self {
            Self::Kind => 0,
            Self::AddrFamily
            | Self::DstPort
            | Self::Uid
            | Self::Gid
            | Self::Pid
            | Self::Ppid
            | Self::Flags => 1,
            Self::Comm | Self::Host => 2,
            Self::ParentComm | Self::Path | Self::DstAddr => 3,
            Self::ContainerId | Self::PodName | Self::PodNamespace | Self::PodImage => 4,
            Self::Lineage => 5,
        }
    }
}

/// Zero-allocation field accessor interface shared by `EnrichedEvent` and `RawEventView`.
pub trait EventFields {
    fn event_kind(&self) -> Option<EventKind>;
    fn field_u64(&self, id: FieldId) -> Option<u64>;
    fn with_field_str<R>(&self, id: FieldId, f: impl FnOnce(Option<&str>) -> R) -> R;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedEvent {
    pub kind: String,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub timestamp_ns: u64,
    pub timestamp: Option<String>,
    pub comm: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_comm: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr_family: Option<u8>,
    pub dst_addr: Option<String>,
    pub dst_port: Option<u16>,
    pub flags: u32,
    pub lineage: Vec<String>,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_image: Option<String>,
}

impl EnrichedEvent {
    pub fn field(&self, name: &str) -> Option<String> {
        let id = FieldId::from_name(name)?;
        self.with_field_str(id, |opt| opt.map(str::to_owned))
    }
}

impl EventFields for EnrichedEvent {
    #[inline]
    fn event_kind(&self) -> Option<EventKind> {
        EventKind::from_name(&self.kind)
    }

    #[inline]
    fn field_u64(&self, id: FieldId) -> Option<u64> {
        match id {
            FieldId::Pid => Some(self.pid as u64),
            FieldId::Ppid => Some(self.ppid as u64),
            FieldId::Uid => Some(self.uid as u64),
            FieldId::Gid => Some(self.gid as u64),
            FieldId::AddrFamily => self.addr_family.map(u64::from),
            FieldId::DstPort => self.dst_port.map(u64::from),
            FieldId::Flags => Some(self.flags as u64),
            _ => None,
        }
    }

    #[inline]
    fn with_field_str<R>(&self, id: FieldId, f: impl FnOnce(Option<&str>) -> R) -> R {
        match id {
            FieldId::Kind => f(Some(&self.kind)),
            FieldId::Comm => f(Some(&self.comm)),
            FieldId::ParentComm => f(Some(&self.parent_comm)),
            FieldId::Path => f(Some(&self.path)),
            FieldId::DstAddr => f(self.dst_addr.as_deref()),
            FieldId::Host => f(Some(&self.host)),
            FieldId::ContainerId => f(self.container_id.as_deref()),
            FieldId::PodName => f(self.pod_name.as_deref()),
            FieldId::PodNamespace => f(self.pod_namespace.as_deref()),
            FieldId::PodImage => f(self.pod_image.as_deref()),
            FieldId::Lineage => {
                if self.lineage.is_empty() {
                    f(Some(""))
                } else {
                    let joined = self.lineage.join(",");
                    f(Some(&joined))
                }
            }
            FieldId::Pid
            | FieldId::Ppid
            | FieldId::Uid
            | FieldId::Gid
            | FieldId::AddrFamily
            | FieldId::DstPort
            | FieldId::Flags => {
                if let Some(n) = self.field_u64(id) {
                    let mut buf = [0u8; 20];
                    let s = format_u64_stack(n, &mut buf);
                    f(Some(s))
                } else {
                    f(None)
                }
            }
        }
    }
}

/// Format a `u64` into a stack buffer with zero heap allocation.
#[inline]
pub(crate) fn format_u64_stack(mut n: u64, buf: &mut [u8; 20]) -> &str {
    if n == 0 {
        buf[19] = b'0';
        return unsafe { std::str::from_utf8_unchecked(&buf[19..]) };
    }
    let mut i = 20;
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    unsafe { std::str::from_utf8_unchecked(&buf[i..]) }
}

/// Format an IPv4 address (stored in network-byte-order `u32` via `to_ne_bytes`)
/// directly into a 15-byte stack buffer without `std::fmt` overhead.
#[inline]
pub(crate) fn format_ipv4_stack(ip_nbo: u32, buf: &mut [u8; 15]) -> &str {
    let octets = ip_nbo.to_ne_bytes();
    let mut pos = 0usize;
    for (idx, &oct) in octets.iter().enumerate() {
        if idx > 0 {
            buf[pos] = b'.';
            pos += 1;
        }
        if oct >= 100 {
            buf[pos] = b'0' + (oct / 100);
            buf[pos + 1] = b'0' + ((oct / 10) % 10);
            buf[pos + 2] = b'0' + (oct % 10);
            pos += 3;
        } else if oct >= 10 {
            buf[pos] = b'0' + (oct / 10);
            buf[pos + 1] = b'0' + (oct % 10);
            pos += 2;
        } else {
            buf[pos] = b'0' + oct;
            pos += 1;
        }
    }
    unsafe { std::str::from_utf8_unchecked(&buf[..pos]) }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub description: String,
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre: Option<MitreAttack>,
    pub event: EnrichedEvent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<TriageOutcome>,
    pub timestamp_ns: u64,
}
