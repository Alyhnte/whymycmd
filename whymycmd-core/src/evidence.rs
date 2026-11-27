//! Evidence provenance: where a fact came from and how sure we are.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// A source of forensic evidence. String form is lowerCamelCase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EvidenceKind {
    Etw,
    BlackBox,
    Wmi,
    Sysmon,
    SecurityLog,
    ScriptBlockLog,
    TaskLog,
    WmiActivityLog,
    Prefetch,
    Bam,
    AmCache,
    UserAssist,
    LiveSnapshot,
    PowerLog,
}

impl EvidenceKind {
    /// All kinds in bit order; bit `i` of [`EvidenceSet`] belongs to `ALL[i]`.
    pub const ALL: [Self; 14] = [
        Self::Etw,
        Self::BlackBox,
        Self::Wmi,
        Self::Sysmon,
        Self::SecurityLog,
        Self::ScriptBlockLog,
        Self::TaskLog,
        Self::WmiActivityLog,
        Self::Prefetch,
        Self::Bam,
        Self::AmCache,
        Self::UserAssist,
        Self::LiveSnapshot,
        Self::PowerLog,
    ];

    /// Stable lowerCamelCase spelling used in JSON, CLI output and rule files.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Etw => "etw",
            Self::BlackBox => "blackBox",
            Self::Wmi => "wmi",
            Self::Sysmon => "sysmon",
            Self::SecurityLog => "securityLog",
            Self::ScriptBlockLog => "scriptBlockLog",
            Self::TaskLog => "taskLog",
            Self::WmiActivityLog => "wmiActivityLog",
            Self::Prefetch => "prefetch",
            Self::Bam => "bam",
            Self::AmCache => "amCache",
            Self::UserAssist => "userAssist",
            Self::LiveSnapshot => "liveSnapshot",
            Self::PowerLog => "powerLog",
        }
    }

    /// Parse a lowerCamelCase spelling. Case-sensitive, like the JSON spelling.
    /// The `FromStr` trait is implemented as well and returns `crate::Error`.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == s)
    }

    /// Single bit representing this kind in an [`EvidenceSet`].
    pub fn bit(self) -> u32 {
        1u32 << (self as u32)
    }
}

impl fmt::Display for EvidenceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EvidenceKind {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str(s)
            .ok_or_else(|| crate::Error::InvalidInput(format!("unknown evidence kind: {s}")))
    }
}

impl From<&EvidenceKind> for EvidenceKind {
    fn from(kind: &EvidenceKind) -> Self {
        *kind
    }
}

/// Bit set of contributing evidence sources. Serialized as a plain `u32`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EvidenceSet(pub u32);

impl EvidenceSet {
    pub const EMPTY: Self = Self(0);
    pub const ALL: Self = Self((1u32 << 14) - 1);

    pub fn bits(self) -> u32 {
        self.0
    }

    pub fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Accepts a value or a reference to a kind.
    pub fn contains(&self, kind: impl Into<EvidenceKind>) -> bool {
        self.0 & kind.into().bit() != 0
    }

    pub fn insert(&mut self, kind: impl Into<EvidenceKind>) {
        self.0 |= kind.into().bit();
    }

    pub fn with(mut self, kind: impl Into<EvidenceKind>) -> Self {
        self.insert(kind);
        self
    }

    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Known evidence kinds in declaration order.
    pub fn iter(self) -> impl Iterator<Item = EvidenceKind> + Clone {
        EvidenceKind::ALL
            .into_iter()
            .filter(move |kind| self.contains(*kind))
    }
}

impl FromIterator<EvidenceKind> for EvidenceSet {
    fn from_iter<T: IntoIterator<Item = EvidenceKind>>(iter: T) -> Self {
        let mut set = Self::EMPTY;
        for kind in iter {
            set.insert(kind);
        }
        set
    }
}

impl<'a> FromIterator<&'a EvidenceKind> for EvidenceSet {
    fn from_iter<T: IntoIterator<Item = &'a EvidenceKind>>(iter: T) -> Self {
        iter.into_iter().copied().collect()
    }
}

impl Extend<EvidenceKind> for EvidenceSet {
    fn extend<T: IntoIterator<Item = EvidenceKind>>(&mut self, iter: T) {
        for kind in iter {
            self.insert(kind);
        }
    }
}

impl std::ops::BitOr for EvidenceSet {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

/// How strongly a fact is established. `Inferred < High < Certain`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub enum Confidence {
    #[default]
    Inferred,
    High,
    Certain,
}

/// Authenticode/catalog verification result.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SignatureStatus {
    #[default]
    Unknown,
    Unsigned,
    Valid,
    Invalid,
    Expired,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    pub publisher: Option<String>,
    pub thumbprint: Option<String>,
}

impl SignatureInfo {
    pub fn new(status: SignatureStatus) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }
}

/// One attributed field value, with its source and confidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldEvidence {
    pub field: String,
    pub from: EvidenceKind,
    pub confidence: Confidence,
}

impl FieldEvidence {
    pub fn new(field: impl Into<String>, from: EvidenceKind, confidence: Confidence) -> Self {
        Self {
            field: field.into(),
            from,
            confidence,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_kind_strings_round_trip() {
        for kind in EvidenceKind::ALL {
            let text = kind.as_str();
            assert_eq!(EvidenceKind::from_str(text), Some(kind));
            assert_eq!(text.parse::<EvidenceKind>().unwrap(), kind);
            assert_eq!(serde_json::to_string(&kind).unwrap(), format!("\"{text}\""));
            assert_eq!(
                serde_json::from_str::<EvidenceKind>(&format!("\"{text}\"")).unwrap(),
                kind
            );
        }
        assert_eq!(EvidenceKind::from_str("blackbox"), None);
        assert!("bogus".parse::<EvidenceKind>().is_err());
    }

    #[test]
    fn evidence_set_bits_and_iteration() {
        let set: EvidenceSet = [EvidenceKind::Etw, EvidenceKind::AmCache, EvidenceKind::Etw]
            .into_iter()
            .collect();
        let amcache = EvidenceKind::AmCache;
        assert!(set.contains(EvidenceKind::Etw));
        assert!(set.contains(EvidenceKind::from(&amcache)));
        assert!(!set.contains(EvidenceKind::Bam));
        assert_eq!(
            set.iter().collect::<Vec<_>>(),
            vec![EvidenceKind::Etw, EvidenceKind::AmCache]
        );
        assert_eq!(
            set.bits(),
            EvidenceKind::Etw.bit() | EvidenceKind::AmCache.bit()
        );
        assert_eq!(serde_json::to_string(&set).unwrap(), set.bits().to_string());
    }

    #[test]
    fn evidence_set_union_and_all() {
        let a = EvidenceSet::EMPTY.with(EvidenceKind::Etw);
        let b = EvidenceSet::EMPTY.with(EvidenceKind::BlackBox);
        assert_eq!(a.union(b), EvidenceSet::from_bits(a.bits() | b.bits()));
        assert_eq!(EvidenceSet::ALL.iter().count(), 14);
        assert!(EvidenceSet::ALL.contains(EvidenceKind::PowerLog));
    }

    #[test]
    fn confidence_ordering() {
        assert!(Confidence::Inferred < Confidence::High);
        assert!(Confidence::High < Confidence::Certain);
        assert_eq!(Confidence::default(), Confidence::Inferred);
    }

    #[test]
    fn field_evidence_json_is_camel_case() {
        let item = FieldEvidence::new("imagePath", EvidenceKind::BlackBox, Confidence::High);
        let json = serde_json::to_string(&item).unwrap();
        assert!(json.contains("\"from\":\"blackBox\""));
        assert!(json.contains("\"confidence\":\"high\""));
        assert_eq!(serde_json::from_str::<FieldEvidence>(&json).unwrap(), item);
    }
}
