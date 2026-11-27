//! Additive, explainable and conflict-aware risk scoring.
//!
//! Every contribution has a stable key and a human-readable reason. Duplicate
//! keys collapse to the strongest contribution, so multiple sources reporting
//! the same fact cannot inflate the score.

use whymycmd_core::{
    Confidence, FieldEvidence, ProcEvent, RiskAssessment, RiskFactor, SignatureStatus, TraitKind,
};

/// A process this short-lived is a strong launch artifact, but only when an
/// exit time is actually known.
pub const SHORT_LIFETIME_MS: i64 = 1_500;

/// Computes a `RiskAssessment` from a normalized event. Stateless.
#[derive(Debug, Clone, Copy, Default)]
pub struct RiskScorer;

impl RiskScorer {
    pub fn new() -> Self {
        Self
    }

    pub fn score(&self, event: &ProcEvent) -> RiskAssessment {
        let mut factors: Vec<RiskFactor> = Vec::new();
        let traits: Vec<TraitKind> = event
            .decoded
            .as_ref()
            .map(|decoded| decoded.traits.clone())
            .unwrap_or_default();
        let has = |kind: TraitKind| traits.contains(&kind);

        // 1. Decoded command-line traits.
        for kind in &traits {
            add(
                &mut factors,
                trait_key(*kind),
                trait_weight(*kind, event),
                trait_detail(*kind),
            );
        }

        // 2. Signature evidence. Catalog verification outranks an unsigned
        //    claim unless the claim carries strictly stronger confidence.
        let (signature, conflict) = effective_signature(event);
        if let Some(detail) = conflict {
            add(&mut factors, "signatureConflict", 0, detail);
        }
        match signature {
            SignatureStatus::Valid => add(
                &mut factors,
                "validSignature",
                -8,
                "valid catalog/authenticode signature; treated as mitigating evidence",
            ),
            SignatureStatus::Unsigned => add(
                &mut factors,
                "unsignedImage",
                15,
                "image is unsigned after resolving signature evidence",
            ),
            SignatureStatus::Invalid => add(
                &mut factors,
                "invalidSignature",
                25,
                "image signature is invalid",
            ),
            SignatureStatus::Expired => add(
                &mut factors,
                "expiredSignature",
                18,
                "image signature is expired",
            ),
            SignatureStatus::Unknown => {}
        }

        // 3. Observable anomalies that are not already covered by a trait.
        if event.window == whymycmd_core::WindowVisibility::Hidden && !has(TraitKind::HiddenWindow)
        {
            add(
                &mut factors,
                "hiddenWindow",
                12,
                "console window observed as hidden",
            );
        }
        let has_download_trait = has(TraitKind::Download);
        if !has_download_trait
            && event
                .network
                .iter()
                .any(|touch| touch.protocol.to_ascii_lowercase().starts_with("http"))
        {
            add(
                &mut factors,
                "networkTouch",
                10,
                "outbound HTTP(S) touch recorded for this process",
            );
        }

        // 4. A very short lifetime is meaningful only when we know the exit.
        if event.exit_time.is_some() && event.lifetime_ms().is_some_and(|ms| ms < SHORT_LIFETIME_MS)
        {
            add(
                &mut factors,
                "shortLifetime",
                12,
                "process exited within 1.5 s of launch",
            );
        }

        // 5. Missing sources matter only alongside genuinely suspicious signals.
        let suspicious = has(TraitKind::EncodedCommand)
            || has(TraitKind::HiddenWindow)
            || has(TraitKind::PolicyBypass)
            || has(TraitKind::Download)
            || has(TraitKind::SelfDeleting)
            || has(TraitKind::LolBin)
            || (has(TraitKind::SuspiciousPath) && suspicious_temp_path(event))
            || signature == SignatureStatus::Unsigned
            || signature == SignatureStatus::Invalid;
        if event.sources.is_empty() && suspicious {
            add(
                &mut factors,
                "unknownSource",
                10,
                "no trusted evidence source, but suspicious command traits are present",
            );
        }
        if event.elevated && suspicious && signature != SignatureStatus::Valid {
            add(
                &mut factors,
                "elevatedSuspicious",
                10,
                "suspicious launch with elevated token",
            );
        }

        let total: i32 = factors.iter().map(|factor| factor.weight as i32).sum();
        RiskAssessment::new(total.clamp(0, 100) as u8, factors)
    }
}

fn trait_key(kind: TraitKind) -> &'static str {
    match kind {
        TraitKind::EncodedCommand => "encodedCommand",
        TraitKind::HiddenWindow => "hiddenWindowCommand",
        TraitKind::PolicyBypass => "policyBypass",
        TraitKind::Download => "downloadVerb",
        TraitKind::ScriptFile => "scriptFile",
        TraitKind::SelfDeleting => "selfDeleting",
        TraitKind::LolBin => "lolBin",
        TraitKind::SuspiciousPath => "suspiciousPath",
    }
}

fn trait_detail(kind: TraitKind) -> &'static str {
    match kind {
        TraitKind::EncodedCommand => "base64 UTF-16LE encoded command payload",
        TraitKind::HiddenWindow => "command line requests a hidden/no-window launch",
        TraitKind::PolicyBypass => "execution policy or profile bypass flag",
        TraitKind::Download => "command line contains a download verb",
        TraitKind::ScriptFile => "command line invokes a script file",
        TraitKind::SelfDeleting => "command line deletes its own script/batch file",
        TraitKind::LolBin => "living-off-the-land binary referenced in command line",
        TraitKind::SuspiciousPath => "writable or downloaded path referenced in command line",
    }
}

fn trait_weight(kind: TraitKind, event: &ProcEvent) -> i16 {
    match kind {
        TraitKind::EncodedCommand => 35,
        TraitKind::HiddenWindow => 18,
        TraitKind::PolicyBypass => 25,
        TraitKind::Download => 28,
        TraitKind::ScriptFile => 16,
        TraitKind::SelfDeleting => 26,
        TraitKind::LolBin => 14,
        TraitKind::SuspiciousPath => path_weight(event),
    }
}

const TEMP_MARKERS: &[&str] = &[
    "\\temp\\",
    "\\windows\\temp\\",
    "%temp%",
    "%tmp%",
    "/tmp/",
    "$env:temp",
    "\\appdata\\local\\temp\\",
];
const DOWNLOAD_MARKERS: &[&str] = &["\\downloads\\", "downloads\\"];

fn command_text(event: &ProcEvent) -> String {
    let mut text = event.command_line.clone().unwrap_or_default();
    if let Some(script) = event
        .decoded
        .as_ref()
        .and_then(|decoded| decoded.script.as_ref())
    {
        text.push(' ');
        text.push_str(script);
    }
    text.to_ascii_lowercase()
}

fn suspicious_temp_path(event: &ProcEvent) -> bool {
    let text = command_text(event);
    TEMP_MARKERS.iter().any(|marker| text.contains(marker))
}

/// Downloads and ProgramData are common legitimate folders: they get a small
/// downgraded contribution instead of the blanket +20 applied to temp paths.
fn path_weight(event: &ProcEvent) -> i16 {
    let text = command_text(event);
    if TEMP_MARKERS.iter().any(|marker| text.contains(marker)) {
        12
    } else if DOWNLOAD_MARKERS.iter().any(|marker| text.contains(marker))
        || text.contains("\\programdata\\")
    {
        3
    } else if text.contains("\\appdata\\") || text.contains("\\users\\public\\") {
        8
    } else {
        6
    }
}

/// Resolve conflicting signature observations. Catalog status is treated as
/// `High` (`Certain` with a thumbprint); a field-evidence claim only wins when
/// it carries strictly stronger confidence. Disagreement is always recorded.
fn effective_signature(event: &ProcEvent) -> (SignatureStatus, Option<String>) {
    let catalog = event.signature.status;
    let catalog_confidence =
        if catalog == SignatureStatus::Valid && event.signature.thumbprint.is_some() {
            Confidence::Certain
        } else {
            Confidence::High
        };

    let mut effective = catalog;
    let mut conflicts: Vec<String> = Vec::new();
    for claim in signature_claims(&event.evidence) {
        let (claimed, evidence) = claim;
        if claimed == effective {
            continue;
        }
        if evidence.confidence > catalog_confidence {
            effective = claimed;
            conflicts.push(format!(
                "signature conflict: trusted {claimed:?} claim ({}, {}) over catalog {catalog:?}",
                evidence.from,
                confidence_word(evidence.confidence)
            ));
        } else {
            conflicts.push(format!(
                "signature conflict: ignored {claimed:?} claim ({}, {}) in favour of catalog {catalog:?}",
                evidence.from,
                confidence_word(evidence.confidence)
            ));
        }
    }

    let detail = if conflicts.is_empty() {
        None
    } else {
        Some(conflicts.join("; "))
    };
    (effective, detail)
}

fn signature_claims(evidence: &[FieldEvidence]) -> Vec<(SignatureStatus, &FieldEvidence)> {
    evidence
        .iter()
        .filter_map(|item| {
            let field = item.field.to_ascii_lowercase();
            if field.contains("unsigned") {
                Some((SignatureStatus::Unsigned, item))
            } else if field.contains("signature") && field.contains("valid") {
                Some((SignatureStatus::Valid, item))
            } else if field.contains("signature")
                && (field.contains("invalid") || field.contains("bad"))
            {
                Some((SignatureStatus::Invalid, item))
            } else {
                None
            }
        })
        .collect()
}

fn confidence_word(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Inferred => "inferred",
        Confidence::High => "high",
        Confidence::Certain => "certain",
    }
}

fn add(factors: &mut Vec<RiskFactor>, key: &str, weight: i16, detail: impl Into<String>) {
    if let Some(existing) = factors.iter_mut().find(|factor| factor.key == key) {
        if weight.abs() > existing.weight.abs() {
            *existing = RiskFactor::new(key, weight, detail);
        }
        return;
    }
    factors.push(RiskFactor::new(key, weight, detail));
}

pub fn has_factor(event: &ProcEvent, key: &str) -> bool {
    event.risk.factors.iter().any(|factor| factor.key == key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use whymycmd_core::{
        DecodedCommand, EvidenceKind, FieldEvidence, SignatureInfo, Verdict, WindowVisibility,
    };

    fn event() -> ProcEvent {
        ProcEvent::builder(9, "cmd.exe", 1_000)
            .source(EvidenceKind::Etw)
            .build()
    }

    fn with_traits(ev: ProcEvent, traits: &[TraitKind]) -> ProcEvent {
        let mut ev = ev;
        ev.decoded = Some(DecodedCommand {
            unwrapped: None,
            script: None,
            traits: traits.to_vec(),
            from: EvidenceKind::Etw,
        });
        ev
    }

    #[test]
    fn detected_traits_are_scored_and_deduplicated_by_key() {
        let ev = with_traits(
            event(),
            &[
                TraitKind::EncodedCommand,
                TraitKind::HiddenWindow,
                TraitKind::PolicyBypass,
                TraitKind::SelfDeleting,
                TraitKind::EncodedCommand,
            ],
        );
        let assessment = RiskScorer.score(&ev);
        let encoded = assessment
            .factors
            .iter()
            .filter(|factor| factor.key == "encodedCommand")
            .count();
        assert_eq!(encoded, 1);
        assert_eq!(assessment.score, 100, "104 raw points must clamp to 100");
        assert_eq!(assessment.verdict, Verdict::Alert);
        assert!(assessment
            .factors
            .iter()
            .all(|factor| !factor.detail.is_empty()));
    }

    #[test]
    fn common_folders_are_downgraded_not_blanket_scored() {
        let downloads = with_traits(
            ProcEvent::builder(1, "powershell.exe", 0)
                .command_line(Some(
                    "powershell -File C:\\Users\\bob\\Downloads\\a.ps1".into(),
                ))
                .build(),
            &[TraitKind::ScriptFile, TraitKind::SuspiciousPath],
        );
        let assessment = RiskScorer.score(&downloads);
        let path = assessment
            .factors
            .iter()
            .find(|f| f.key == "suspiciousPath")
            .unwrap();
        assert_eq!(path.weight, 3);
        assert_eq!(assessment.score, 19);
        assert_eq!(assessment.verdict, Verdict::Calm);

        let program_data = with_traits(
            ProcEvent::builder(1, "powershell.exe", 0)
                .command_line(Some("powershell -File C:\\ProgramData\\a.ps1".into()))
                .build(),
            &[TraitKind::SuspiciousPath],
        );
        assert_eq!(RiskScorer.score(&program_data).factors[0].weight, 3);

        let temp = with_traits(
            ProcEvent::builder(1, "powershell.exe", 0)
                .command_line(Some("powershell -File C:\\Temp\\a.ps1".into()))
                .build(),
            &[TraitKind::SuspiciousPath],
        );
        assert_eq!(RiskScorer.score(&temp).factors[0].weight, 12);
    }

    #[test]
    fn valid_catalog_signature_beats_an_inferred_unsigned_claim() {
        let ev = with_traits(
            ProcEvent::builder(1, "cmd.exe", 0)
                .signature(SignatureInfo {
                    status: SignatureStatus::Valid,
                    publisher: Some("Microsoft".into()),
                    thumbprint: Some("AA".into()),
                })
                .evidence(vec![FieldEvidence::new(
                    "unsignedClaim",
                    EvidenceKind::Wmi,
                    Confidence::Inferred,
                )])
                .build(),
            &[],
        );
        let assessment = RiskScorer.score(&ev);
        assert!(assessment
            .factors
            .iter()
            .any(|f| f.key == "signatureConflict"));
        assert!(assessment.factors.iter().any(|f| f.key == "validSignature"));
        assert!(!assessment.factors.iter().any(|f| f.key == "unsignedImage"));
        assert_eq!(assessment.score, 0);
    }

    #[test]
    fn stronger_valid_claim_beats_catalog_unsigned() {
        let ev = ProcEvent::builder(1, "cmd.exe", 0)
            .signature_status(SignatureStatus::Unsigned)
            .evidence(vec![FieldEvidence::new(
                "signatureValid",
                EvidenceKind::LiveSnapshot,
                Confidence::Certain,
            )])
            .build();
        let assessment = RiskScorer.score(&ev);
        assert!(assessment
            .factors
            .iter()
            .any(|f| f.key == "signatureConflict"));
        assert!(!assessment.factors.iter().any(|f| f.key == "unsignedImage"));
        assert_eq!(assessment.score, 0);
    }

    #[test]
    fn unknown_source_only_counts_with_suspicious_signals() {
        let mut benign = event();
        benign.sources = Default::default();
        assert_eq!(RiskScorer.score(&benign).score, 0);
        assert!(!has_factor(
            &{
                let mut scored = benign.clone();
                scored.risk = RiskScorer.score(&benign);
                scored
            },
            "unknownSource"
        ));

        let suspicious = with_traits(
            {
                let mut ev = event();
                ev.sources = Default::default();
                ev
            },
            &[TraitKind::EncodedCommand],
        );
        let assessment = RiskScorer.score(&suspicious);
        assert!(assessment.factors.iter().any(|f| f.key == "unknownSource"));
        assert_eq!(assessment.score, 45);
    }

    #[test]
    fn short_lifetime_requires_a_known_exit_time() {
        let ev = ProcEvent::builder(1, "cmd.exe", 1_000).build();
        assert!(!RiskScorer
            .score(&ev)
            .factors
            .iter()
            .any(|f| f.key == "shortLifetime"));

        let mut ended = ev.clone();
        ended.exit_time = Some(1_400);
        let assessment = RiskScorer.score(&ended);
        assert!(assessment.factors.iter().any(|f| f.key == "shortLifetime"));

        let mut long = ev;
        long.exit_time = Some(10_000);
        assert!(!RiskScorer
            .score(&long)
            .factors
            .iter()
            .any(|f| f.key == "shortLifetime"));
    }

    #[test]
    fn score_is_clamped_and_verdict_follows_thresholds() {
        let mut ev = with_traits(
            event(),
            &[
                TraitKind::EncodedCommand,
                TraitKind::Download,
                TraitKind::PolicyBypass,
                TraitKind::SelfDeleting,
                TraitKind::HiddenWindow,
                TraitKind::LolBin,
            ],
        );
        ev.window = WindowVisibility::Hidden;
        ev.signature.status = SignatureStatus::Invalid;
        let assessment = RiskScorer.score(&ev);
        assert!(assessment.score <= 100);
        assert_eq!(assessment.score, 100);
        assert_eq!(assessment.verdict, Verdict::Alert);
    }
}
