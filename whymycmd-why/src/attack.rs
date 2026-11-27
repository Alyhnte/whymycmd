//! Evidence-established MITRE ATT&CK mapping.
//!
//! The map deliberately under-claims: a process whose parent is Office or a
//! browser is *not* "Malicious File" execution. A download/macro artifact
//! signal must actually be present.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use whymycmd_core::{Confidence, LaunchKind, NetworkTouch, ProcEvent, TraitKind};

/// One ATT&CK technique and the reason it was attached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttackTechnique {
    pub id: String,
    pub name: String,
    pub reason: String,
}

impl AttackTechnique {
    pub fn new(id: &'static str, name: &'static str, reason: impl Into<String>) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            reason: reason.into(),
        }
    }
}

/// Maps observed evidence to ATT&CK IDs, de-duplicated by ID.
#[derive(Debug, Clone, Copy, Default)]
pub struct AttackMap;

impl AttackMap {
    pub fn new() -> Self {
        Self
    }

    pub fn map(&self, event: &ProcEvent) -> Vec<AttackTechnique> {
        let mut out: Vec<AttackTechnique> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut push = |id: &'static str, name: &'static str, reason: String| {
            if seen.insert(id.to_string()) {
                out.push(AttackTechnique::new(id, name, reason));
            }
        };

        let traits: HashSet<TraitKind> = event
            .decoded
            .as_ref()
            .map(|decoded| decoded.traits.iter().copied().collect())
            .unwrap_or_default();
        let has = |kind: TraitKind| traits.contains(&kind);
        let image = base_name(&event.image_name).to_ascii_lowercase();
        let parent = event
            .parent_image_name
            .as_deref()
            .map(base_name)
            .unwrap_or("")
            .to_ascii_lowercase();
        let text = evidence_text(event);
        let attribution = event
            .attribution
            .as_ref()
            .filter(|item| item.confidence >= Confidence::High);

        if has(TraitKind::EncodedCommand) {
            push(
                "T1027",
                "Obfuscated Files or Information",
                "base64 UTF-16LE encoded command payload was decoded".into(),
            );
        }
        if has(TraitKind::EncodedCommand)
            || ((image == "powershell.exe" || image == "pwsh.exe")
                && (has(TraitKind::ScriptFile)
                    || event
                        .decoded
                        .as_ref()
                        .and_then(|decoded| decoded.script.as_ref())
                        .is_some()))
        {
            push(
                "T1059.001",
                "Command and Scripting Interpreter: PowerShell",
                "PowerShell script or encoded payload observed".into(),
            );
        }
        if image == "cmd.exe"
            && (has(TraitKind::ScriptFile)
                || has(TraitKind::Download)
                || has(TraitKind::EncodedCommand))
        {
            push(
                "T1059.003",
                "Command and Scripting Interpreter: Windows Command Shell",
                "command shell used to run a script, download or encoded payload".into(),
            );
        }
        if (image == "wscript.exe" || image == "cscript.exe" || image == "mshta.exe")
            && has(TraitKind::ScriptFile)
        {
            let (id, name) = if image == "mshta.exe" {
                ("T1059.007", "Command and Scripting Interpreter: JavaScript")
            } else {
                (
                    "T1059.005",
                    "Command and Scripting Interpreter: Visual Basic",
                )
            };
            push(id, name, "script host invoked with a script file".into());
        }

        if has(TraitKind::Download) {
            push(
                "T1105",
                "Ingress Tool Transfer",
                "download verb present in command line".into(),
            );
        } else if has_http_touch(&event.network) {
            push(
                "T1105",
                "Ingress Tool Transfer",
                "outbound HTTP(S) touch recorded for this process".into(),
            );
        }

        if has(TraitKind::SelfDeleting) {
            push(
                "T1070.004",
                "Indicator Removal: File Deletion",
                "command line deletes its own artifact".into(),
            );
        }
        if has(TraitKind::HiddenWindow) {
            push(
                "T1564.003",
                "Hide Artifacts: Hidden Window",
                "hidden window or CREATE_NO_WINDOW requested by command line".into(),
            );
        }

        if has(TraitKind::LolBin) {
            let proxy = if text.contains("regsvr32") || image == "regsvr32.exe" {
                Some(("T1218.010", "System Binary Proxy Execution: Regsvr32"))
            } else if text.contains("rundll32") || image == "rundll32.exe" {
                Some(("T1218.011", "System Binary Proxy Execution: Rundll32"))
            } else if text.contains("mshta") || image == "mshta.exe" {
                Some(("T1218.005", "System Binary Proxy Execution: Mshta"))
            } else if text.contains("msiexec") || image == "msiexec.exe" {
                Some(("T1218.007", "System Binary Proxy Execution: Msiexec"))
            } else if text.contains("bitsadmin") {
                Some(("T1197", "BITS Jobs"))
            } else {
                None
            };
            let (id, name) = proxy.unwrap_or(("T1218", "System Binary Proxy Execution"));
            push(
                id,
                name,
                "living-off-the-land binary referenced in command line".into(),
            );
        }

        if let Some(attribution) = attribution {
            match attribution.kind {
                LaunchKind::ScheduledTask => push(
                    "T1053.005",
                    "Scheduled Task/Job: Scheduled Task",
                    format!(
                        "attributed to task {}",
                        attribution.name.as_deref().unwrap_or("?")
                    ),
                ),
                LaunchKind::RunKey | LaunchKind::StartupFolder => push(
                    "T1547.001",
                    "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
                    "attributed to an autostart location".into(),
                ),
                LaunchKind::Service => push(
                    "T1543.003",
                    "Create or Modify System Process: Windows Service",
                    "attributed to a service launch".into(),
                ),
                LaunchKind::WmiSubscription => push(
                    "T1047",
                    "Windows Management Instrumentation",
                    "attributed to a WMI subscription".into(),
                ),
                _ => {}
            }
        }

        // T1204.002 requires an actual artifact signal. Office/browser parentage
        // by itself is not enough.
        if has_malicious_file_signal(event, &traits, &text, &image, &parent) {
            push(
                "T1204.002",
                "User Execution: Malicious File",
                "downloaded or macro-enabled artifact was actually executed".into(),
            );
        }

        out
    }
}

fn base_name(value: &str) -> &str {
    value
        .trim_matches('"')
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(value)
}

fn evidence_text(event: &ProcEvent) -> String {
    let mut text = event
        .command_line
        .clone()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if let Some(script) = event
        .decoded
        .as_ref()
        .and_then(|decoded| decoded.script.as_ref())
    {
        text.push(' ');
        text.push_str(&script.to_ascii_lowercase());
    }
    text
}

fn has_http_touch(network: &[NetworkTouch]) -> bool {
    network
        .iter()
        .any(|touch| touch.protocol.to_ascii_lowercase().starts_with("http"))
}

const MACRO_MARKS: &[&str] = &[
    ".docm",
    ".xlsm",
    ".pptm",
    ".dotm",
    ".xlam",
    "autoopen",
    "auto_open",
    "workbook_open",
    "document_open",
    "vba",
];
const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "python.exe",
    "node.exe",
];
const OFFICE_HOSTS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "soffice.bin",
    "soffice.exe",
];
const BROWSER_HOSTS: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "iexplore.exe",
    "opera.exe",
    "brave.exe",
];

fn has_malicious_file_signal(
    event: &ProcEvent,
    traits: &HashSet<TraitKind>,
    text: &str,
    image: &str,
    parent: &str,
) -> bool {
    let macro_artifact = MACRO_MARKS.iter().any(|mark| text.contains(mark));
    if macro_artifact
        && (OFFICE_HOSTS.contains(&parent)
            || OFFICE_HOSTS.contains(&image)
            || BROWSER_HOSTS.contains(&parent))
    {
        return true;
    }
    let download_and_script = traits.contains(&TraitKind::Download)
        && (traits.contains(&TraitKind::ScriptFile)
            || SCRIPT_HOSTS.contains(&image)
            || text.contains("downloadstring")
            || text.contains("downloadfile"));
    if download_and_script {
        return true;
    }
    has_http_touch(&event.network)
        && (traits.contains(&TraitKind::ScriptFile) || SCRIPT_HOSTS.contains(&image))
}

#[cfg(test)]
mod tests {
    use super::*;
    use whymycmd_core::{DecodedCommand, LaunchAttribution, NetworkTouch, SignatureStatus};

    fn event() -> ProcEvent {
        ProcEvent::builder(10, "cmd.exe", 1_000)
            .parent_pid(1)
            .parent_image_name(Some("WINWORD.EXE".to_string()))
            .signature_status(SignatureStatus::Valid)
            .build()
    }

    fn with_traits(ev: ProcEvent, traits: &[TraitKind]) -> ProcEvent {
        let mut ev = ev;
        ev.decoded = Some(DecodedCommand {
            from: whymycmd_core::EvidenceKind::Etw,
            traits: traits.to_vec(),
            ..DecodedCommand::new(whymycmd_core::EvidenceKind::Etw)
        });
        ev
    }

    #[test]
    fn office_parent_alone_is_not_malicious_file() {
        let mapped = AttackMap.map(&event());
        assert!(
            !mapped.iter().any(|item| item.id == "T1204.002"),
            "{mapped:?}"
        );
        assert!(mapped.is_empty());
    }

    #[test]
    fn browser_parent_with_download_alone_is_not_malicious_file() {
        let mut ev = ProcEvent::builder(10, "cmd.exe", 0)
            .parent_image_name(Some("chrome.exe".to_string()))
            .build();
        ev.decoded = Some(DecodedCommand {
            from: whymycmd_core::EvidenceKind::Etw,
            traits: vec![TraitKind::Download],
            ..DecodedCommand::new(whymycmd_core::EvidenceKind::Etw)
        });
        let mapped = AttackMap.map(&ev);
        assert!(!mapped.iter().any(|item| item.id == "T1204.002"));
        assert!(mapped.iter().any(|item| item.id == "T1105"));
    }

    #[test]
    fn macro_artifact_signal_justifies_malicious_file() {
        let mut ev = event();
        ev.command_line = Some(r#"cmd.exe /c "C:\Users\bob\Downloads\report.docm""#.into());
        let mapped = AttackMap.map(&ev);
        assert!(
            mapped.iter().any(|item| item.id == "T1204.002"),
            "{mapped:?}"
        );
    }

    #[test]
    fn download_plus_script_file_justifies_malicious_file() {
        let ev = with_traits(event(), &[TraitKind::Download, TraitKind::ScriptFile]);
        let mapped = AttackMap.map(&ev);
        assert!(mapped.iter().any(|item| item.id == "T1204.002"));
        assert!(mapped.iter().any(|item| item.id == "T1105"));
    }

    #[test]
    fn encoded_powershell_maps_to_obfuscation_and_powershell_once() {
        let mut base = event();
        base.image_name = "powershell.exe".to_string();
        let ev = with_traits(
            base,
            &[TraitKind::EncodedCommand, TraitKind::EncodedCommand],
        );
        let mapped = AttackMap.map(&ev);
        let ids: Vec<&str> = mapped.iter().map(|item| item.id.as_str()).collect();
        assert_eq!(ids, vec!["T1027", "T1059.001"]);
        assert!(mapped.iter().all(|item| !item.reason.is_empty()));
    }

    #[test]
    fn attribution_above_inferred_maps_to_technique() {
        let mut ev = event();
        let mut attribution = LaunchAttribution::new(LaunchKind::ScheduledTask, "k");
        attribution.confidence = Confidence::Inferred;
        ev.attribution = Some(attribution);
        assert!(!AttackMap.map(&ev).iter().any(|i| i.id == "T1053.005"));

        let mut attribution = LaunchAttribution::new(LaunchKind::ScheduledTask, "k");
        attribution.confidence = Confidence::Certain;
        ev.attribution = Some(attribution);
        assert!(AttackMap.map(&ev).iter().any(|i| i.id == "T1053.005"));
    }

    #[test]
    fn lolbin_and_network_techniques_are_deduplicated() {
        let mut ev = with_traits(event(), &[TraitKind::LolBin, TraitKind::LolBin]);
        ev.command_line = Some("rundll32.exe C:\\Temp\\x.dll,Entry".into());
        ev.network = vec![NetworkTouch {
            protocol: "https".into(),
            destination: "example.test".into(),
            resolved: None,
            at: 0,
        }];
        let ids: Vec<String> = AttackMap.map(&ev).iter().map(|i| i.id.clone()).collect();
        assert_eq!(ids.iter().filter(|id| *id == "T1218.011").count(), 1);
        assert_eq!(ids.iter().filter(|id| *id == "T1105").count(), 1);
        assert!(!ids.contains(&"T1564.003".to_string()));
    }
}
