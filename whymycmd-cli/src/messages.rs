//! CLI-owned EN/TR message tables.
//!
//! Every user-facing label lives here. The macro builds both tables from one
//! list of keys, so EN and TR key parity is structural rather than a promise.
//! Values coming from `whymycmd-app` typed results are never translated here:
//! they are printed verbatim as evidence.

use whymycmd_core::{
    CheckState, Confidence, Language, RuleAction, SignatureStatus, Verdict, WindowVisibility,
};

macro_rules! messages {
    ($( $key:ident => ($en:expr, $tr:expr) ),+ $(,)?) => {
        /// Every message key. Iterating this is how parity is tested.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[allow(non_camel_case_types)]
        pub enum Msg {
            $( $key ),+
        }

        impl Msg {
            pub const ALL: &'static [Msg] = &[ $( Msg::$key ),+ ];

            pub const fn key(self) -> &'static str {
                match self { $( Msg::$key => stringify!($key) ),+ }
            }

            pub const fn text(self, lang: Language) -> &'static str {
                match lang {
                    Language::En => match self { $( Msg::$key => $en ),+ },
                    Language::Tr => match self { $( Msg::$key => $tr ),+ },
                }
            }
        }
    };
}

messages! {
    AppName => ("whymycmd", "whymycmd"),
    Yes => ("yes", "evet"),
    No => ("no", "hayır"),
    Unknown => ("unknown", "bilinmiyor"),
    NoneLabel => ("none", "yok"),

    ErrorTitle => ("Error", "Hata"),
    ErrorCode => ("exit code", "çıkış kodu"),
    WarningTitle => ("Warnings", "Uyarılar"),
    PartialTitle => ("Partial results", "Kısmi sonuçlar"),
    DetailTitle => ("Detail", "Ayrıntı"),

    Pid => ("PID", "PID"),
    ParentPid => ("parent PID", "üst PID"),
    Parent => ("parent", "üst"),
    Image => ("image", "görüntü"),
    ImagePath => ("image path", "görüntü yolu"),
    Command => ("command line", "komut satırı"),
    Start => ("start", "başlangıç"),
    End => ("end", "bitiş"),
    ExitTime => ("exit", "çıkış"),
    Window => ("window", "pencere"),
    Signature => ("signature", "imza"),
    Publisher => ("publisher", "yayımcı"),
    Risk => ("risk", "risk"),
    Verdict => ("verdict", "karar"),
    Weight => ("weight", "ağırlık"),
    Score => ("score", "puan"),
    Confidence => ("confidence", "güven"),
    Evidence => ("evidence", "kanıt"),
    EvidenceField => ("field", "alan"),
    EvidenceFrom => ("from", "kaynak"),
    Source => ("source", "kaynak"),
    State => ("state", "durum"),
    Detail => ("detail", "ayrıntı"),
    Count => ("count", "adet"),
    Bytes => ("bytes", "bayt"),
    Path => ("path", "yol"),
    Action => ("action", "eylem"),
    Rule => ("rule", "kural"),
    Enabled => ("enabled", "etkin"),
    Priority => ("priority", "öncelik"),
    Note => ("note", "not"),
    Name => ("name", "ad"),
    Format => ("format", "biçim"),
    Schema => ("schema", "şema"),
    Events => ("events", "olay"),
    UnmatchedStops => ("unmatched stops", "eşleşmeyen durmalar"),
    Elapsed => ("elapsed", "süre"),
    Started => ("started", "başladı"),
    Ended => ("ended", "bitti"),
    Lossless => ("lossless", "kayıpsız"),
    StoppedByFlag => ("stopped by flag", "bayrak ile durduruldu"),
    Observed => ("observed", "gözlenen"),
    Matched => ("matched", "eşleşen"),
    Running => ("running", "çalışıyor"),
    Session => ("session", "oturum"),
    Sessions => ("sessions", "oturumlar"),
    Retained => ("retained", "saklanan aralık"),
    Elevated => ("elevated", "yükseltilmiş"),
    User => ("user", "kullanıcı"),
    Chain => ("chain", "zincir"),
    Descendants => ("descendants", "alt süreçler"),
    Reconstructed => ("reconstructed", "yeniden kuruldu"),
    Alive => ("alive", "yaşayan"),
    Network => ("network", "ağ"),
    Destination => ("destination", "hedef"),
    Protocol => ("protocol", "protokol"),
    History => ("execution history", "yürütme geçmişi"),
    FirstSeen => ("first seen", "ilk görülme"),
    LastRun => ("last run", "son çalışma"),
    Runs => ("runs", "çalışmalar"),
    Sha1 => ("sha1", "sha1"),
    Sha256 => ("sha256", "sha256"),
    Traits => ("traits", "özellikler"),
    Attribution => ("attribution", "atıf"),
    SentenceKey => ("sentence key", "cümle anahtarı"),
    Location => ("location", "konum"),
    FoundVia => ("found via", "bulundu"),
    Hits => ("hits", "eşleşmeler"),
    GuardBlocked => ("guard blocked", "koruma engelledi"),
    Tested => ("tested", "test edilen"),
    Enforcement => ("enforcement", "uygulama"),
    Untrusted => ("untrusted", "güvenilmeyen"),
    Handover => ("handover", "devir paketi"),
    Hash => ("hash", "özet"),
    Context => ("context", "bağlam"),
    Watched => ("watched", "izlenen"),
    MachineUp => ("machine up", "makine açık"),
    MachineOff => ("machine off", "makine kapalı"),
    Share => ("coverage share", "kapsama oranı"),
    BlindUp => ("blind while up", "açıkken kör nokta"),
    BlindOff => ("blind while off", "kapalıyken kör nokta"),
    Uncertain => ("uncertain", "belirsiz"),
    BlindSpan => ("blind span", "kör aralık"),
    Removed => ("removed", "kaldırılan"),
    Reclaimed => ("reclaimed", "geri kazanılan"),
    Passes => ("passes", "tur"),
    Copied => ("copied", "kopyalanan"),
    Shortcut => ("shortcut", "kısayol"),
    PathUpdated => ("path updated", "PATH güncellendi"),
    RemovedFiles => ("removed files", "kaldırılan dosyalar"),
    RemovedDirs => ("removed dirs", "kaldırılan dizinler"),
    ServiceDeleted => ("service deleted", "servis silindi"),
    PathCleaned => ("path cleaned", "PATH temizlendi"),
    Purged => ("purged", "temizlendi"),
    InstallDir => ("install dir", "kurulum dizini"),
    Binary => ("binary", "ikili dosya"),
    DelayedAutoStart => ("delayed auto start", "gecikmeli otomatik başlatma"),
    Language => ("language", "dil"),
    RetentionDays => ("retention days", "saklama günü"),
    MaxDbMb => ("max DB MB", "maks. veritabanı MB"),
    Notifications => ("notifications", "bildirimler"),
    BlackboxSizeMb => ("blackbox MB", "kara kutu MB"),
    Harvested => ("harvested", "toplanan"),
    Deadline => ("deadline", "son tarih"),
    Armed => ("armed", "kuruldu"),
    Expired => ("expired", "süresi doldu"),
    Tree => ("tree", "ağaç"),
    Terminated => ("terminated", "sonlandırılan"),
    Skipped => ("skipped", "atlanan"),
    ElevatedRequired => ("elevation required", "yükseltme gerekli"),
    CommandId => ("command", "komut"),
    Version => ("version", "sürüm"),

    VerdictCalm => ("calm", "sakin"),
    VerdictWarn => ("warn", "uyarı"),
    VerdictAlert => ("alert", "alarm"),
    ConfInferred => ("inferred", "çıkarılmış"),
    ConfHigh => ("high", "yüksek"),
    ConfCertain => ("certain", "kesin"),
    CheckOk => ("ok", "iyi"),
    CheckDegraded => ("degraded", "bozulmuş"),
    CheckMissing => ("missing", "eksik"),
    CheckUnknown => ("unknown", "bilinmiyor"),
    WindowUnknown => ("unknown", "bilinmiyor"),
    WindowVisible => ("visible", "görünür"),
    WindowHidden => ("hidden", "gizli"),
    WindowEmbedded => ("embedded", "gömülü"),
    SigUnknown => ("unknown", "bilinmiyor"),
    SigUnsigned => ("unsigned", "imzasız"),
    SigValid => ("valid", "geçerli"),
    SigInvalid => ("invalid", "geçersiz"),
    SigExpired => ("expired", "süresi dolmuş"),
    ActAllow => ("allow", "izin ver"),
    ActLog => ("log", "kaydet"),
    ActNotify => ("notify", "bildir"),
    ActHide => ("hide", "gizle"),
    ActSuspend => ("suspend", "askıya al"),
    ActKill => ("kill", "sonlandır"),
    ActKillTree => ("kill tree", "ağacı sonlandır"),

    DoctorSummary => ("Doctor summary", "Sağlık özeti"),
    ChecksSection => ("Checks", "Kontroller"),
    SourcesSection => ("Evidence sources", "Kanıt kaynakları"),
    BlackBoxSection => ("Black box", "Kara kutu"),
    WhySection => ("Why did it start", "Neden başladı"),
    AnswerSection => ("Answer", "Yanıt"),
    EventSection => ("Event", "Olay"),
    TimelineSection => ("Timeline", "Zaman çizelgesi"),
    ListSection => ("Event list", "Olay listesi"),
    WatchSection => ("Watch session", "İzleme oturumu"),
    TrapSection => ("Trap", "Tuzak"),
    TreeSection => ("Process tree", "Süreç ağacı"),
    KillSection => ("Terminate", "Sonlandırma"),
    RulesSection => ("Rules", "Kurallar"),
    RuleTestSection => ("Rule backtest", "Kural geri testi"),
    CoverageSection => ("Coverage", "Kapsama"),
    ExportSection => ("Export", "Dışa aktarma"),
    InstallSection => ("Install", "Kurulum"),
    UninstallSection => ("Uninstall", "Kaldırma"),
    PruneSection => ("Prune", "Temizleme"),
    ServiceSection => ("Service", "Servis"),
    SettingsSection => ("Settings", "Ayarlar"),
    HelpSection => ("Commands", "Komutlar"),

    ProgressDoctor => ("running health checks", "sağlık kontrolleri çalıştırılıyor"),
    ProgressReading => ("reading data", "veri okunuyor"),
    ProgressWatching => ("watching live processes; press Ctrl+C to stop", "canlı süreçler izleniyor; durdurmak için Ctrl+C"),
    ProgressTrapArmed => ("trap armed", "tuzak kuruldu"),
    ProgressTrapOnce => ("waiting for the first matching process", "ilk eşleşen süreç bekleniyor"),
    ProgressExport => ("exporting events", "olaylar dışa aktarılıyor"),
    ProgressInstall => ("installing", "kuruluyor"),
    ProgressUninstall => ("uninstalling", "kaldırılıyor"),
    ProgressPrune => ("pruning old data", "eski veriler temizleniyor"),
    ProgressService => ("changing service state", "servis durumu değiştiriliyor"),
    ProgressNoGui => ("GUI binary not found; showing help", "GUI ikili dosyası bulunamadı; yardım gösteriliyor"),
    LaunchingGui => ("launching GUI", "GUI başlatılıyor"),
    PressCtrlC => ("Ctrl+C stopped the session", "Ctrl+C oturumu durdurdu"),

    ErrWhyTarget => ("expected a numeric PID, 'last' or 'all'", "sayısal PID, 'last' veya 'all' bekleniyor"),
    ErrEvidenceKind => ("unknown evidence kind", "bilinmeyen kanıt kaynağı"),
    ErrNeedSelector => ("provide --image or at least one matching flag", "--image veya en az bir eşleştirme bayrağı verin"),
    ErrNeedExportOut => ("--out is required when --json is set", "--json kullanıldığında --out gerekli"),
    ErrNoTreePid => ("no events available to choose a PID", "PID seçmek için olay yok"),
    ErrUnknownTopic => ("unknown help topic", "bilinmeyen yardım konusu"),
    ErrSpanEmpty => ("span must not be empty", "süre boş olamaz"),
    ErrSpanNumber => ("span must start with a number", "süre bir sayı ile başlamalı"),
    ErrSpanUnit => ("unknown span unit", "bilinmeyen süre birimi"),
    ErrSpanOverflow => ("span is too large", "süre çok büyük"),
    ErrSpanNegative => ("span must be positive", "süre pozitif olmalı"),
    ErrSpanDecimal => ("decimal spans are not supported", "ondalık süreler desteklenmiyor"),
    ErrMomentAll => ("moment must be a span or 'all'", "an, bir süre veya 'all' olmalı"),
    ErrRuleNoPredicate => ("at least one predicate is required", "en az bir koşul gerekli"),
}

impl Msg {
    /// Format with a bare value appended, used for inline key/value lines.
    pub fn with(self, lang: Language, value: impl std::fmt::Display) -> String {
        format!("{}: {}", self.text(lang), value)
    }
}

pub fn verdict_text(verdict: Verdict, lang: Language) -> &'static str {
    match verdict {
        Verdict::Calm => Msg::VerdictCalm.text(lang),
        Verdict::Warn => Msg::VerdictWarn.text(lang),
        Verdict::Alert => Msg::VerdictAlert.text(lang),
    }
}

pub fn confidence_text(confidence: Confidence, lang: Language) -> &'static str {
    match confidence {
        Confidence::Inferred => Msg::ConfInferred.text(lang),
        Confidence::High => Msg::ConfHigh.text(lang),
        Confidence::Certain => Msg::ConfCertain.text(lang),
    }
}

pub fn check_state_text(state: CheckState, lang: Language) -> &'static str {
    match state {
        CheckState::Ok => Msg::CheckOk.text(lang),
        CheckState::Degraded => Msg::CheckDegraded.text(lang),
        CheckState::Missing => Msg::CheckMissing.text(lang),
        CheckState::Unknown => Msg::CheckUnknown.text(lang),
    }
}

pub fn window_text(state: WindowVisibility, lang: Language) -> &'static str {
    match state {
        WindowVisibility::Unknown => Msg::WindowUnknown.text(lang),
        WindowVisibility::Visible => Msg::WindowVisible.text(lang),
        WindowVisibility::Hidden => Msg::WindowHidden.text(lang),
        WindowVisibility::Embedded => Msg::WindowEmbedded.text(lang),
    }
}

pub fn signature_text(status: SignatureStatus, lang: Language) -> &'static str {
    match status {
        SignatureStatus::Unknown => Msg::SigUnknown.text(lang),
        SignatureStatus::Unsigned => Msg::SigUnsigned.text(lang),
        SignatureStatus::Valid => Msg::SigValid.text(lang),
        SignatureStatus::Invalid => Msg::SigInvalid.text(lang),
        SignatureStatus::Expired => Msg::SigExpired.text(lang),
    }
}

pub fn action_text(action: RuleAction, lang: Language) -> &'static str {
    match action {
        RuleAction::Allow => Msg::ActAllow.text(lang),
        RuleAction::Log => Msg::ActLog.text(lang),
        RuleAction::Notify => Msg::ActNotify.text(lang),
        RuleAction::Hide => Msg::ActHide.text(lang),
        RuleAction::Suspend => Msg::ActSuspend.text(lang),
        RuleAction::Kill => Msg::ActKill.text(lang),
        RuleAction::KillTree => Msg::ActKillTree.text(lang),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_has_both_languages() {
        assert!(Msg::ALL.len() > 100);
        let mut keys = std::collections::BTreeSet::new();
        for msg in Msg::ALL {
            assert!(keys.insert(msg.key()), "duplicate key {}", msg.key());
            assert!(!msg.text(Language::En).is_empty());
            assert!(!msg.text(Language::Tr).is_empty());
        }
        assert_eq!(keys.len(), Msg::ALL.len());
    }

    #[test]
    fn enum_labellers_are_total() {
        for lang in [Language::En, Language::Tr] {
            for v in [Verdict::Calm, Verdict::Warn, Verdict::Alert] {
                assert!(!verdict_text(v, lang).is_empty());
            }
            for c in [Confidence::Inferred, Confidence::High, Confidence::Certain] {
                assert!(!confidence_text(c, lang).is_empty());
            }
            for s in [
                CheckState::Ok,
                CheckState::Degraded,
                CheckState::Missing,
                CheckState::Unknown,
            ] {
                assert!(!check_state_text(s, lang).is_empty());
            }
            for a in [
                RuleAction::Allow,
                RuleAction::Log,
                RuleAction::Notify,
                RuleAction::Hide,
                RuleAction::Suspend,
                RuleAction::Kill,
                RuleAction::KillTree,
            ] {
                assert!(!action_text(a, lang).is_empty());
            }
        }
    }
}
