//! Best-effort Sigma YAML import.
//!
//! Supported: `Image`, `ParentImage`, `CommandLine`, `ParentCommandLine`,
//! `ImagePath`, `User`, `Signer`, `SessionId`, `Elevated`, the `contains`,
//! `startswith`, `endswith`, `re` and `all` modifiers, simple `condition`
//! expressions with `and`/`or`/`not`/parentheses, `1 of` / `all of` and
//! `keywords`. Anything else is reported as a warning rather than dropped
//! silently.

use std::collections::HashSet;

use serde_yaml::Value;
use whymycmd_core::{Error, Result, RuleAction, WindowVisibility};

use crate::model::{
    Pattern, PatternMode, Predicate, RiskScoreFilter, Rule, RuleSet, SCHEMA_VERSION,
};

const KNOWN_TOP_LEVEL: &[&str] = &[
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "modified",
    "references",
    "tags",
    "logsource",
    "detection",
    "falsepositives",
    "level",
    "name",
    "scope",
    "related",
];

fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn key_text(value: &Value) -> String {
    value.as_str().map(str::to_string).unwrap_or_default()
}

#[derive(Debug, Clone)]
enum Expr {
    Term(String),
    Not(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
}

fn tokenize(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in input.chars() {
        if ch.is_alphanumeric() || matches!(ch, '_' | '*' | '#' | '-' | '.') {
            current.push(ch);
        } else {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            if ch == '(' || ch == ')' {
                tokens.push(ch.to_string());
            }
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Expand Sigma's `1 of selection*` / `all of them` sugar into terms.
fn normalize_condition(input: &str) -> String {
    let tokens = tokenize(input);
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if matches!(tokens[i].to_ascii_lowercase().as_str(), "1" | "all")
            && i + 2 < tokens.len()
            && tokens[i + 1].eq_ignore_ascii_case("of")
        {
            let name = &tokens[i + 2];
            out.push(if tokens[i] == "all" {
                format!("{name}#all")
            } else {
                name.clone()
            });
            i += 3;
        } else {
            out.push(tokens[i].clone());
            i += 1;
        }
    }
    out.join(" ")
}

struct ConditionParser {
    tokens: Vec<String>,
    pos: usize,
    warnings: Vec<String>,
}

impl ConditionParser {
    fn new(input: &str, warnings: Vec<String>) -> Self {
        Self {
            tokens: tokenize(&normalize_condition(input)),
            pos: 0,
            warnings,
        }
    }

    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(String::as_str)
    }

    fn take(&mut self) -> Option<String> {
        let token = self.tokens.get(self.pos).cloned();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    fn parse(mut self) -> (Expr, Vec<String>) {
        let expr = self.parse_or();
        if self.pos < self.tokens.len() {
            self.warnings.push(format!(
                "unsupported condition syntax near '{}'",
                self.tokens[self.pos..].join(" ")
            ));
        }
        (expr, self.warnings)
    }

    fn parse_or(&mut self) -> Expr {
        let mut parts = vec![self.parse_and()];
        while self.peek().is_some_and(|t| t.eq_ignore_ascii_case("or")) {
            self.pos += 1;
            parts.push(self.parse_and());
        }
        if parts.len() == 1 {
            parts.remove(0)
        } else {
            Expr::Or(parts)
        }
    }

    fn parse_and(&mut self) -> Expr {
        let mut parts = vec![self.parse_not()];
        while self.peek().is_some_and(|t| t.eq_ignore_ascii_case("and")) {
            self.pos += 1;
            parts.push(self.parse_not());
        }
        if parts.len() == 1 {
            parts.remove(0)
        } else {
            Expr::And(parts)
        }
    }

    fn parse_not(&mut self) -> Expr {
        if self.peek().is_some_and(|t| t.eq_ignore_ascii_case("not")) {
            self.pos += 1;
            Expr::Not(Box::new(self.parse_not()))
        } else {
            self.parse_primary()
        }
    }

    fn parse_primary(&mut self) -> Expr {
        match self.take() {
            Some(token) if token == "(" => {
                let inner = self.parse_or();
                if self.peek() == Some(")") {
                    self.pos += 1;
                } else {
                    self.warnings
                        .push("unclosed parenthesis in condition".into());
                }
                inner
            }
            Some(token) if token == ")" => {
                self.warnings.push("unexpected ')' in condition".into());
                Expr::Term(String::new())
            }
            Some(token) => Expr::Term(token),
            None => {
                self.warnings.push("empty condition".into());
                Expr::Term(String::new())
            }
        }
    }
}

/// Expand a condition term into alternative predicate lists.
fn expand_term(
    name: &str,
    groups: &[(String, Vec<Predicate>)],
    warnings: &mut Vec<String>,
) -> Vec<Vec<Predicate>> {
    if name.is_empty() {
        return Vec::new();
    }
    let all = name.ends_with("#all");
    let bare = name.trim_end_matches("#all");
    let matches: Vec<&Vec<Predicate>> = if bare == "them" {
        groups.iter().map(|(_, preds)| preds).collect()
    } else if let Some(prefix) = bare.strip_suffix('*') {
        groups
            .iter()
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(_, preds)| preds)
            .collect()
    } else {
        groups
            .iter()
            .filter(|(key, _)| key == bare)
            .map(|(_, preds)| preds)
            .collect()
    };
    if matches.is_empty() {
        warnings.push(format!("unknown condition term: {bare}"));
        return Vec::new();
    }
    if all {
        vec![matches.into_iter().flatten().cloned().collect()]
    } else {
        matches.into_iter().cloned().collect()
    }
}

fn alternatives(
    expr: &Expr,
    groups: &[(String, Vec<Predicate>)],
    warnings: &mut Vec<String>,
) -> Vec<Vec<Predicate>> {
    match expr {
        Expr::Term(name) => expand_term(name, groups, warnings),
        Expr::Not(inner) => {
            let inner = alternatives(inner, groups, warnings);
            match inner.len() {
                0 => Vec::new(),
                1 => vec![vec![Predicate::Not(Box::new(Predicate::AllOf(
                    inner[0].clone(),
                )))]],
                _ => vec![vec![Predicate::Not(Box::new(Predicate::AnyOf(
                    inner.into_iter().map(Predicate::AllOf).collect(),
                )))]],
            }
        }
        Expr::Or(parts) => parts
            .iter()
            .flat_map(|part| alternatives(part, groups, warnings))
            .collect(),
        Expr::And(parts) => {
            let mut result: Vec<Vec<Predicate>> = vec![Vec::new()];
            for part in parts {
                let next = alternatives(part, groups, warnings);
                if next.is_empty() {
                    return Vec::new();
                }
                let mut combined = Vec::new();
                for left in &result {
                    for right in &next {
                        if combined.len() >= 64 {
                            warnings
                                .push("condition expansion truncated at 64 alternatives".into());
                            break;
                        }
                        let mut merged = left.clone();
                        merged.extend(right.clone());
                        combined.push(merged);
                    }
                }
                result = combined;
            }
            result
        }
    }
}

fn pattern_for(modifiers: &[String], value: &str, warnings: &mut Vec<String>) -> Option<Pattern> {
    let mode = if modifiers.iter().any(|m| m == "contains") {
        PatternMode::Contains
    } else if modifiers.iter().any(|m| m == "startswith") {
        PatternMode::StartsWith
    } else if modifiers.iter().any(|m| m == "endswith") {
        PatternMode::EndsWith
    } else if modifiers.iter().any(|m| m == "re") {
        PatternMode::Regex
    } else {
        PatternMode::Equals
    };
    match Pattern::new_ci(value, mode) {
        Ok(pattern) => Some(pattern),
        Err(err) => {
            warnings.push(format!("invalid sigma regex: {err}"));
            None
        }
    }
}

fn convert_field(spec: &str, value: &Value, warnings: &mut Vec<String>) -> Vec<Predicate> {
    let mut parts = spec.split('|');
    let original = parts.next().unwrap_or("").trim().to_string();
    let field = original.to_ascii_lowercase();
    let modifiers: Vec<String> = parts.map(|m| m.trim().to_ascii_lowercase()).collect();
    for modifier in &modifiers {
        if !matches!(
            modifier.as_str(),
            "contains" | "startswith" | "endswith" | "re" | "all"
        ) {
            warnings.push(format!(
                "unsupported sigma modifier '|{modifier}' on field '{original}'"
            ));
            return Vec::new();
        }
    }
    let all = modifiers.iter().any(|m| m == "all");
    let values: Vec<String> = match value {
        Value::Sequence(items) => items.iter().filter_map(text).collect(),
        other => text(other).into_iter().collect(),
    };
    if values.is_empty() {
        warnings.push(format!("unsupported value for sigma field '{original}'"));
        return Vec::new();
    }
    let mut make = |raw: &str| -> Option<Predicate> {
        // Sigma image paths commonly begin with a separator (`\cmd.exe`);
        // strip it for base-name matching while full-path matching still works.
        let pattern_text = if matches!(field.as_str(), "image" | "parentimage" | "imagepath")
            && modifiers
                .iter()
                .any(|m| matches!(m.as_str(), "contains" | "startswith" | "endswith"))
        {
            raw.trim_start_matches(['\\', '/'])
        } else {
            raw
        };
        let pattern = pattern_for(&modifiers, pattern_text, warnings)?;
        Some(match field.as_str() {
            "image" => Predicate::Image(pattern),
            "parentimage" => Predicate::Parent(pattern),
            "commandline" => Predicate::CommandLine(pattern),
            "parentcommandline" => Predicate::ParentCommandLine(pattern),
            "imagepath" => Predicate::Path(pattern),
            "user" | "subjectusername" => Predicate::User(pattern),
            "signer" | "publisher" => Predicate::Signer(pattern),
            "sessionid" | "session" => match raw.parse::<u32>() {
                Ok(id) => Predicate::Session(id),
                Err(_) => {
                    warnings.push(format!("non-numeric session value: {raw}"));
                    return None;
                }
            },
            "elevated" => match raw.parse::<bool>() {
                Ok(value) => Predicate::Elevated(value),
                Err(_) => {
                    warnings.push(format!("non-boolean elevated value: {raw}"));
                    return None;
                }
            },
            "windowstate" => match raw.to_ascii_lowercase().as_str() {
                "hidden" => Predicate::WindowState(WindowVisibility::Hidden),
                "visible" => Predicate::WindowState(WindowVisibility::Visible),
                "embedded" => Predicate::WindowState(WindowVisibility::Embedded),
                "unknown" => Predicate::WindowState(WindowVisibility::Unknown),
                other => {
                    warnings.push(format!("unsupported windowState: {other}"));
                    return None;
                }
            },
            "riskscore" | "score" => match raw.parse::<u8>() {
                Ok(score) => Predicate::RiskScore(RiskScoreFilter {
                    min: score,
                    max: 100,
                }),
                Err(_) => {
                    warnings.push(format!("non-numeric risk score: {raw}"));
                    return None;
                }
            },
            _ => {
                warnings.push(format!("unsupported sigma field: {original}"));
                return None;
            }
        })
    };
    let predicates: Vec<Predicate> = values.iter().filter_map(|raw| make(raw)).collect();
    if !all && predicates.len() > 1 {
        vec![Predicate::AnyOf(predicates)]
    } else {
        predicates
    }
}

fn convert_selection(value: &Value, warnings: &mut Vec<String>) -> Vec<Predicate> {
    match value {
        Value::Mapping(mapping) => mapping
            .iter()
            .flat_map(|(key, val)| convert_field(&key_text(key), val, warnings))
            .collect(),
        Value::Sequence(items) if items.iter().all(Value::is_mapping) => {
            let branches: Vec<Predicate> = items
                .iter()
                .map(|item| Predicate::AllOf(convert_selection(item, warnings)))
                .collect();
            vec![Predicate::AnyOf(branches)]
        }
        Value::Sequence(items) => {
            // `keywords` style: any of the strings occurs in the command line.
            let branches: Vec<Predicate> = items
                .iter()
                .filter_map(text)
                .filter_map(|word| {
                    Pattern::new_ci(word, PatternMode::Contains)
                        .ok()
                        .map(Predicate::CommandLine)
                })
                .collect();
            if branches.is_empty() {
                Vec::new()
            } else {
                vec![Predicate::AnyOf(branches)]
            }
        }
        _ => {
            warnings.push("unsupported sigma selection shape".into());
            Vec::new()
        }
    }
}

/// Import a Sigma YAML rule. Returns the rule set and a list of warnings for
/// constructs that could not be translated faithfully.
pub fn from_sigma_yaml(input: &str) -> Result<(RuleSet, Vec<String>)> {
    let document: Value =
        serde_yaml::from_str(input).map_err(|err| Error::Config(format!("sigma YAML: {err}")))?;
    let mapping = document
        .as_mapping()
        .ok_or_else(|| Error::Config("sigma rule must be a YAML mapping".into()))?;
    let mut warnings = Vec::new();
    for (key, _) in mapping {
        let key = key_text(key);
        if !KNOWN_TOP_LEVEL.contains(&key.as_str()) {
            warnings.push(format!("unsupported top-level field: {key}"));
        }
    }
    let title = mapping
        .get(Value::String("title".into()))
        .and_then(text)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "imported sigma rule".into());

    if let Some(logsource) = mapping
        .get(Value::String("logsource".into()))
        .and_then(Value::as_mapping)
    {
        if let Some(product) = logsource
            .get(Value::String("product".into()))
            .and_then(text)
        {
            if !product.eq_ignore_ascii_case("windows") {
                warnings.push(format!("unsupported sigma product: {product}"));
            }
        }
        if let Some(category) = logsource
            .get(Value::String("category".into()))
            .and_then(text)
        {
            if !category.eq_ignore_ascii_case("process_creation") {
                warnings.push(format!("unsupported sigma logsource category: {category}"));
            }
        }
    }

    let detection = mapping
        .get(Value::String("detection".into()))
        .and_then(Value::as_mapping)
        .ok_or_else(|| Error::Config("sigma rule has no detection mapping".into()))?;

    let mut groups: Vec<(String, Vec<Predicate>)> = Vec::new();
    let mut seen = HashSet::new();
    for (key, value) in detection {
        let key = key_text(key);
        if key == "condition" || key == "timeframe" {
            if key == "timeframe" {
                warnings.push(format!(
                    "unsupported sigma timeframe: {}",
                    text(value).unwrap_or_default()
                ));
            }
            continue;
        }
        if !seen.insert(key.clone()) {
            continue;
        }
        let predicates = convert_selection(value, &mut warnings);
        if predicates.is_empty() {
            warnings.push(format!("selection '{key}' produced no usable predicates"));
        } else {
            groups.push((key, predicates));
        }
    }

    let condition_values: Vec<String> = match detection.get(Value::String("condition".into())) {
        Some(Value::String(condition)) => vec![condition.clone()],
        Some(Value::Sequence(items)) => items.iter().filter_map(text).collect(),
        _ => Vec::new(),
    };
    if condition_values.is_empty() {
        warnings.push("sigma rule has no condition; using all detections".into());
    }
    let mut alternatives = Vec::new();
    if condition_values.is_empty() {
        for (_, predicates) in &groups {
            alternatives.push(predicates.clone());
        }
    } else {
        for condition in &condition_values {
            let (expr, parser_warnings) = ConditionParser::new(condition, warnings).parse();
            warnings = parser_warnings;
            alternatives.extend(alternatives_expr(&expr, &groups, &mut warnings));
        }
    }

    let level = mapping
        .get(Value::String("level".into()))
        .and_then(text)
        .unwrap_or_else(|| "medium".into());
    let action = match level.to_ascii_lowercase().as_str() {
        "high" | "critical" => RuleAction::Notify,
        _ => RuleAction::Log,
    };
    let note = format!(
        "sigma import: id={} level={} title={}",
        mapping
            .get(Value::String("id".into()))
            .and_then(text)
            .unwrap_or_else(|| "-".into()),
        level,
        title
    );
    let mut rules = Vec::new();
    for (index, predicates) in alternatives.into_iter().enumerate() {
        if predicates.is_empty() {
            continue;
        }
        let name = if index == 0 {
            title.clone()
        } else {
            let ordinal = index + 1;
            format!("{title} #{ordinal}")
        };
        let mut rule = Rule::new(name, action, predicates);
        rule.priority = 100;
        rule.note = Some(note.clone());
        rules.push(rule);
    }
    let mut set = RuleSet::new("sigma import", rules);
    set.schema_version = SCHEMA_VERSION;
    Ok((set, warnings))
}

// Kept as a named function so the recursion in `alternatives` reads clearly.
fn alternatives_expr(
    expr: &Expr,
    groups: &[(String, Vec<Predicate>)],
    warnings: &mut Vec<String>,
) -> Vec<Vec<Predicate>> {
    alternatives(expr, groups, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use whymycmd_core::ProcEvent;

    const SAMPLE: &str = r#"
title: Suspicious console from Office
id: test-0001
level: high
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\cmd.exe'
        ParentImage|endswith: '\winword.exe'
        CommandLine|contains:
            - ' whoami'
            - '/c'
    filter:
        User: 'SYSTEM'
    condition: selection and not filter
    timeframe: 5m
custom_field: ignored
"#;

    #[test]
    fn imports_selection_and_not_filter_with_warnings() {
        let (set, warnings) = from_sigma_yaml(SAMPLE).unwrap();
        assert_eq!(set.schema_version, SCHEMA_VERSION);
        assert_eq!(set.rules.len(), 1);
        assert_eq!(set.rules[0].name, "Suspicious console from Office");
        assert_eq!(set.rules[0].action, RuleAction::Notify);
        assert!(warnings.iter().any(|w| w.contains("timeframe")));
        assert!(warnings.iter().any(|w| w.contains("custom_field")));
        let mut event = ProcEvent::builder(1, "cmd.exe", 0).build();
        event.parent_image_name = Some("WINWORD.EXE".into());
        event.command_line = Some("cmd.exe /c whoami".into());
        event.user_name = Some("Alice".into());
        assert!(set.evaluate(&event).is_some());
        event.user_name = Some("SYSTEM".into());
        assert!(set.evaluate(&event).is_none());
    }

    #[test]
    fn imports_or_condition_and_keywords() {
        let yaml = r#"
title: Two shells
detection:
    selection_a:
        Image|endswith: '\cmd.exe'
    selection_b:
        Image|endswith: '\powershell.exe'
    keywords:
        - ' whoami'
    condition: 1 of selection*
"#;
        let (set, warnings) = from_sigma_yaml(yaml).unwrap();
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(set.rules.len(), 2);
        assert!(set
            .evaluate(&ProcEvent::builder(1, "cmd.exe", 0).build())
            .is_some());
        assert!(set
            .evaluate(&ProcEvent::builder(2, "powershell.exe", 0).build())
            .is_some());
        assert!(set
            .evaluate(&ProcEvent::builder(3, "notepad.exe", 0).build())
            .is_none());
    }

    #[test]
    fn unsupported_fields_are_reported_not_silently_dropped() {
        let yaml = r#"
title: Partial import
detection:
    selection:
        Image|cidr: '10.0.0.0/8'
        ParentProcessId: 4
        CommandLine|contains: 'whoami'
    condition: selection
"#;
        let (set, warnings) = from_sigma_yaml(yaml).unwrap();
        assert!(warnings.iter().any(|w| w.contains("cidr")));
        assert!(warnings.iter().any(|w| w.contains("ParentProcessId")));
        assert_eq!(set.rules.len(), 1);
        // The supported field still produced a working predicate.
        let mut event = ProcEvent::builder(1, "cmd.exe", 0).build();
        event.command_line = Some("whoami".into());
        assert!(set.evaluate(&event).is_some());
    }

    #[test]
    fn all_of_and_expression_expand() {
        let yaml = r#"
title: All conditions
detection:
    selection_a:
        Image|endswith: '\cmd.exe'
    selection_b:
        User: 'SYSTEM'
    condition: all of selection*
"#;
        let (set, warnings) = from_sigma_yaml(yaml).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(set.rules.len(), 1);
        let mut event = ProcEvent::builder(1, "cmd.exe", 0).build();
        assert!(set.evaluate(&event).is_none());
        event.user_name = Some("SYSTEM".into());
        assert!(set.evaluate(&event).is_some());
    }
}
