use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use glob::glob;
use serde_yaml::Value;

use super::{Condition, ConditionGroup, MitreAttack, Operator, Rule};

/// Load Sigma rules from `dir` and translate them into native sentinel rules.
pub fn load_sigma_dir(dir: &Path) -> anyhow::Result<Vec<Rule>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }

    let mut paths: Vec<PathBuf> = Vec::new();
    let escaped_dir = glob::Pattern::escape(&dir.to_string_lossy());
    let base = escaped_dir.trim_end_matches('/');
    for suffix in ["/**/*.yaml", "/**/*.yml"] {
        let pattern = format!("{base}{suffix}");
        for entry in glob(&pattern).context("glob sigma rules")? {
            paths.push(entry.context("glob entry")?);
        }
    }
    paths.sort();
    paths.dedup();

    let mut rules = Vec::new();
    for path in paths {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("read sigma rule {}", path.display()))?;
        let doc: Value = serde_yaml::from_str(&raw)
            .with_context(|| format!("parse sigma yaml {}", path.display()))?;

        match translate_sigma(&doc) {
            Ok(rule) => rules.push(rule),
            Err(e) => log::warn!("skipping {}: {e:#}", path.display()),
        }
    }

    if !rules.is_empty() {
        log::info!(
            "imported {} Sigma rules from {}",
            rules.len(),
            dir.display()
        );
    }
    Ok(rules)
}

fn translate_sigma(doc: &Value) -> anyhow::Result<Rule> {
    if let Some(product) = doc
        .get("logsource")
        .and_then(|ls| ls.get("product"))
        .and_then(|v| v.as_str())
    {
        if !product.eq_ignore_ascii_case("linux") {
            anyhow::bail!("unsupported sigma logsource.product '{product}' (linux only)");
        }
    }

    let title = field_str(doc, "title").unwrap_or_else(|| "sigma rule".into());
    let id = field_str(doc, "id").unwrap_or_else(|| title.clone());
    let description = field_str(doc, "description").unwrap_or_default();
    let level = field_str(doc, "level").unwrap_or_else(|| "medium".into());
    let tags: Vec<String> = doc
        .get("tags")
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let detection = doc
        .get("detection")
        .context("sigma rule missing detection section")?;

    let mut selections: BTreeMap<String, ConditionGroup> = BTreeMap::new();
    if let Some(map) = detection.as_mapping() {
        for (key, value) in map {
            let name = key.as_str().unwrap_or_default();
            if name == "condition" || name == "timeframe" {
                continue;
            }
            let group = parse_selection_value(name, value)?;
            selections.insert(name.to_string(), group);
        }
    }

    let condition_expr = match detection.get("condition") {
        None => "selection",
        Some(v) => v
            .as_str()
            .context("sigma detection.condition must be a string")?,
    };

    let kind_condition = logsource_kind(doc.get("logsource"))?;
    let group = parse_condition_expr(condition_expr, &selections)?;

    // Preserve exact boolean semantics of `group` (including Any / Not) when adding `kind == ...`.
    let conditions = match (kind_condition, group) {
        (Some(k), ConditionGroup::All { mut all }) => {
            all.insert(0, ConditionGroup::Single(k));
            ConditionGroup::All { all }
        }
        (Some(k), other) => ConditionGroup::All {
            all: vec![ConditionGroup::Single(k), other],
        },
        (None, g) => g,
    };

    let mitre = extract_mitre(&tags);
    Ok(Rule {
        id: format!("sigma-{id}"),
        title,
        description,
        severity: map_level(&level),
        enabled: true,
        tags,
        mitre,
        conditions,
        actions: vec!["alert".into()],
    })
}

fn parse_selection_value(sel_name: &str, value: &Value) -> anyhow::Result<ConditionGroup> {
    if let Some(cond_map) = value.as_mapping() {
        let mut conds = Vec::with_capacity(cond_map.len());
        for (field_key, field_val) in cond_map {
            let field_name = field_key
                .as_str()
                .with_context(|| format!("non-string key in sigma selection '{sel_name}'"))?;
            let group = map_sigma_field(field_name, field_val)?;
            conds.push(group);
        }
        return match conds.len() {
            0 => anyhow::bail!("empty sigma selection '{sel_name}'"),
            1 => Ok(conds.pop().unwrap()),
            _ => Ok(ConditionGroup::All { all: conds }),
        };
    }
    if let Some(seq) = value.as_sequence() {
        // List of selection maps in Sigma means OR across maps.
        let mut items = Vec::with_capacity(seq.len());
        for elem in seq {
            if !elem.is_mapping() {
                anyhow::bail!(
                    "unsupported keyword list selection '{sel_name}' (only field maps supported)"
                );
            }
            items.push(parse_selection_value(sel_name, elem)?);
        }
        return match items.len() {
            0 => anyhow::bail!("empty sigma selection list '{sel_name}'"),
            1 => Ok(items.pop().unwrap()),
            _ => Ok(ConditionGroup::Any { any: items }),
        };
    }
    anyhow::bail!("unsupported value type in sigma selection '{sel_name}'")
}

// --- Recursive-descent Sigma condition expression parser ---

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    And,
    Or,
    Not,
    All,
    One,
    Of,
    Ident(String),
}

fn tokenize_condition(input: &str) -> anyhow::Result<Vec<Token>> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'[' => {
                // Support legacy `[a, b]` list syntax inside `all of [a, b]` / `1 of [a, b]`
                let start = i;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i >= bytes.len() {
                    anyhow::bail!("unterminated '[' in sigma condition: {input}");
                }
                i += 1;
                tokens.push(Token::Ident(input[start..i].to_string()));
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b'[')
                {
                    i += 1;
                }
                let word = &input[start..i];
                let tok = if word.eq_ignore_ascii_case("and") {
                    Token::And
                } else if word.eq_ignore_ascii_case("or") {
                    Token::Or
                } else if word.eq_ignore_ascii_case("not") {
                    Token::Not
                } else if word.eq_ignore_ascii_case("all") {
                    Token::All
                } else if word == "1" {
                    Token::One
                } else if word.eq_ignore_ascii_case("of") {
                    Token::Of
                } else {
                    Token::Ident(word.to_string())
                };
                tokens.push(tok);
            }
        }
    }
    Ok(tokens)
}

struct ConditionParser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    selections: &'a BTreeMap<String, ConditionGroup>,
}

impl<'a> ConditionParser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn parse_or(&mut self) -> anyhow::Result<ConditionGroup> {
        let first = self.parse_and()?;
        let mut items = vec![first];
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            items.push(self.parse_and()?);
        }
        if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(ConditionGroup::Any { any: items })
        }
    }

    fn parse_and(&mut self) -> anyhow::Result<ConditionGroup> {
        let first = self.parse_not()?;
        let mut items = vec![first];
        while matches!(self.peek(), Some(Token::And)) {
            self.next();
            items.push(self.parse_not()?);
        }
        if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(ConditionGroup::All { all: items })
        }
    }

    fn parse_not(&mut self) -> anyhow::Result<ConditionGroup> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            let inner = self.parse_not()?;
            return Ok(ConditionGroup::Not {
                not: Box::new(inner),
            });
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> anyhow::Result<ConditionGroup> {
        match self.next() {
            Some(Token::LParen) => {
                let inner = self.parse_or()?;
                if !matches!(self.next(), Some(Token::RParen)) {
                    anyhow::bail!("unclosed '(' in sigma condition");
                }
                Ok(inner)
            }
            Some(Token::All) => {
                if !matches!(self.next(), Some(Token::Of)) {
                    anyhow::bail!("expected 'of' after 'all' in sigma condition");
                }
                let target = match self.next() {
                    Some(Token::Ident(s)) => s,
                    other => anyhow::bail!("expected target after 'all of', got {other:?}"),
                };
                let groups = resolve_of_targets(&target, self.selections)?;
                Ok(ConditionGroup::All { all: groups })
            }
            Some(Token::One) => {
                if !matches!(self.next(), Some(Token::Of)) {
                    anyhow::bail!("expected 'of' after '1' in sigma condition");
                }
                let target = match self.next() {
                    Some(Token::Ident(s)) => s,
                    other => anyhow::bail!("expected target after '1 of', got {other:?}"),
                };
                let groups = resolve_of_targets(&target, self.selections)?;
                Ok(ConditionGroup::Any { any: groups })
            }
            Some(Token::Ident(name)) => {
                self.selections.get(&name).cloned().with_context(|| {
                    format!("sigma condition references unknown selection '{name}'")
                })
            }
            other => anyhow::bail!("unexpected token in sigma condition: {other:?}"),
        }
    }
}

fn parse_condition_expr(
    expr: &str,
    selections: &BTreeMap<String, ConditionGroup>,
) -> anyhow::Result<ConditionGroup> {
    let tokens = tokenize_condition(expr)?;
    if tokens.is_empty() {
        anyhow::bail!("empty sigma condition expression");
    }
    let mut parser = ConditionParser {
        tokens,
        pos: 0,
        selections,
    };
    let group = parser.parse_or()?;
    if parser.pos < parser.tokens.len() {
        anyhow::bail!(
            "unexpected trailing token in sigma condition: {:?}",
            parser.tokens[parser.pos]
        );
    }
    Ok(group)
}

fn resolve_of_targets(
    pattern: &str,
    selections: &BTreeMap<String, ConditionGroup>,
) -> anyhow::Result<Vec<ConditionGroup>> {
    let p = pattern.trim();
    let names: Vec<String> = if p.eq_ignore_ascii_case("them") || p == "*" {
        selections.keys().cloned().collect()
    } else if p.starts_with('[') && p.ends_with(']') {
        p[1..p.len() - 1]
            .split(',')
            .map(|s| s.trim().trim_matches('\'').trim_matches('"').to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else if p.contains('*') {
        selections
            .keys()
            .filter(|k| glob_star_match(p, k))
            .cloned()
            .collect()
    } else {
        vec![p.to_string()]
    };

    let mut groups = Vec::with_capacity(names.len());
    for name in names {
        let g = selections
            .get(&name)
            .cloned()
            .with_context(|| format!("sigma condition references unknown selection '{name}'"))?;
        groups.push(g);
    }
    if groups.is_empty() {
        anyhow::bail!("sigma condition pattern '{pattern}' matched no selections");
    }
    Ok(groups)
}

/// Simple `*` wildcard matcher for Sigma selection names (e.g. `sel_*`, `*filter`, `a*b*c`).
fn glob_star_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn map_sigma_field(field: &str, value: &Value) -> anyhow::Result<ConditionGroup> {
    let mut parts = field.split('|');
    let base = parts
        .next()
        .context("empty field name in sigma selection")?;

    let mut require_all = false;
    let mut cased = false;
    let mut raw_op: Option<&str> = None;

    for m in parts {
        match m {
            "all" => require_all = true,
            "cased" => cased = true,
            "endswith" | "startswith" | "contains" | "re" => {
                if raw_op.is_some() {
                    anyhow::bail!("conflicting sigma modifiers in field '{field}'");
                }
                raw_op = Some(m);
            }
            other => {
                anyhow::bail!("unsupported sigma modifier '|{other}' in field '{field}'");
            }
        }
    }

    if let Some(seq) = value.as_sequence() {
        let mut items = Vec::with_capacity(seq.len());
        for elem in seq {
            items.push(build_sigma_condition(base, raw_op, cased, elem)?);
        }
        return match items.len() {
            0 => anyhow::bail!("empty value sequence for sigma field '{field}'"),
            1 => Ok(items.pop().unwrap()),
            _ if require_all => Ok(ConditionGroup::All { all: items }),
            _ => Ok(ConditionGroup::Any { any: items }),
        };
    }

    build_sigma_condition(base, raw_op, cased, value)
}

fn build_sigma_condition(
    sigma_field: &str,
    raw_op: Option<&str>,
    cased: bool,
    value: &Value,
) -> anyhow::Result<ConditionGroup> {
    // Translate unescaped Sigma wildcards (`*`, `?`) into regex rather than matching literally.
    let mut normalized_value: Option<Value> = None;
    if raw_op != Some("re") {
        if let Some(s) = value.as_str() {
            if has_unescaped_sigma_wildcard(s) {
                let re_pattern = sigma_wildcard_to_regex(s, raw_op, cased);
                let has_sep = s.contains('/') || s.contains('\\');
                let target_field = match sigma_field {
                    "Image" => {
                        if has_sep {
                            "path"
                        } else {
                            "comm"
                        }
                    }
                    "ParentImage" => {
                        if has_sep {
                            anyhow::bail!(
                                "wildcard ParentImage '{s}' is unsupported on comm-only field"
                            );
                        }
                        "parent_comm"
                    }
                    "CommandLine" | "TargetFilename" => "path",
                    "DestinationIp" => "dst_addr",
                    other => anyhow::bail!("unsupported sigma field '{other}'"),
                };
                return Ok(ConditionGroup::Single(Condition {
                    field: target_field.into(),
                    op: Operator::Regex,
                    value: Value::String(re_pattern),
                }));
            } else if s.contains('\\') {
                normalized_value = Some(Value::String(unescape_sigma_literal(s)));
            }
        }
    }
    let effective_value = normalized_value.as_ref().unwrap_or(value);

    let op = match (raw_op, cased) {
        (Some("endswith"), true) => Operator::Suffix,
        (Some("endswith"), false) => Operator::SuffixI,
        (Some("startswith"), true) => Operator::Prefix,
        (Some("startswith"), false) => Operator::PrefixI,
        (Some("contains"), true) => Operator::Contains,
        (Some("contains"), false) => Operator::ContainsI,
        (Some("re"), _) => Operator::Regex,
        (None, true) => Operator::EqCase,
        (None, false) => Operator::Eq,
        (Some(other), _) => anyhow::bail!("unsupported sigma modifier '|{other}'"),
    };

    match sigma_field {
        "Image" => map_image_condition(op, effective_value),
        "ParentImage" => map_parent_image_condition(op, effective_value),
        "CommandLine" | "TargetFilename" => Ok(ConditionGroup::Single(Condition {
            field: "path".into(),
            op,
            value: effective_value.clone(),
        })),
        "DestinationIp" => Ok(ConditionGroup::Single(Condition {
            field: "dst_addr".into(),
            op,
            value: effective_value.clone(),
        })),
        "DestinationPort" => Ok(ConditionGroup::Single(Condition {
            field: "dst_port".into(),
            op,
            value: effective_value.clone(),
        })),
        other => anyhow::bail!("unsupported sigma field '{other}'"),
    }
}

/// Translate Sigma `Image` field accurately:
/// - Path-qualified `endswith: '/bash'` -> exact `comm == "bash"` (prevents `rbash` false positives).
/// - Directory-prefixed `startswith: '/tmp/'`, `contains: '/tmp/'`, or full path `eq: '/bin/bash'`
///   -> matches full executable `path` (never strips `/tmp/` to empty string!).
/// - Plain basename `endswith: 'sh'` -> `comm` suffix.
fn map_image_condition(op: Operator, value: &Value) -> anyhow::Result<ConditionGroup> {
    let Some(s) = value.as_str() else {
        anyhow::bail!("sigma Image field requires a string value");
    };
    if matches!(op, Operator::Regex) {
        return Ok(ConditionGroup::Single(Condition {
            field: "path".into(),
            op,
            value: Value::String(s.to_owned()),
        }));
    }

    let has_sep = s.contains('/') || s.contains('\\');
    match op {
        Operator::Suffix | Operator::SuffixI if has_sep => {
            // `Image|endswith: '/bash'` or `'/bin/bash'`:
            // If it's strictly a single leading separator `'/bash'`, match `comm == "bash"`.
            // If it includes parent dirs (`'/bin/bash'`), match `path` suffix directly!
            if let Some(rest) = s.strip_prefix('/').or_else(|| s.strip_prefix('\\')) {
                if !rest.is_empty() && !rest.contains('/') && !rest.contains('\\') {
                    let eq_op = if matches!(op, Operator::Suffix) {
                        Operator::EqCase
                    } else {
                        Operator::Eq
                    };
                    return Ok(ConditionGroup::Single(Condition {
                        field: "comm".into(),
                        op: eq_op,
                        value: Value::String(rest.to_owned()),
                    }));
                }
            }
            Ok(ConditionGroup::Single(Condition {
                field: "path".into(),
                op,
                value: Value::String(s.to_owned()),
            }))
        }
        _ if has_sep => Ok(ConditionGroup::Single(Condition {
            field: "path".into(),
            op,
            value: Value::String(s.to_owned()),
        })),
        _ => Ok(ConditionGroup::Single(Condition {
            field: "comm".into(),
            op,
            value: Value::String(s.to_owned()),
        })),
    }
}

/// Translate Sigma `ParentImage` (Linux events only carry `parent_comm`, not full parent path):
/// - `ParentImage|endswith: '/nc'` -> `parent_comm == "nc"` (exact match, prevents `runc`/`rsync` FP!).
/// - `ParentImage|startswith: '/tmp/'` (directory-only constraint) -> rejected safely rather than
///   stripping to `""` and matching 100% of processes.
fn map_parent_image_condition(op: Operator, value: &Value) -> anyhow::Result<ConditionGroup> {
    let Some(s) = value.as_str() else {
        anyhow::bail!("sigma ParentImage field requires a string value");
    };
    if matches!(op, Operator::Regex) {
        return Ok(ConditionGroup::Single(Condition {
            field: "parent_comm".into(),
            op,
            value: Value::String(s.to_owned()),
        }));
    }

    let has_sep = s.contains('/') || s.contains('\\');
    match op {
        Operator::Suffix | Operator::SuffixI if has_sep => {
            let basename = s.rsplit(['/', '\\']).next().unwrap_or("");
            if basename.is_empty() {
                anyhow::bail!("sigma ParentImage '{s}' has empty basename");
            }
            let eq_op = if matches!(op, Operator::Suffix) {
                Operator::EqCase
            } else {
                Operator::Eq
            };
            // Path boundary before basename => exact match on `parent_comm`
            // (prevents `runc`/`rsync` matching `endswith: '/nc'`).
            Ok(ConditionGroup::Single(Condition {
                field: "parent_comm".into(),
                op: eq_op,
                value: Value::String(basename.to_owned()),
            }))
        }
        Operator::Eq | Operator::EqCase if has_sep => {
            let basename = s.rsplit(['/', '\\']).next().unwrap_or("");
            if basename.is_empty() {
                anyhow::bail!("sigma ParentImage '{s}' has empty basename");
            }
            Ok(ConditionGroup::Single(Condition {
                field: "parent_comm".into(),
                op,
                value: Value::String(basename.to_owned()),
            }))
        }
        _ if has_sep => {
            anyhow::bail!(
                "sigma ParentImage directory constraint '{s}' cannot be represented on parent_comm"
            );
        }
        _ => Ok(ConditionGroup::Single(Condition {
            field: "parent_comm".into(),
            op,
            value: Value::String(s.to_owned()),
        })),
    }
}

fn has_unescaped_sigma_wildcard(pattern: &str) -> bool {
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if matches!(chars.peek(), Some('*' | '?' | '\\')) {
                chars.next();
            }
            continue;
        }
        if ch == '*' || ch == '?' {
            return true;
        }
    }
    false
}

fn unescape_sigma_literal(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(&next) = chars.peek() {
                if matches!(next, '*' | '?') {
                    out.push(next);
                    chars.next();
                    continue;
                }
            }
        }
        out.push(ch);
    }
    out
}

fn sigma_wildcard_to_regex(pattern: &str, raw_op: Option<&str>, cased: bool) -> String {
    let mut out = String::with_capacity(pattern.len() + 16);
    // Enable dot-matches-newline `(?s)` so `*` and `?` cannot be bypassed with embedded `\n`.
    if !cased {
        out.push_str("(?is)");
    } else {
        out.push_str("(?s)");
    }
    if matches!(raw_op, None | Some("startswith")) {
        out.push('^');
    }
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '*' | '?' | '\\') {
                        chars.next();
                        let mut tmp = [0u8; 4];
                        out.push_str(&regex::escape(next.encode_utf8(&mut tmp)));
                        continue;
                    }
                }
                out.push_str(r"\\");
            }
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            other => {
                let mut tmp = [0u8; 4];
                out.push_str(&regex::escape(other.encode_utf8(&mut tmp)));
            }
        }
    }
    if matches!(raw_op, None | Some("endswith")) {
        out.push('$');
    }
    out
}

fn logsource_kind(logsource: Option<&Value>) -> anyhow::Result<Option<Condition>> {
    let Some(cat_val) = logsource.and_then(|ls| ls.get("category")) else {
        return Ok(None);
    };
    let category = cat_val
        .as_str()
        .context("sigma logsource.category must be a string")?;
    let kind = match category {
        "process_creation" => "exec",
        "network_connection" => "connect",
        "file_event" => "open",
        other => anyhow::bail!("unsupported sigma logsource.category '{other}'"),
    };
    Ok(Some(Condition {
        field: "kind".into(),
        op: Operator::Eq,
        value: Value::String(kind.into()),
    }))
}

fn map_level(level: &str) -> String {
    match level.to_lowercase().as_str() {
        "informational" | "low" => "low",
        "medium" => "medium",
        "high" => "high",
        "critical" => "critical",
        _ => "medium",
    }
    .into()
}

fn extract_mitre(tags: &[String]) -> Option<MitreAttack> {
    let mut technique: Option<String> = None;
    let mut subtechnique: Option<String> = None;
    let mut tactic = String::new();

    for tag in tags {
        if tag.len() <= 7 || !tag.as_bytes()[..7].eq_ignore_ascii_case(b"attack.") {
            continue;
        }
        let rest = &tag[7..];
        let bytes = rest.as_bytes();
        // Ignore MITRE tactic IDs (e.g. `attack.ta0002`) so they aren't title-cased into tactic names.
        if bytes.len() >= 3
            && bytes[0].eq_ignore_ascii_case(&b'T')
            && bytes[1].eq_ignore_ascii_case(&b'A')
            && bytes[2].is_ascii_digit()
        {
            continue;
        }
        if bytes.len() >= 2 && bytes[1].is_ascii_digit() {
            match bytes[0].to_ascii_uppercase() {
                b'T' => {
                    let upper = rest.to_uppercase();
                    if let Some((base, _sub)) = upper.split_once('.') {
                        // Preserve first subtechnique; store base in `technique` and full ID in `subtechnique`.
                        if subtechnique.is_none() {
                            technique = Some(base.to_string());
                            subtechnique = Some(upper);
                        }
                    } else if technique.is_none() {
                        technique = Some(upper);
                    }
                }
                // Ignore MITRE group (G*), software (S*), and mitigation (M*) IDs as tactics.
                b'G' | b'S' | b'M' => {}
                _ => {}
            }
        } else if tactic.is_empty() && !rest.is_empty() {
            tactic = title_case_tactic(rest);
        }
    }

    technique.map(|tech| MitreAttack {
        tactic,
        technique: tech,
        subtechnique,
    })
}

fn title_case_tactic(slug: &str) -> String {
    slug.split(['_', '-'])
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str().to_lowercase()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn field_str(doc: &Value, key: &str) -> Option<String> {
    doc.get(key).and_then(|v| v.as_str()).map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::EnrichedEvent;
    use crate::rules::RuleEngine;

    fn sample_exec(comm: &str, parent_comm: &str, path: &str) -> EnrichedEvent {
        EnrichedEvent {
            kind: "exec".into(),
            pid: 1,
            ppid: 0,
            uid: 0,
            gid: 0,
            timestamp_ns: 1,
            timestamp: None,
            comm: comm.into(),
            parent_comm: parent_comm.into(),
            path: path.into(),
            addr_family: None,
            dst_addr: None,
            dst_port: None,
            flags: 0,
            lineage: vec![],
            host: "h".into(),
            container_id: None,
            pod_name: None,
            pod_namespace: None,
            pod_image: None,
        }
    }

    #[test]
    fn translates_minimal_sigma_rule() {
        let yaml = r#"
title: Suspicious Parent
id: test-sigma-001
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    ParentImage|endswith: '/nc'
    Image|endswith: '/bash'
  condition: selection
level: high
tags:
  - attack.t1059.004
  - attack.execution
  - attack.g0016
"#;
        let doc: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = translate_sigma(&doc).expect("translate");
        assert_eq!(rule.id, "sigma-test-sigma-001");
        assert_eq!(rule.severity, "high");
        let mitre = rule.mitre.as_ref().expect("mitre");
        assert_eq!(mitre.technique, "T1059");
        assert_eq!(mitre.subtechnique.as_deref(), Some("T1059.004"));
        assert_eq!(mitre.tactic, "Execution");

        let engine = RuleEngine::from_rules(vec![rule]).expect("compile");
        // True positive: nc -> bash
        assert_eq!(
            engine
                .evaluate(&sample_exec("bash", "nc", "/bin/bash"))
                .len(),
            1
        );
        // Critical regression test: runc/rsync -> bash must NOT match ParentImage|endswith: '/nc'
        assert!(engine
            .evaluate(&sample_exec("bash", "runc", "/bin/bash"))
            .is_empty());
        assert!(engine
            .evaluate(&sample_exec("bash", "rsync", "/bin/bash"))
            .is_empty());
    }

    #[test]
    fn preserves_or_semantics_with_logsource_and_lists() {
        let yaml = r#"
title: Multi-shell Or Condition
id: test-sigma-or
logsource:
  category: process_creation
detection:
  sel_shell:
    Image|endswith:
      - '/bash'
      - '/sh'
  sel_tmp:
    CommandLine|startswith: '/tmp/'
  condition: 1 of sel_*
level: high
"#;
        let doc: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = translate_sigma(&doc).expect("translate");
        let engine = RuleEngine::from_rules(vec![rule]).expect("compile");

        assert_eq!(
            engine.evaluate(&sample_exec("sh", "", "/usr/bin/sh")).len(),
            1
        );

        let mut wrong_kind = sample_exec("sh", "", "/usr/bin/sh");
        wrong_kind.kind = "open".into();
        assert!(engine.evaluate(&wrong_kind).is_empty());
    }

    #[test]
    fn image_directory_prefix_maps_to_path_not_empty_comm() {
        let yaml = r#"
title: Tmp Exec
id: test-tmp-dir
logsource:
  category: process_creation
detection:
  selection:
    Image|startswith: '/tmp/'
  condition: selection
"#;
        let doc: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = translate_sigma(&doc).expect("translate");
        let engine = RuleEngine::from_rules(vec![rule]).expect("compile");

        assert_eq!(
            engine
                .evaluate(&sample_exec("evil", "bash", "/tmp/evil"))
                .len(),
            1
        );
        assert!(engine
            .evaluate(&sample_exec("ls", "bash", "/usr/bin/ls"))
            .is_empty());
    }

    #[test]
    fn rejects_unsupported_fields_and_windows_rules() {
        let windows_yaml = r#"
title: Win Rule
id: win-1
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\cmd.exe'
  condition: selection
"#;
        let doc: Value = serde_yaml::from_str(windows_yaml).unwrap();
        assert!(translate_sigma(&doc).is_err());

        let unknown_field_yaml = r#"
title: Unknown Field
id: unk-1
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '/bash'
    User: 'root'
  condition: selection
"#;
        let doc: Value = serde_yaml::from_str(unknown_field_yaml).unwrap();
        assert!(translate_sigma(&doc).is_err());
    }

    #[test]
    fn parses_complex_case_insensitive_boolean_expressions() {
        let yaml = r#"
title: Complex Bool
id: bool-1
logsource:
  category: process_creation
detection:
  sel_a:
    Image|endswith: '/bash'
  sel_b:
    CommandLine|contains: '/TMP/'
  filter_ok:
    ParentImage|endswith: '/systemd'
  condition: (sel_a OR sel_b) AND NOT(filter_ok)
"#;
        let doc: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = translate_sigma(&doc).expect("translate");
        let engine = RuleEngine::from_rules(vec![rule]).expect("compile");

        // Case-insensitive `/TMP/` matches `/tmp/run`
        assert_eq!(
            engine
                .evaluate(&sample_exec("python3", "sshd", "/tmp/run"))
                .len(),
            1
        );
        // Excluded by NOT(filter_ok)
        assert!(engine
            .evaluate(&sample_exec("bash", "systemd", "/bin/bash"))
            .is_empty());
    }

    #[test]
    fn handles_multibyte_utf8_without_panicking() {
        let yaml = r#"
title: UTF-8 Safety
id: utf8-1
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: 'é/bash'
  condition: selection
tags:
  - custométag
  - attack.ta0002
  - attack.t1059.004
  - attack.t1059.006
  - attack.execution
"#;
        let doc: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = translate_sigma(&doc).expect("translate utf-8");
        let mitre = rule.mitre.as_ref().expect("mitre");
        assert_eq!(mitre.tactic, "Execution");
        assert_eq!(mitre.technique, "T1059");
        assert_eq!(mitre.subtechnique.as_deref(), Some("T1059.004"));

        let engine = RuleEngine::from_rules(vec![rule]).expect("compile");
        assert_eq!(
            engine
                .evaluate(&sample_exec("bash", "sh", "/tmp/café/bash"))
                .len(),
            1
        );
    }

    #[test]
    fn preserves_cased_wildcards_newlines_and_bracket_syntax() {
        let yaml = r#"
title: Cased And Wildcards
id: cased-1
logsource:
  category: process_creation
detection:
  sel1:
    Image|endswith|cased: '/Bash'
  sel2:
    Image: 'python*'
  sel3:
    CommandLine: '/tmp/*'
  condition: 1 of[sel1, sel2, sel3]
"#;
        let doc: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = translate_sigma(&doc).expect("translate");
        let engine = RuleEngine::from_rules(vec![rule]).expect("compile");

        // `|cased` matches `Bash` but NOT `bash`
        assert_eq!(
            engine
                .evaluate(&sample_exec("Bash", "sh", "/bin/Bash"))
                .len(),
            1
        );
        assert!(engine
            .evaluate(&sample_exec("bash", "sh", "/bin/bash"))
            .is_empty());

        // Wildcard without `/` routes to `comm`
        assert_eq!(
            engine
                .evaluate(&sample_exec("python3", "sh", "/usr/bin/python3"))
                .len(),
            1
        );

        // Wildcard `*` matches across embedded `\n`
        assert_eq!(
            engine
                .evaluate(&sample_exec("evil", "sh", "/tmp/evil\npayload"))
                .len(),
            1
        );
    }

    #[test]
    fn rejects_invalid_logsource_category_and_non_string_condition() {
        let bad_cat = r#"
title: Bad Category
id: bad-cat
logsource:
  category: dns_query
detection:
  selection:
    Image|endswith: '/bash'
  condition: selection
"#;
        assert!(translate_sigma(&serde_yaml::from_str(bad_cat).unwrap()).is_err());

        let bad_cond = r#"
title: Bad Cond
id: bad-cond
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '/bash'
  condition:
    - selection
"#;
        assert!(translate_sigma(&serde_yaml::from_str(bad_cond).unwrap()).is_err());
    }
}
