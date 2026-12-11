use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use glob::glob;
use memchr::memmem::Finder;
use regex::Regex;
use rustc_hash::FxHashMap;
use sentinel_common::{EventKind, EVENT_KIND_COUNT};
use serde::Deserialize;

use crate::config::Config;
use crate::event::{Alert, EnrichedEvent, EventFields, FieldId, MitreAttack};

mod sigma;

#[derive(Debug, Clone, Deserialize)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    pub id: String,
    #[serde(alias = "name")]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub mitre: Option<MitreAttack>,
    pub conditions: ConditionGroup,
    #[serde(default)]
    pub actions: Vec<String>,
}

fn default_severity() -> String {
    "medium".into()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum RuleFile {
    Set(RuleSet),
    Single(Box<Rule>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum ConditionGroup {
    All { all: Vec<ConditionGroup> },
    Any { any: Vec<ConditionGroup> },
    Not { not: Box<ConditionGroup> },
    Single(Condition),
}

impl From<Condition> for ConditionGroup {
    fn from(cond: Condition) -> Self {
        Self::Single(cond)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    pub field: String,
    pub op: Operator,
    #[serde(default)]
    pub value: serde_yaml::Value,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
    Eq,
    EqCase,
    Ne,
    Contains,
    ContainsI,
    Prefix,
    PrefixI,
    Suffix,
    SuffixI,
    #[serde(alias = "matches")]
    Regex,
    Gt,
    Lt,
}

/// Compact set of literal strings with 128-bit ASCII first-byte prefilter.
struct ExactSet {
    first_lo: u64,
    first_hi: u64,
    options: Box<[Box<str>]>,
    has_non_ascii_first: bool,
    case_insensitive: bool,
}

impl ExactSet {
    fn new(options: Box<[Box<str>]>, case_insensitive: bool) -> (u64, Box<Self>) {
        let mut len_mask = 0u64;
        let mut first_lo = 0u64;
        let mut first_hi = 0u64;
        let mut has_non_ascii_first = false;

        for opt in &options {
            let bytes = opt.as_bytes();
            len_mask |= 1u64 << bytes.len().min(63);
            if let Some(&b0) = bytes.first() {
                if b0 < 128 {
                    let b = if case_insensitive {
                        b0.to_ascii_lowercase()
                    } else {
                        b0
                    };
                    if b < 64 {
                        first_lo |= 1u64 << b;
                    } else {
                        first_hi |= 1u64 << (b - 64);
                    }
                } else {
                    has_non_ascii_first = true;
                }
            }
        }

        (
            len_mask,
            Box::new(Self {
                first_lo,
                first_hi,
                options,
                has_non_ascii_first,
                case_insensitive,
            }),
        )
    }

    #[inline]
    fn matches_after_len(&self, v: &str) -> bool {
        let bytes = v.as_bytes();
        if let Some(&b0) = bytes.first() {
            if b0 < 128 {
                let b = if self.case_insensitive {
                    b0.to_ascii_lowercase()
                } else {
                    b0
                };
                let hit = if b < 64 {
                    (self.first_lo & (1u64 << b)) != 0
                } else {
                    (self.first_hi & (1u64 << (b - 64))) != 0
                };
                if !hit {
                    return false;
                }
            } else if !self.has_non_ascii_first {
                return false;
            }
        }
        if self.case_insensitive {
            self.options
                .iter()
                .any(|o| o.len() == bytes.len() && o.as_bytes().eq_ignore_ascii_case(bytes))
        } else {
            self.options
                .iter()
                .any(|o| o.len() == bytes.len() && o.as_bytes() == bytes)
        }
    }
}

/// Compact set of literal prefixes with a discriminator-byte 128-bit ASCII prefilter.
struct PrefixSet {
    disc_lo: u64,
    disc_hi: u64,
    prefixes: Box<[Box<str>]>,
    has_non_ascii: bool,
}

impl PrefixSet {
    fn new(prefixes: Box<[Box<str>]>) -> (u32, u32, Box<Self>) {
        let min_len = prefixes.iter().map(|p| p.len()).min().unwrap_or(0);
        if min_len == 0 {
            return (
                0,
                u32::MAX,
                Box::new(Self {
                    disc_lo: 0,
                    disc_hi: 0,
                    prefixes,
                    has_non_ascii: true,
                }),
            );
        }

        // Pick the first byte position `< min_len` where prefixes differ (skipping shared `/`).
        let mut disc_pos = min_len - 1;
        for pos in 0..min_len {
            let first = prefixes[0].as_bytes()[pos];
            if prefixes.iter().any(|p| p.as_bytes()[pos] != first) {
                disc_pos = pos;
                break;
            }
        }

        let mut disc_lo = 0u64;
        let mut disc_hi = 0u64;
        let mut has_non_ascii = false;
        for p in &prefixes {
            let b = p.as_bytes()[disc_pos];
            if b < 128 {
                if b < 64 {
                    disc_lo |= 1u64 << b;
                } else {
                    disc_hi |= 1u64 << (b - 64);
                }
            } else {
                has_non_ascii = true;
            }
        }

        (
            min_len.min(u32::MAX as usize) as u32,
            disc_pos.min((u32::MAX - 1) as usize) as u32,
            Box::new(Self {
                disc_lo,
                disc_hi,
                prefixes,
                has_non_ascii,
            }),
        )
    }

    #[inline]
    fn matches_disc(&self, b: u8) -> bool {
        if b < 128 {
            if b < 64 {
                (self.disc_lo & (1u64 << b)) != 0
            } else {
                (self.disc_hi & (1u64 << (b - 64))) != 0
            }
        } else {
            self.has_non_ascii
        }
    }
}

enum CompiledMatcher {
    EqStr(Box<str>),
    EqStrCase(Box<str>),
    NeStr(Box<str>),
    EqU64(u64),
    NeU64(u64),
    EqBool(bool),
    NeBool(bool),
    Prefix(Box<str>),
    PrefixI(Box<str>),
    Suffix(Box<str>),
    SuffixI(Box<str>),
    Contains(Box<Finder<'static>>),
    ContainsI(Box<str>),
    /// Strength-reduced anchored literal alternation (`^(lit1|lit2|...)$`) or fused `Any[Eq]`.
    ExactOneOf {
        len_mask: u64,
        set: Box<ExactSet>,
    },
    /// Strength-reduced prefix alternation (`^(lit1|lit2|...).*`) or fused `Any[Prefix]`.
    PrefixOneOf {
        min_len: u32,
        disc_pos: u32,
        set: Box<PrefixSet>,
    },
    /// Strength-reduced single-line prefix alternation with `$`: `^(lit1|lit2|...).*$`.
    PrefixLineOneOf {
        min_len: u32,
        disc_pos: u32,
        set: Box<PrefixSet>,
    },
    /// Strength-reduced path segment alternation: `(^|/)(lit1|lit2|...)/`.
    PathSegmentOneOf {
        len_mask: u64,
        set: Box<ExactSet>,
    },
    Regex(Box<Regex>),
    GtU64(u64),
    LtU64(u64),
}

const _: () = assert!(std::mem::size_of::<CompiledMatcher>() <= 24);

impl CompiledMatcher {
    #[inline]
    fn cost(&self) -> u8 {
        match self {
            Self::EqU64(_) | Self::NeU64(_) | Self::GtU64(_) | Self::LtU64(_) => 1,
            Self::EqBool(_) | Self::NeBool(_) => 1,
            Self::EqStr(_) | Self::EqStrCase(_) | Self::NeStr(_) => 2,
            Self::Prefix(_)
            | Self::PrefixI(_)
            | Self::Suffix(_)
            | Self::SuffixI(_)
            | Self::ExactOneOf { .. }
            | Self::PrefixOneOf { .. }
            | Self::PrefixLineOneOf { .. } => 3,
            Self::Contains(_) | Self::ContainsI(_) | Self::PathSegmentOneOf { .. } => 4,
            Self::Regex(_) => 8,
        }
    }
}

struct CompiledCondition {
    field: FieldId,
    matcher: CompiledMatcher,
}

impl CompiledCondition {
    #[inline]
    fn cost(&self) -> u16 {
        (self.matcher.cost() as u16) * 16 + (self.field.eval_cost() as u16)
    }

    #[inline]
    fn matches(&self, event: &impl EventFields) -> bool {
        match &self.matcher {
            CompiledMatcher::EqU64(expected) => match event.field_u64(self.field) {
                Some(actual) => actual == *expected,
                None if self.field.is_numeric() => false,
                None => event
                    .with_field_str(self.field, |opt| opt.and_then(parse_u64) == Some(*expected)),
            },
            CompiledMatcher::NeU64(expected) => match event.field_u64(self.field) {
                Some(actual) => actual != *expected,
                None if self.field.is_numeric() => false,
                None => event.with_field_str(self.field, |opt| match opt {
                    Some(s) => parse_u64(s) != Some(*expected),
                    None => false,
                }),
            },
            CompiledMatcher::GtU64(expected) => match event.field_u64(self.field) {
                Some(actual) => actual > *expected,
                None if self.field.is_numeric() => false,
                None => event.with_field_str(self.field, |opt| {
                    opt.and_then(parse_u64).is_some_and(|a| a > *expected)
                }),
            },
            CompiledMatcher::LtU64(expected) => match event.field_u64(self.field) {
                Some(actual) => actual < *expected,
                None if self.field.is_numeric() => false,
                None => event.with_field_str(self.field, |opt| {
                    opt.and_then(parse_u64).is_some_and(|a| a < *expected)
                }),
            },
            CompiledMatcher::EqStr(expected) => event.with_field_str(self.field, |opt| {
                opt.is_some_and(|v| v.eq_ignore_ascii_case(expected))
            }),
            CompiledMatcher::EqStrCase(expected) => event.with_field_str(self.field, |opt| {
                opt.is_some_and(|v| v == expected.as_ref())
            }),
            CompiledMatcher::NeStr(expected) => event.with_field_str(self.field, |opt| {
                opt.is_some_and(|v| !v.eq_ignore_ascii_case(expected))
            }),
            CompiledMatcher::EqBool(expected) => {
                event.with_field_str(self.field, |opt| opt.is_some_and(|v| bool_eq(v, *expected)))
            }
            CompiledMatcher::NeBool(expected) => event.with_field_str(self.field, |opt| {
                opt.is_some_and(|v| !bool_eq(v, *expected))
            }),
            CompiledMatcher::Prefix(prefix) => event.with_field_str(self.field, |opt| {
                opt.is_some_and(|v| v.starts_with(prefix.as_ref()))
            }),
            CompiledMatcher::PrefixI(prefix) => event.with_field_str(self.field, |opt| {
                opt.is_some_and(|v| starts_with_ignore_ascii_case(v, prefix))
            }),
            CompiledMatcher::Suffix(suffix) => event.with_field_str(self.field, |opt| {
                opt.is_some_and(|v| v.ends_with(suffix.as_ref()))
            }),
            CompiledMatcher::SuffixI(suffix) => event.with_field_str(self.field, |opt| {
                opt.is_some_and(|v| ends_with_ignore_ascii_case(v, suffix))
            }),
            CompiledMatcher::Contains(finder) => event.with_field_str(self.field, |opt| {
                opt.is_some_and(|v| finder.find(v.as_bytes()).is_some())
            }),
            CompiledMatcher::ContainsI(needle_lower) => event.with_field_str(self.field, |opt| {
                opt.is_some_and(|v| contains_ignore_ascii_case(v, needle_lower))
            }),
            CompiledMatcher::ExactOneOf { len_mask, set } => {
                event.with_field_str(self.field, |opt| {
                    opt.is_some_and(|v| {
                        (len_mask & (1u64 << v.len().min(63))) != 0 && set.matches_after_len(v)
                    })
                })
            }
            CompiledMatcher::PrefixOneOf {
                min_len,
                disc_pos,
                set,
            } => event.with_field_str(self.field, |opt| {
                opt.is_some_and(|v| {
                    let bytes = v.as_bytes();
                    if bytes.len() < *min_len as usize {
                        return false;
                    }
                    if *disc_pos != u32::MAX && !set.matches_disc(bytes[*disc_pos as usize]) {
                        return false;
                    }
                    set.prefixes.iter().any(|p| v.starts_with(p.as_ref()))
                })
            }),
            CompiledMatcher::PrefixLineOneOf {
                min_len,
                disc_pos,
                set,
            } => event.with_field_str(self.field, |opt| {
                opt.is_some_and(|v| {
                    let bytes = v.as_bytes();
                    if bytes.len() < *min_len as usize {
                        return false;
                    }
                    if *disc_pos != u32::MAX && !set.matches_disc(bytes[*disc_pos as usize]) {
                        return false;
                    }
                    set.prefixes.iter().any(|p| {
                        v.strip_prefix(p.as_ref())
                            .is_some_and(|rest| !rest.as_bytes().contains(&b'\n'))
                    })
                })
            }),
            CompiledMatcher::PathSegmentOneOf { len_mask, set } => event
                .with_field_str(self.field, |opt| {
                    opt.is_some_and(|v| matches_path_segment_one_of(v, *len_mask, set))
                }),
            CompiledMatcher::Regex(re) => {
                event.with_field_str(self.field, |opt| opt.is_some_and(|v| re.is_match(v)))
            }
        }
    }
}

enum CompiledGroup {
    AlwaysTrue,
    AlwaysFalse,
    Single(CompiledCondition),
    /// Cheapest condition stored inline (zero heap chase on fast reject),
    /// with remaining conditions evaluated only if `first` matches.
    AllFirst {
        first: CompiledCondition,
        rest: Box<[CompiledGroup]>,
    },
    All(Box<[CompiledGroup]>),
    Any(Box<[CompiledGroup]>),
    Not(Box<CompiledGroup>),
}

impl CompiledGroup {
    fn cost(&self) -> u16 {
        match self {
            Self::AlwaysTrue | Self::AlwaysFalse => 0,
            Self::Single(c) => c.cost(),
            Self::AllFirst { first, .. } => first.cost(),
            Self::Not(inner) => inner.cost().saturating_add(1),
            Self::All(items) => items.iter().map(Self::cost).min().unwrap_or(0),
            Self::Any(items) => items
                .iter()
                .fold(0u16, |acc, g| acc.saturating_add(g.cost())),
        }
    }

    #[inline]
    fn matches(&self, event: &impl EventFields) -> bool {
        match self {
            Self::AlwaysTrue => true,
            Self::AlwaysFalse => false,
            Self::Single(c) => c.matches(event),
            Self::AllFirst { first, rest } => {
                first.matches(event) && rest.iter().all(|g| g.matches(event))
            }
            Self::All(items) => items.iter().all(|g| g.matches(event)),
            Self::Any(items) => items.iter().any(|g| g.matches(event)),
            Self::Not(inner) => !inner.matches(event),
        }
    }
}

/// Compact hot-path rule entry stored contiguously per `EventKind` for L1 cache locality.
struct HotRule {
    rule_idx: usize,
    root: CompiledGroup,
}

const _: () = assert!(std::mem::size_of::<HotRule>() <= 64);

/// Cold alert metadata materialized only when a rule actually fires.
struct RuleMeta {
    id: String,
    title: String,
    description: String,
    severity: String,
    tags: Vec<String>,
    mitre: Option<MitreAttack>,
    wants_alert: bool,
    wants_triage: bool,
}

pub struct RuleEngine {
    meta: Vec<RuleMeta>,
    /// Contiguous enabled rules pinned to a specific `EventKind`.
    by_kind: [Box<[HotRule]>; EVENT_KIND_COUNT],
    /// Contiguous enabled rules that can match any `EventKind`.
    any_kind: Box<[HotRule]>,
    /// O(1) lookup from `rule_id` to index in `meta`.
    id_index: FxHashMap<String, usize>,
}

impl RuleEngine {
    pub fn load_from_config(config: &Config) -> anyhow::Result<Self> {
        let mut rules = load_rules_from_dir(Path::new(&config.rules_dir))?;
        let mut seen: HashSet<String> = rules.iter().map(|r| r.id.clone()).collect();
        if let Some(sigma_dir) = &config.sigma_dir {
            let imported = sigma::load_sigma_dir(Path::new(sigma_dir))?;
            for rule in imported {
                if !seen.insert(rule.id.clone()) {
                    log::warn!("skipping duplicate Sigma rule id: {}", rule.id);
                    continue;
                }
                rules.push(rule);
            }
        }
        Self::from_rules(rules)
    }

    pub fn load_dir(dir: &Path) -> anyhow::Result<Self> {
        let rules = load_rules_from_dir(dir)?;
        if rules.is_empty() {
            log::warn!("no detection rules loaded from {}", dir.display());
        } else {
            log::info!(
                "loaded {} detection rules from {}",
                rules.len(),
                dir.display()
            );
        }
        Self::from_rules(rules)
    }

    pub fn from_rules(rules: Vec<Rule>) -> anyhow::Result<Self> {
        let mut seen = HashSet::with_capacity(rules.len());
        for rule in &rules {
            if !seen.insert(rule.id.clone()) {
                anyhow::bail!("duplicate detection rule id: {}", rule.id);
            }
        }

        let mut meta = Vec::with_capacity(rules.len());
        let mut by_kind_vec: [Vec<HotRule>; EVENT_KIND_COUNT] = Default::default();
        let mut any_kind_vec = Vec::new();
        let mut id_index = FxHashMap::default();
        id_index.reserve(rules.len());

        for rule in rules {
            let idx = meta.len();
            let wants_triage = rule.actions.iter().any(|a| a == "triage");
            let wants_alert = rule.actions.is_empty() || rule.actions.iter().any(|a| a == "alert");
            let (pinned_kind, root) = compile_root(&rule.id, &rule.conditions)?;
            id_index.insert(rule.id.clone(), idx);

            if rule.enabled && !matches!(root, CompiledGroup::AlwaysFalse) {
                let hot = HotRule {
                    rule_idx: idx,
                    root,
                };
                if let Some(kind) = pinned_kind {
                    by_kind_vec[kind.as_index()].push(hot);
                } else {
                    any_kind_vec.push(hot);
                }
            }

            meta.push(RuleMeta {
                id: rule.id,
                title: rule.title,
                description: rule.description,
                severity: rule.severity,
                tags: rule.tags,
                mitre: rule.mitre,
                wants_alert,
                wants_triage,
            });
        }

        let by_kind = by_kind_vec.map(Vec::into_boxed_slice);
        Ok(Self {
            meta,
            by_kind,
            any_kind: any_kind_vec.into_boxed_slice(),
            id_index,
        })
    }

    /// Returns `true` if any active rule can match `EventKind::Open` events.
    pub fn watches_open_events(&self) -> bool {
        !self.by_kind[EventKind::Open.as_index()].is_empty() || !self.any_kind.is_empty()
    }

    /// Collect indices of all matching rules into `out` with **zero heap allocations**
    /// once `out` has capacity.
    #[inline]
    pub fn matching_indices(&self, event: &impl EventFields, out: &mut Vec<usize>) {
        out.clear();
        if let Some(kind) = event.event_kind() {
            for hot in &self.by_kind[kind.as_index()] {
                if hot.root.matches(event) {
                    out.push(hot.rule_idx);
                }
            }
        }
        for hot in &self.any_kind {
            if hot.root.matches(event) {
                out.push(hot.rule_idx);
            }
        }
    }

    /// Build an owned [`Alert`] for a matched rule index.
    pub fn build_alert(&self, rule_idx: usize, event: EnrichedEvent) -> Alert {
        let rule = &self.meta[rule_idx];
        let now = event.timestamp_ns;
        Alert {
            rule_id: rule.id.clone(),
            title: rule.title.clone(),
            severity: rule.severity.clone(),
            description: rule.description.clone(),
            tags: rule.tags.clone(),
            mitre: rule.mitre.clone(),
            event,
            triage: None,
            timestamp_ns: now,
        }
    }

    /// Return `(wants_alert, wants_triage)` in O(1) by rule index.
    #[inline]
    pub fn rule_actions(&self, rule_idx: usize) -> (bool, bool) {
        let r = &self.meta[rule_idx];
        (r.wants_alert, r.wants_triage)
    }

    /// Return rule ID in O(1) by rule index.
    #[inline]
    pub fn rule_id(&self, rule_idx: usize) -> &str {
        &self.meta[rule_idx].id
    }

    pub fn evaluate(&self, event: &EnrichedEvent) -> Vec<Alert> {
        let mut stack = [0usize; 8];
        let mut count = 0usize;
        let mut overflow: Vec<usize> = Vec::new();

        let mut push_hit = |idx: usize| {
            if overflow.is_empty() && count < stack.len() {
                stack[count] = idx;
                count += 1;
            } else {
                if overflow.is_empty() {
                    overflow.reserve(stack.len() * 2);
                    overflow.extend_from_slice(&stack[..count]);
                }
                overflow.push(idx);
            }
        };

        if let Some(kind) = event.event_kind() {
            for hot in &self.by_kind[kind.as_index()] {
                if hot.root.matches(event) {
                    push_hit(hot.rule_idx);
                }
            }
        }
        for hot in &self.any_kind {
            if hot.root.matches(event) {
                push_hit(hot.rule_idx);
            }
        }

        let matched: &[usize] = if overflow.is_empty() {
            &stack[..count]
        } else {
            &overflow
        };
        if matched.is_empty() {
            return Vec::new();
        }
        let mut alerts = Vec::with_capacity(matched.len());
        for &idx in matched {
            alerts.push(self.build_alert(idx, event.clone()));
        }
        alerts
    }

    pub fn len(&self) -> usize {
        self.meta.len()
    }

    pub fn is_empty(&self) -> bool {
        self.meta.is_empty()
    }

    pub fn should_triage(&self, rule_id: &str) -> bool {
        self.id_index
            .get(rule_id)
            .map(|&idx| self.meta[idx].wants_triage)
            .unwrap_or(false)
    }

    pub fn should_alert(&self, rule_id: &str) -> bool {
        self.id_index
            .get(rule_id)
            .map(|&idx| self.meta[idx].wants_alert)
            .unwrap_or(true)
    }
}

fn load_rules_from_dir(dir: &Path) -> anyhow::Result<Vec<Rule>> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let escaped_dir = glob::Pattern::escape(&dir.to_string_lossy());
    let base = escaped_dir.trim_end_matches('/');
    for suffix in ["/**/*.yaml", "/**/*.yml"] {
        let pattern = format!("{base}{suffix}");
        for entry in glob(&pattern).context("glob rules")? {
            paths.push(entry.context("glob entry")?);
        }
    }
    paths.sort();
    paths.dedup();

    let mut rules = Vec::new();
    for path in paths {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("read rule file {}", path.display()))?;
        let parsed: RuleFile = serde_yaml::from_str(&raw)
            .with_context(|| format!("parse rules in {}", path.display()))?;
        match parsed {
            RuleFile::Set(set) => rules.extend(set.rules),
            RuleFile::Single(rule) => rules.push(*rule),
        }
    }
    Ok(rules)
}

/// Compile root condition group, extracting a top-level `kind == <EventKind>` constraint
/// for O(1) kind-bucket indexing when possible.
fn compile_root(
    rule_id: &str,
    group: &ConditionGroup,
) -> anyhow::Result<(Option<EventKind>, CompiledGroup)> {
    match group {
        ConditionGroup::Single(cond) => {
            if let Some(kind) = extract_pinned_kind(cond) {
                return Ok((Some(kind), CompiledGroup::AlwaysTrue));
            }
            Ok((None, compile_group(rule_id, group)?))
        }
        ConditionGroup::All { all } => {
            if all.is_empty() {
                anyhow::bail!("rule {rule_id}: `all` condition list must not be empty");
            }
            let mut pinned: Option<EventKind> = None;
            let mut conflict = false;
            let mut has_false = false;
            let mut compiled_children = Vec::with_capacity(all.len());

            for child in all {
                if let ConditionGroup::Single(cond) = child {
                    if let Some(k) = extract_pinned_kind(cond) {
                        if let Some(prev) = pinned {
                            if prev != k {
                                conflict = true;
                            }
                        } else {
                            pinned = Some(k);
                        }
                        continue;
                    }
                }
                let compiled = compile_group(rule_id, child)?;
                match compiled {
                    CompiledGroup::AlwaysTrue => continue,
                    CompiledGroup::AlwaysFalse => has_false = true,
                    other => compiled_children.push(other),
                }
            }

            if conflict || has_false {
                return Ok((None, CompiledGroup::AlwaysFalse));
            }
            Ok((pinned, build_all_group(compiled_children)))
        }
        _ => Ok((None, compile_group(rule_id, group)?)),
    }
}

fn build_all_group(mut items: Vec<CompiledGroup>) -> CompiledGroup {
    items.sort_by_key(CompiledGroup::cost);
    match items.len() {
        0 => CompiledGroup::AlwaysTrue,
        1 => items.pop().unwrap(),
        _ => {
            if matches!(items[0], CompiledGroup::Single(_)) {
                let mut iter = items.into_iter();
                let Some(CompiledGroup::Single(first)) = iter.next() else {
                    unreachable!()
                };
                let rest: Box<[CompiledGroup]> = iter.collect();
                CompiledGroup::AllFirst { first, rest }
            } else {
                CompiledGroup::All(items.into_boxed_slice())
            }
        }
    }
}

fn try_fuse_any(items: Vec<CompiledGroup>) -> Result<CompiledGroup, Vec<CompiledGroup>> {
    if items.len() < 2 {
        return Err(items);
    }

    // Fuse `Any` of `Prefix` on the same field into a single `PrefixOneOf`.
    if let CompiledGroup::Single(CompiledCondition {
        field: first_field,
        matcher: CompiledMatcher::Prefix(_),
    }) = &items[0]
    {
        let field = *first_field;
        if items.iter().all(|g| {
            matches!(
                g,
                CompiledGroup::Single(CompiledCondition {
                    field: f,
                    matcher: CompiledMatcher::Prefix(_),
                }) if *f == field
            )
        }) {
            let prefixes: Box<[Box<str>]> = items
                .into_iter()
                .map(|g| match g {
                    CompiledGroup::Single(CompiledCondition {
                        matcher: CompiledMatcher::Prefix(p),
                        ..
                    }) => p,
                    _ => unreachable!(),
                })
                .collect();
            let (min_len, disc_pos, set) = PrefixSet::new(prefixes);
            return Ok(CompiledGroup::Single(CompiledCondition {
                field,
                matcher: CompiledMatcher::PrefixOneOf {
                    min_len,
                    disc_pos,
                    set,
                },
            }));
        }
    }

    // Fuse `Any` of `EqStr` (case-insensitive) or `EqStrCase` (case-sensitive) on the same field.
    if let CompiledGroup::Single(CompiledCondition {
        field: first_field,
        matcher: CompiledMatcher::EqStr(_),
    }) = &items[0]
    {
        let field = *first_field;
        if items.iter().all(|g| {
            matches!(
                g,
                CompiledGroup::Single(CompiledCondition {
                    field: f,
                    matcher: CompiledMatcher::EqStr(_),
                }) if *f == field
            )
        }) {
            let options: Box<[Box<str>]> = items
                .into_iter()
                .map(|g| match g {
                    CompiledGroup::Single(CompiledCondition {
                        matcher: CompiledMatcher::EqStr(s),
                        ..
                    }) => s,
                    _ => unreachable!(),
                })
                .collect();
            let (len_mask, set) = ExactSet::new(options, true);
            return Ok(CompiledGroup::Single(CompiledCondition {
                field,
                matcher: CompiledMatcher::ExactOneOf { len_mask, set },
            }));
        }
    }

    if let CompiledGroup::Single(CompiledCondition {
        field: first_field,
        matcher: CompiledMatcher::EqStrCase(_),
    }) = &items[0]
    {
        let field = *first_field;
        if items.iter().all(|g| {
            matches!(
                g,
                CompiledGroup::Single(CompiledCondition {
                    field: f,
                    matcher: CompiledMatcher::EqStrCase(_),
                }) if *f == field
            )
        }) {
            let options: Box<[Box<str>]> = items
                .into_iter()
                .map(|g| match g {
                    CompiledGroup::Single(CompiledCondition {
                        matcher: CompiledMatcher::EqStrCase(s),
                        ..
                    }) => s,
                    _ => unreachable!(),
                })
                .collect();
            let (len_mask, set) = ExactSet::new(options, false);
            return Ok(CompiledGroup::Single(CompiledCondition {
                field,
                matcher: CompiledMatcher::ExactOneOf { len_mask, set },
            }));
        }
    }

    Err(items)
}

fn extract_pinned_kind(cond: &Condition) -> Option<EventKind> {
    if cond.field == "kind" && matches!(cond.op, Operator::Eq) {
        cond.value.as_str().and_then(EventKind::from_name)
    } else {
        None
    }
}

fn compile_group(rule_id: &str, group: &ConditionGroup) -> anyhow::Result<CompiledGroup> {
    match group {
        ConditionGroup::Single(cond) => compile_condition(rule_id, cond),
        ConditionGroup::All { all } => {
            if all.is_empty() {
                anyhow::bail!("rule {rule_id}: `all` condition list must not be empty");
            }
            let mut items = Vec::with_capacity(all.len());
            let mut has_false = false;
            for child in all {
                let c = compile_group(rule_id, child)?;
                match c {
                    CompiledGroup::AlwaysTrue => continue,
                    CompiledGroup::AlwaysFalse => has_false = true,
                    other => items.push(other),
                }
            }
            if has_false {
                return Ok(CompiledGroup::AlwaysFalse);
            }
            Ok(build_all_group(items))
        }
        ConditionGroup::Any { any } => {
            if any.is_empty() {
                anyhow::bail!("rule {rule_id}: `any` condition list must not be empty");
            }
            let mut items = Vec::with_capacity(any.len());
            let mut has_true = false;
            for child in any {
                let c = compile_group(rule_id, child)?;
                match c {
                    CompiledGroup::AlwaysFalse => continue,
                    CompiledGroup::AlwaysTrue => has_true = true,
                    other => items.push(other),
                }
            }
            if has_true {
                return Ok(CompiledGroup::AlwaysTrue);
            }
            match try_fuse_any(items) {
                Ok(fused) => Ok(fused),
                Err(mut items) => {
                    items.sort_by_key(CompiledGroup::cost);
                    match items.len() {
                        0 => Ok(CompiledGroup::AlwaysFalse),
                        1 => Ok(items.pop().unwrap()),
                        _ => Ok(CompiledGroup::Any(items.into_boxed_slice())),
                    }
                }
            }
        }
        ConditionGroup::Not { not } => {
            let inner = compile_group(rule_id, not)?;
            Ok(match inner {
                CompiledGroup::AlwaysTrue => CompiledGroup::AlwaysFalse,
                CompiledGroup::AlwaysFalse => CompiledGroup::AlwaysTrue,
                other => CompiledGroup::Not(Box::new(other)),
            })
        }
    }
}

fn compile_condition(rule_id: &str, cond: &Condition) -> anyhow::Result<CompiledGroup> {
    let Some(field) = FieldId::from_name(&cond.field) else {
        log::warn!(
            "rule {rule_id}: unknown field '{}' will never match",
            cond.field
        );
        return Ok(CompiledGroup::AlwaysFalse);
    };

    let matcher = match cond.op {
        Operator::Eq => {
            if field.is_numeric() {
                if let Some(n) = value_as_u64(&cond.value) {
                    CompiledMatcher::EqU64(n)
                } else if let Some(s) = cond.value.as_str() {
                    CompiledMatcher::EqStr(s.into())
                } else if let Some(b) = cond.value.as_bool() {
                    CompiledMatcher::EqBool(b)
                } else {
                    anyhow::bail!(
                        "rule {rule_id}: unsupported value for `eq` on {}",
                        cond.field
                    );
                }
            } else if let Some(s) = cond.value.as_str() {
                CompiledMatcher::EqStr(s.into())
            } else if let Some(n) = value_as_u64(&cond.value) {
                CompiledMatcher::EqU64(n)
            } else if let Some(b) = cond.value.as_bool() {
                CompiledMatcher::EqBool(b)
            } else {
                anyhow::bail!(
                    "rule {rule_id}: unsupported value for `eq` on {}",
                    cond.field
                );
            }
        }
        Operator::EqCase => {
            if field.is_numeric() {
                if let Some(n) = value_as_u64(&cond.value) {
                    CompiledMatcher::EqU64(n)
                } else if let Some(s) = cond.value.as_str() {
                    CompiledMatcher::EqStrCase(s.into())
                } else {
                    anyhow::bail!(
                        "rule {rule_id}: unsupported value for `eq_case` on {}",
                        cond.field
                    );
                }
            } else if let Some(s) = cond.value.as_str() {
                CompiledMatcher::EqStrCase(s.into())
            } else if let Some(n) = value_as_u64(&cond.value) {
                CompiledMatcher::EqU64(n)
            } else if let Some(b) = cond.value.as_bool() {
                CompiledMatcher::EqBool(b)
            } else {
                anyhow::bail!(
                    "rule {rule_id}: unsupported value for `eq_case` on {}",
                    cond.field
                );
            }
        }
        Operator::Ne => {
            if field.is_numeric() {
                if let Some(n) = value_as_u64(&cond.value) {
                    CompiledMatcher::NeU64(n)
                } else if let Some(s) = cond.value.as_str() {
                    CompiledMatcher::NeStr(s.into())
                } else if let Some(b) = cond.value.as_bool() {
                    CompiledMatcher::NeBool(b)
                } else {
                    anyhow::bail!(
                        "rule {rule_id}: unsupported value for `ne` on {}",
                        cond.field
                    );
                }
            } else if let Some(s) = cond.value.as_str() {
                CompiledMatcher::NeStr(s.into())
            } else if let Some(n) = value_as_u64(&cond.value) {
                CompiledMatcher::NeU64(n)
            } else if let Some(b) = cond.value.as_bool() {
                CompiledMatcher::NeBool(b)
            } else {
                anyhow::bail!(
                    "rule {rule_id}: unsupported value for `ne` on {}",
                    cond.field
                );
            }
        }
        Operator::Prefix => {
            let s = cond.value.as_str().with_context(|| {
                format!(
                    "rule {rule_id}: `prefix` on {} requires a string",
                    cond.field
                )
            })?;
            CompiledMatcher::Prefix(s.into())
        }
        Operator::PrefixI => {
            let s = cond.value.as_str().with_context(|| {
                format!(
                    "rule {rule_id}: `prefix_i` on {} requires a string",
                    cond.field
                )
            })?;
            CompiledMatcher::PrefixI(s.into())
        }
        Operator::Suffix => {
            let s = cond.value.as_str().with_context(|| {
                format!(
                    "rule {rule_id}: `suffix` on {} requires a string",
                    cond.field
                )
            })?;
            CompiledMatcher::Suffix(s.into())
        }
        Operator::SuffixI => {
            let s = cond.value.as_str().with_context(|| {
                format!(
                    "rule {rule_id}: `suffix_i` on {} requires a string",
                    cond.field
                )
            })?;
            CompiledMatcher::SuffixI(s.into())
        }
        Operator::Contains => {
            let s = cond.value.as_str().with_context(|| {
                format!(
                    "rule {rule_id}: `contains` on {} requires a string",
                    cond.field
                )
            })?;
            CompiledMatcher::Contains(Box::new(Finder::new(s.as_bytes()).into_owned()))
        }
        Operator::ContainsI => {
            let s = cond.value.as_str().with_context(|| {
                format!(
                    "rule {rule_id}: `contains_i` on {} requires a string",
                    cond.field
                )
            })?;
            CompiledMatcher::ContainsI(s.to_ascii_lowercase().into())
        }
        Operator::Regex => {
            let pattern = cond.value.as_str().with_context(|| {
                format!("regex operator in rule {rule_id} requires a string value")
            })?;
            compile_regex_or_fast_matcher(rule_id, pattern)?
        }
        Operator::Gt => {
            let n = value_as_u64(&cond.value).with_context(|| {
                format!(
                    "rule {rule_id}: `gt` on {} requires a non-negative integer",
                    cond.field
                )
            })?;
            CompiledMatcher::GtU64(n)
        }
        Operator::Lt => {
            let n = value_as_u64(&cond.value).with_context(|| {
                format!(
                    "rule {rule_id}: `lt` on {} requires a non-negative integer",
                    cond.field
                )
            })?;
            CompiledMatcher::LtU64(n)
        }
    };

    Ok(CompiledGroup::Single(CompiledCondition { field, matcher }))
}

/// Compile a regex, strength-reducing simple anchored literal alternations to direct slice
/// comparisons while preserving 100% equivalence with `regex::Regex`.
fn compile_regex_or_fast_matcher(rule_id: &str, pattern: &str) -> anyhow::Result<CompiledMatcher> {
    let re = Regex::new(pattern).with_context(|| format!("compile regex for rule {rule_id}"))?;

    // Pattern: `^(lit1|lit2|...)$` — exact match (no multiline flag in pattern).
    if let Some(inner) = pattern
        .strip_prefix("^(")
        .and_then(|s| s.strip_suffix(")$"))
    {
        if let Some(alts) = parse_plain_alternation(inner) {
            let (len_mask, set) = ExactSet::new(alts, false);
            return Ok(CompiledMatcher::ExactOneOf { len_mask, set });
        }
    }

    // Pattern: `^(lit1|lit2|...).*$` — prefix match where suffix after prefix has no `\n`.
    if let Some(inner) = pattern
        .strip_prefix("^(")
        .and_then(|s| s.strip_suffix(").*$"))
    {
        if let Some(alts) = parse_plain_alternation(inner) {
            let (min_len, disc_pos, set) = PrefixSet::new(alts);
            return Ok(CompiledMatcher::PrefixLineOneOf {
                min_len,
                disc_pos,
                set,
            });
        }
    }

    // Pattern: `^(lit1|lit2|...).*` (unanchored end) — pure prefix match; `\n` after prefix still matches!
    if let Some(inner) = pattern
        .strip_prefix("^(")
        .and_then(|s| s.strip_suffix(").*"))
    {
        if let Some(alts) = parse_plain_alternation(inner) {
            let (min_len, disc_pos, set) = PrefixSet::new(alts);
            return Ok(CompiledMatcher::PrefixOneOf {
                min_len,
                disc_pos,
                set,
            });
        }
    }

    // Pattern: `(^|/)(lit1|lit2|...)/` — exact path segment match bounded by start-or-`/` and `/`.
    if let Some(inner) = pattern
        .strip_prefix("(^|/)(")
        .and_then(|s| s.strip_suffix(")/"))
    {
        if let Some(alts) = parse_plain_alternation(inner) {
            if !alts.iter().any(|a| a.as_bytes().contains(&b'/')) {
                let (len_mask, set) = ExactSet::new(alts, false);
                return Ok(CompiledMatcher::PathSegmentOneOf { len_mask, set });
            }
        }
    }

    Ok(CompiledMatcher::Regex(Box::new(re)))
}

#[inline]
fn matches_path_segment_one_of(v: &str, len_mask: u64, set: &ExactSet) -> bool {
    let bytes = v.as_bytes();
    let mut seg_start = 0usize;
    for slash_pos in memchr::memchr_iter(b'/', bytes) {
        let seg_len = slash_pos - seg_start;
        if seg_len > 0 && (len_mask & (1u64 << seg_len.min(63))) != 0 {
            // SAFETY: `v` is valid UTF-8 and ASCII `/` is never a UTF-8 continuation byte.
            let seg = unsafe { std::str::from_utf8_unchecked(&bytes[seg_start..slash_pos]) };
            if set.matches_after_len(seg) {
                return true;
            }
        }
        seg_start = slash_pos + 1;
    }
    false
}

fn parse_plain_alternation(inner: &str) -> Option<Box<[Box<str>]>> {
    if inner.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for branch in inner.split('|') {
        if branch.is_empty() || branch.bytes().any(is_regex_meta) {
            return None;
        }
        parts.push(branch.into());
    }
    Some(parts.into_boxed_slice())
}

#[inline]
fn is_regex_meta(b: u8) -> bool {
    matches!(
        b,
        b'\\' | b'.' | b'+' | b'*' | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'^' | b'$'
    )
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    let hb = haystack.as_bytes();
    let pb = prefix.as_bytes();
    hb.len() >= pb.len() && hb[..pb.len()].eq_ignore_ascii_case(pb)
}

#[inline]
fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    let hb = haystack.as_bytes();
    let sb = suffix.as_bytes();
    hb.len() >= sb.len() && hb[hb.len() - sb.len()..].eq_ignore_ascii_case(sb)
}

#[inline]
fn contains_ignore_ascii_case(haystack: &str, needle_lower: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if hb.len() < nb.len() {
        return false;
    }
    let first = nb[0];
    let first_upper = first.to_ascii_uppercase();
    let end_search = hb.len() - nb.len() + 1;
    let mut i = 0;
    while i < end_search {
        let rel = if first == first_upper {
            memchr::memchr(first, &hb[i..end_search])
        } else {
            memchr::memchr2(first, first_upper, &hb[i..end_search])
        };
        let Some(off) = rel else {
            return false;
        };
        let pos = i + off;
        if hb[pos..pos + nb.len()].eq_ignore_ascii_case(nb) {
            return true;
        }
        i = pos + 1;
    }
    false
}

#[inline]
fn value_as_u64(value: &serde_yaml::Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_i64().and_then(|v| u64::try_from(v).ok()))
        .or_else(|| value.as_str().and_then(parse_u64))
}

#[inline]
fn parse_u64(s: &str) -> Option<u64> {
    s.parse().ok()
}

#[inline]
fn bool_eq(field_val: &str, expected: bool) -> bool {
    field_val.parse::<bool>().ok() == Some(expected)
        || (expected && field_val == "1")
        || (!expected && field_val == "0")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(kind: &str, path: &str, uid: u32) -> EnrichedEvent {
        EnrichedEvent {
            kind: kind.into(),
            pid: 1000,
            ppid: 1,
            uid,
            gid: 0,
            timestamp_ns: 1,
            timestamp: None,
            comm: "bash".into(),
            parent_comm: "nc".into(),
            path: path.into(),
            addr_family: None,
            dst_addr: None,
            dst_port: None,
            flags: 0,
            lineage: vec![],
            host: "test".into(),
            container_id: None,
            pod_name: None,
            pod_namespace: None,
            pod_image: None,
        }
    }

    #[test]
    fn matches_exec_from_tmp() {
        let engine = RuleEngine::from_rules(vec![Rule {
            id: "exec-from-tmp".into(),
            title: "tmp exec".into(),
            description: String::new(),
            severity: "high".into(),
            enabled: true,
            tags: vec![],
            mitre: None,
            conditions: ConditionGroup::All {
                all: vec![
                    Condition {
                        field: "kind".into(),
                        op: Operator::Eq,
                        value: serde_yaml::Value::String("exec".into()),
                    }
                    .into(),
                    Condition {
                        field: "path".into(),
                        op: Operator::Prefix,
                        value: serde_yaml::Value::String("/tmp/".into()),
                    }
                    .into(),
                ],
            },
            actions: vec!["alert".into()],
        }])
        .unwrap();

        let hit = engine.evaluate(&sample_event("exec", "/tmp/evil", 1000));
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].rule_id, "exec-from-tmp");

        let miss = engine.evaluate(&sample_event("exec", "/usr/bin/ls", 1000));
        assert!(miss.is_empty());
    }

    #[test]
    fn loads_rules_from_directory() {
        let rules_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rules");
        let engine = RuleEngine::load_dir(&rules_dir).expect("load bundled rules");
        assert!(engine.len() >= 5);
        assert!(!engine.is_empty());
    }

    #[test]
    fn matches_reverse_shell_pattern() {
        let engine = RuleEngine::from_rules(vec![Rule {
            id: "T1059.004-001".into(),
            title: "shell from network utility".into(),
            description: String::new(),
            severity: "critical".into(),
            enabled: true,
            tags: vec![],
            mitre: Some(MitreAttack {
                tactic: "Execution".into(),
                technique: "T1059.004".into(),
                subtechnique: None,
            }),
            conditions: ConditionGroup::All {
                all: vec![
                    Condition {
                        field: "comm".into(),
                        op: Operator::Regex,
                        value: serde_yaml::Value::String("^(bash|sh)$".into()),
                    }
                    .into(),
                    Condition {
                        field: "parent_comm".into(),
                        op: Operator::Regex,
                        value: serde_yaml::Value::String("^(nc|ncat)$".into()),
                    }
                    .into(),
                ],
            },
            actions: vec!["alert".into()],
        }])
        .unwrap();

        let hit = engine.evaluate(&sample_event("exec", "/bin/bash", 1000));
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].mitre.as_ref().unwrap().technique, "T1059.004");
    }

    #[test]
    fn matches_numeric_eq() {
        let engine = RuleEngine::from_rules(vec![Rule {
            id: "NET-IPv6-001".into(),
            title: "ipv6".into(),
            description: String::new(),
            severity: "low".into(),
            enabled: true,
            tags: vec![],
            mitre: None,
            conditions: ConditionGroup::All {
                all: vec![
                    Condition {
                        field: "kind".into(),
                        op: Operator::Eq,
                        value: serde_yaml::Value::String("connect".into()),
                    }
                    .into(),
                    Condition {
                        field: "addr_family".into(),
                        op: Operator::Eq,
                        value: serde_yaml::Value::Number(serde_yaml::Number::from(10)),
                    }
                    .into(),
                ],
            },
            actions: vec!["alert".into()],
        }])
        .unwrap();

        let mut event = sample_event("connect", "", 1000);
        event.addr_family = Some(10);
        assert_eq!(engine.evaluate(&event).len(), 1);

        event.addr_family = Some(2);
        assert!(engine.evaluate(&event).is_empty());
    }

    #[test]
    fn prefix_one_of_matches_newline_filenames_like_regex() {
        let engine = RuleEngine::from_rules(vec![Rule {
            id: "newline-test".into(),
            title: "newline".into(),
            description: String::new(),
            severity: "high".into(),
            enabled: true,
            tags: vec![],
            mitre: None,
            conditions: ConditionGroup::Single(Condition {
                field: "path".into(),
                op: Operator::Regex,
                value: serde_yaml::Value::String("^(/tmp/|/dev/shm/).*".into()),
            }),
            actions: vec!["alert".into()],
        }])
        .unwrap();

        // Must match filenames with embedded newline just like `regex::Regex`!
        let hit = engine.evaluate(&sample_event("exec", "/tmp/evil\npayload", 1000));
        assert_eq!(hit.len(), 1);

        // Anchored `.*$` must reject newline in suffix (matching `regex::Regex`!)
        let anchored = RuleEngine::from_rules(vec![Rule {
            id: "newline-anchored".into(),
            title: "anchored".into(),
            description: String::new(),
            severity: "high".into(),
            enabled: true,
            tags: vec![],
            mitre: None,
            conditions: ConditionGroup::Single(Condition {
                field: "path".into(),
                op: Operator::Regex,
                value: serde_yaml::Value::String("^(/tmp/|/dev/shm/).*$".into()),
            }),
            actions: vec!["alert".into()],
        }])
        .unwrap();
        assert!(anchored
            .evaluate(&sample_event("exec", "/tmp/evil\npayload", 1000))
            .is_empty());
        assert_eq!(
            anchored
                .evaluate(&sample_event("exec", "/tmp/evil", 1000))
                .len(),
            1
        );
    }

    #[test]
    fn rejects_empty_groups_and_sibling_keys() {
        // Sibling `all` + `not` must be rejected by deny_unknown_fields
        let bad_yaml = r#"
id: bad-sibling
title: bad
conditions:
  all:
    - field: kind
      op: eq
      value: exec
  not:
    field: uid
    op: eq
    value: 0
"#;
        assert!(serde_yaml::from_str::<Rule>(bad_yaml).is_err());

        // Empty `all: []` must fail compile instead of matching everything
        let empty = Rule {
            id: "empty".into(),
            title: "empty".into(),
            description: String::new(),
            severity: "low".into(),
            enabled: true,
            tags: vec![],
            mitre: None,
            conditions: ConditionGroup::All { all: vec![] },
            actions: vec![],
        };
        assert!(RuleEngine::from_rules(vec![empty]).is_err());
    }

    #[test]
    fn nested_not_and_any_logic_works() {
        let engine = RuleEngine::from_rules(vec![Rule {
            id: "nested-001".into(),
            title: "nested".into(),
            description: String::new(),
            severity: "high".into(),
            enabled: true,
            tags: vec![],
            mitre: None,
            conditions: ConditionGroup::All {
                all: vec![
                    Condition {
                        field: "kind".into(),
                        op: Operator::Eq,
                        value: serde_yaml::Value::String("exec".into()),
                    }
                    .into(),
                    ConditionGroup::Any {
                        any: vec![
                            Condition {
                                field: "path".into(),
                                op: Operator::Prefix,
                                value: serde_yaml::Value::String("/tmp/".into()),
                            }
                            .into(),
                            Condition {
                                field: "path".into(),
                                op: Operator::Prefix,
                                value: serde_yaml::Value::String("/dev/shm/".into()),
                            }
                            .into(),
                        ],
                    },
                    ConditionGroup::Not {
                        not: Box::new(
                            Condition {
                                field: "uid".into(),
                                op: Operator::Eq,
                                value: serde_yaml::Value::Number(0.into()),
                            }
                            .into(),
                        ),
                    },
                ],
            },
            actions: vec!["alert".into()],
        }])
        .unwrap();

        assert_eq!(
            engine
                .evaluate(&sample_event("exec", "/dev/shm/run", 1000))
                .len(),
            1
        );
        // Excluded by `not uid == 0`
        assert!(engine
            .evaluate(&sample_event("exec", "/dev/shm/run", 0))
            .is_empty());
    }

    #[test]
    fn path_segment_one_of_matches_exact_regex_semantics() {
        let engine = RuleEngine::from_rules(vec![Rule {
            id: "ml-seg".into(),
            title: "ml".into(),
            description: String::new(),
            severity: "high".into(),
            enabled: true,
            tags: vec![],
            mitre: None,
            conditions: ConditionGroup::Single(Condition {
                field: "path".into(),
                op: Operator::Regex,
                value: serde_yaml::Value::String("(^|/)(checkpoints|weights|models)/".into()),
            }),
            actions: vec!["alert".into()],
        }])
        .unwrap();

        assert_eq!(
            engine
                .evaluate(&sample_event("open", "checkpoints/epoch1.pt", 0))
                .len(),
            1
        );
        assert_eq!(
            engine
                .evaluate(&sample_event("open", "/srv/data/weights/v2.bin", 0))
                .len(),
            1
        );
        assert_eq!(
            engine.evaluate(&sample_event("open", "//models/", 0)).len(),
            1
        );
        // Must NOT match without trailing slash or partial segment name
        assert!(engine
            .evaluate(&sample_event("open", "/srv/models", 0))
            .is_empty());
        assert!(engine
            .evaluate(&sample_event("open", "/srv/my_models/x", 0))
            .is_empty());
        assert!(engine
            .evaluate(&sample_event("open", "/srv/models2/x", 0))
            .is_empty());
    }

    #[test]
    fn eq_case_and_quoted_numeric_fields_work() {
        let engine = RuleEngine::from_rules(vec![Rule {
            id: "cased-num".into(),
            title: "cased".into(),
            description: String::new(),
            severity: "low".into(),
            enabled: true,
            tags: vec![],
            mitre: None,
            conditions: ConditionGroup::All {
                all: vec![
                    Condition {
                        field: "comm".into(),
                        op: Operator::EqCase,
                        value: serde_yaml::Value::String("Bash".into()),
                    }
                    .into(),
                    Condition {
                        field: "uid".into(),
                        op: Operator::Eq,
                        value: serde_yaml::Value::String("1000".into()),
                    }
                    .into(),
                ],
            },
            actions: vec!["alert".into()],
        }])
        .unwrap();

        let mut ev = sample_event("exec", "/bin/Bash", 1000);
        ev.comm = "Bash".into();
        assert_eq!(engine.evaluate(&ev).len(), 1);

        ev.comm = "bash".into();
        assert!(engine.evaluate(&ev).is_empty());
    }
}
