use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};
use std::io::Write;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use futures::io::{AllowStdIo, AsyncBufRead, AsyncBufReadExt};
use futures::TryStreamExt;
use http_body_util::{BodyDataStream, Limited};
use log::{error, info, warn};

use crate::blocklist_cache::BlocklistCache;
use crate::domain_list::PersistedDomainList;
use crate::persist::AtomicFile;

/// Random, so that nobody can pick a name whose hash is on a list.
static HASH_KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);

#[derive(Default)]
pub(crate) struct Names {
    hashes: Vec<u64>,
    patterns: Vec<(u64, String)>,
}

impl Names {
    fn push(&mut self, name: &str) {
        self.hashes.push(hash_name(name));
        if name.contains('*') {
            let longest = words(name).max_by_key(|word| (!name.ends_with(word), word.len()));
            let word = hash_name(longest.unwrap_or(""));
            self.patterns.push((word, name.to_string()));
        }
    }
}

/// The names on all lists, kept as hashes because the names take four times the memory.
/// The hashes are sorted, because a hash table takes twice the memory. `index` holds
/// where the hashes with the same top bits start, 8 to 16 of them on average.
/// A name with a `*` is also kept as text, under the hash of its longest word, so
/// that a query is compared with few of them. The top-level domain comes last.
#[derive(Debug, Default, PartialEq)]
pub struct DomainSet {
    hashes: Vec<u64>,
    index: Vec<u32>,
    shift: u32,
    patterns: Vec<(u64, String)>,
}

impl DomainSet {
    pub(crate) fn new(lists: Vec<Names>) -> Self {
        let mut lists = lists.into_iter();
        let Names {
            mut hashes,
            mut patterns,
        } = lists.next().unwrap_or_default();
        hashes.reserve_exact(lists.as_slice().iter().map(|list| list.hashes.len()).sum());
        for list in lists {
            hashes.extend(list.hashes);
            patterns.extend(list.patterns);
        }
        hashes.sort_unstable();
        hashes.dedup();
        hashes.shrink_to_fit();
        patterns.sort_unstable();
        patterns.dedup();
        patterns.shrink_to_fit();

        let shift = 63 - (hashes.len() / 16).max(1).ilog2();
        let index = (0..(u64::MAX >> shift) + 2)
            .map(|top| hashes.partition_point(|hash| hash >> shift < top) as u32)
            .collect();
        DomainSet {
            hashes,
            index,
            shift,
            patterns,
        }
    }

    fn contains(&self, hash: u64) -> bool {
        let bucket = (hash >> self.shift) as usize;
        let (start, end) = (self.index[bucket], self.index[bucket + 1]);
        self.hashes[start as usize..end as usize].contains(&hash)
    }

    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    pub(crate) fn find<'a>(&'a self, domain: &'a str) -> Option<&'a str> {
        if self.is_empty() {
            return None;
        }
        name_and_parents(domain)
            .find(|d| self.contains(hash_name(d)))
            .or_else(|| self.find_pattern(domain))
    }

    fn find_pattern(&self, domain: &str) -> Option<&str> {
        if self.patterns.is_empty() {
            return None;
        }
        words(domain)
            .chain([""])
            .flat_map(|word| {
                let word = hash_name(word);
                let start = self.patterns.partition_point(|(filed, _)| *filed < word);
                let filed = self.patterns[start..].iter();
                filed.take_while(move |(filed, _)| *filed == word)
            })
            .map(|(_, pattern)| pattern.as_str())
            .find(|pattern| name_and_parents(domain).any(|name| glob_matches(pattern, name)))
    }

    fn heap_bytes(&self) -> usize {
        let text = self.patterns.iter().map(|(_, name)| name.capacity());
        self.hashes.capacity() * std::mem::size_of::<u64>()
            + self.index.capacity() * std::mem::size_of::<u32>()
            + self.patterns.capacity() * std::mem::size_of::<(u64, String)>()
            + text.sum::<usize>()
    }
}

pub(crate) fn hash_name(domain: &str) -> u64 {
    HASH_KEY.hash_one(domain)
}

#[derive(Debug)]
pub struct BlocklistStore {
    domains: DomainSet,
    allow_domains: DomainSet, // from allowlist sources; replaced each refresh
    allowlist: PersistedDomainList,
    manual: PersistedDomainList, // UI/API-blocked domains; survives list refresh
    enabled: bool,
    paused_until: Option<Instant>,
    sources: Vec<SourceState>,
    last_refresh: Option<Instant>,
}

#[derive(Debug, PartialEq)]
enum SourceOutcome {
    Pending,
    Ok,
    /// Live fetch failed, but a cached copy is being served. The string is why
    /// the fetch failed, which is still worth showing.
    Stale(String),
    Failed(String),
}

/// Every *configured* source, loaded or not. A source that fails still belongs
/// here: dropping it is what let a dead list look like no list at all (#336).
#[derive(Debug)]
struct SourceState {
    url: String,
    kind: SourceKind,
    outcome: SourceOutcome,
    /// Wall clock, not `Instant`, because it has to survive a restart to say
    /// anything useful about a cached copy.
    last_ok_unix: Option<u64>,
}

impl SourceState {
    fn record(&mut self, result: &SourceResult) {
        match result {
            SourceResult::Loaded => {
                self.outcome = SourceOutcome::Ok;
                self.last_ok_unix = Some(crate::blocklist_cache::now_unix());
            }
            SourceResult::Cached {
                error,
                fetched_unix,
            } => {
                self.outcome = SourceOutcome::Stale(error.clone());
                self.last_ok_unix = Some(*fetched_unix);
            }
            SourceResult::Failed(e) => self.outcome = SourceOutcome::Failed(e.clone()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum SourceKind {
    Block,
    Allow,
}

/// What a single source did on the last refresh.
pub enum SourceResult {
    Loaded,
    Cached { error: String, fetched_unix: u64 },
    Failed(String),
}

#[derive(serde::Serialize)]
pub struct SourceStatus {
    pub url: String,
    /// `block` | `allow`.
    pub kind: &'static str,
    /// `pending` | `ok` | `stale` | `failed`. One field rather than a pair of
    /// booleans, so a not-yet-fetched source cannot read as a failed one.
    pub status: &'static str,
    pub error: Option<String>,
    pub last_ok_secs_ago: Option<u64>,
}

#[derive(serde::Serialize)]
pub struct BlockCheckResult {
    pub blocked: bool,
    pub reason: String,
    pub matched_rule: Option<String>,
}

impl BlockCheckResult {
    fn blocked(rule: &str, reason: impl Into<String>) -> Self {
        Self {
            blocked: true,
            reason: reason.into(),
            matched_rule: Some(rule.to_string()),
        }
    }
    fn allowed(rule: &str, reason: impl Into<String>) -> Self {
        Self {
            blocked: false,
            reason: reason.into(),
            matched_rule: Some(rule.to_string()),
        }
    }
    fn not_blocked() -> Self {
        Self {
            blocked: false,
            reason: "not in blocklist".to_string(),
            matched_rule: None,
        }
    }
    fn disabled() -> Self {
        Self {
            blocked: false,
            reason: "blocking is disabled".to_string(),
            matched_rule: None,
        }
    }
}

pub struct BlocklistStats {
    pub enabled: bool,
    pub paused: bool,
    pub domains_loaded: usize,
    pub allowlist_size: usize,
    pub health: &'static str,
    pub list_sources: Vec<SourceStatus>,
    pub last_refresh_secs_ago: Option<u64>,
}

impl BlocklistStore {
    /// Lists arrive pre-seeded (config entries + persisted runtime entries) —
    /// the orchestrator owns that wiring.
    pub fn new(allowlist: PersistedDomainList, manual: PersistedDomainList) -> Self {
        BlocklistStore {
            domains: DomainSet::default(),
            allow_domains: DomainSet::default(),
            allowlist,
            manual,
            enabled: true,
            paused_until: None,
            sources: Vec::new(),
            last_refresh: None,
        }
    }

    pub fn is_blocked(&self, domain: &str) -> bool {
        if !self.enabled || self.is_paused() {
            return false;
        }
        let domain = normalize(domain);
        // Allow lookups only after a hit: most queries are not blocked. An
        // allowlist source is someone else's list, so it can't undo a manual block.
        let blocked = self.manual.find_normalized(&domain).is_some()
            || (self.domains.find(&domain).is_some() && self.allow_domains.find(&domain).is_none());
        blocked && self.allowlist.find_normalized(&domain).is_none()
    }

    pub fn check(&self, domain: &str) -> BlockCheckResult {
        if !self.enabled || self.is_paused() {
            return BlockCheckResult::disabled();
        }

        let domain = normalize(domain);

        if let Some(matched) = self.allowlist.find_normalized(&domain) {
            return BlockCheckResult::allowed(matched, match_reason(matched, &domain, "allowlist"));
        }

        if let Some(matched) = self.manual.find_normalized(&domain) {
            return BlockCheckResult::blocked(matched, "manually blocked");
        }

        if let Some(matched) = self.allow_domains.find(&domain) {
            let reason = match_reason(matched, &domain, "allowlist source");
            return BlockCheckResult::allowed(matched, reason);
        }

        if let Some(matched) = self.domains.find(&domain) {
            return BlockCheckResult::blocked(matched, match_reason(matched, &domain, "blocklist"));
        }

        BlockCheckResult::not_blocked()
    }

    /// Atomically swap in a new domain set. Build the set outside the lock,
    /// then call this to swap — keeps lock hold time sub-microsecond.
    pub fn swap_domains(&mut self, domains: DomainSet) {
        self.domains = domains;
        self.last_refresh = Some(Instant::now());
    }

    pub fn swap_allow_domains(&mut self, domains: DomainSet) {
        self.allow_domains = domains;
    }

    pub fn allow_domains_loaded(&self) -> usize {
        self.allow_domains.len()
    }

    /// Seed the configured sources before the first fetch, so an empty source
    /// list means "none configured" rather than "none has loaded yet".
    pub fn set_sources(&mut self, urls: &[String]) {
        self.seed_sources(SourceKind::Block, urls);
    }

    pub fn set_allow_sources(&mut self, urls: &[String]) {
        self.seed_sources(SourceKind::Allow, urls);
    }

    fn seed_sources(&mut self, kind: SourceKind, urls: &[String]) {
        self.sources.retain(|s| s.kind != kind);
        self.sources
            .extend(dedup_sources(urls).into_iter().map(|url| SourceState {
                url,
                kind,
                outcome: SourceOutcome::Pending,
                last_ok_unix: None,
            }));
    }

    /// Recorded whether or not the domains were swapped in, because a refresh
    /// that keeps the live list still has to say why it kept it. A URL listed
    /// as both kinds is one fetch, so both states take its outcome.
    pub fn record_outcomes(&mut self, outcomes: &[(String, SourceResult)]) {
        for (url, result) in outcomes {
            for state in self.sources.iter_mut().filter(|s| &s.url == url) {
                state.record(result);
            }
        }
    }

    /// Meant to be the one field a monitor reads, so it reports the switch too:
    /// list state is moot when nothing is being blocked on purpose, and a box
    /// with blocking off would otherwise report `loading` forever.
    pub fn health(&self) -> &'static str {
        if !self.enabled {
            return "off";
        }
        // Allow sources alone have nothing to unblock.
        if !self.sources.iter().any(|s| s.kind == SourceKind::Block) {
            return "unconfigured";
        }
        if self
            .sources
            .iter()
            .any(|s| s.outcome == SourceOutcome::Pending)
        {
            return "loading";
        }
        if self
            .sources
            .iter()
            .any(|s| matches!(s.outcome, SourceOutcome::Failed(_)))
        {
            // Domains present means something is still being blocked, from the
            // sources that did load, a list a failed refresh left alone, or the
            // manual list, which enforces independently of the sources.
            return if self.domains.is_empty() && self.manual.is_empty() {
                "failed"
            } else {
                "degraded"
            };
        }
        // A cached copy still blocks, so this ranks below a source contributing
        // nothing at all. Age is reported, never a reason to refuse the copy.
        if self
            .sources
            .iter()
            .any(|s| matches!(s.outcome, SourceOutcome::Stale(_)))
        {
            return "stale";
        }
        "ok"
    }

    pub fn domains_loaded(&self) -> usize {
        self.domains.len()
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn pause(&mut self, seconds: u64) -> crate::Result<()> {
        let until = Instant::now()
            .checked_add(Duration::from_secs(seconds))
            .ok_or(format!("pause of {seconds} s is too long"))?;
        self.paused_until = Some(until);
        Ok(())
    }

    pub fn unpause(&mut self) {
        self.paused_until = None;
    }

    pub fn is_paused(&self) -> bool {
        self.paused_until
            .map(|until| Instant::now() < until)
            .unwrap_or(false)
    }

    /// Persists across restarts (no-op for domains the config already covers).
    pub fn add_to_allowlist(&mut self, domain: &str) {
        self.allowlist.insert(domain);
    }

    /// False for config-declared entries — those are file-owned.
    pub fn remove_from_allowlist(&mut self, domain: &str) -> bool {
        self.allowlist.remove(domain)
    }

    pub fn allowlist(&self) -> Vec<String> {
        self.allowlist.entries()
    }

    /// Persists across restarts; survives blocklist refresh (separate from
    /// `domains`, which `swap_domains` replaces wholesale).
    pub fn add_to_blocklist(&mut self, domain: &str) {
        self.manual.insert(domain);
    }

    pub fn remove_from_blocklist(&mut self, domain: &str) -> bool {
        self.manual.remove(domain)
    }

    pub fn manual_blocklist(&self) -> Vec<String> {
        self.manual.entries()
    }

    pub fn heap_bytes(&self) -> usize {
        self.domains.heap_bytes()
            + self.allow_domains.heap_bytes()
            + self.allowlist.heap_bytes()
            + self.manual.heap_bytes()
    }

    pub fn stats(&self) -> BlocklistStats {
        BlocklistStats {
            enabled: self.is_enabled(),
            paused: self.is_paused(),
            domains_loaded: self.domains.len(),
            allowlist_size: self.allowlist.len(),
            health: self.health(),
            list_sources: self
                .sources
                .iter()
                .map(|s| SourceStatus {
                    url: s.url.clone(),
                    kind: match s.kind {
                        SourceKind::Block => "block",
                        SourceKind::Allow => "allow",
                    },
                    status: match s.outcome {
                        SourceOutcome::Pending => "pending",
                        SourceOutcome::Ok => "ok",
                        SourceOutcome::Stale(_) => "stale",
                        SourceOutcome::Failed(_) => "failed",
                    },
                    error: match &s.outcome {
                        SourceOutcome::Failed(e) | SourceOutcome::Stale(e) => Some(e.clone()),
                        _ => None,
                    },
                    last_ok_secs_ago: s
                        .last_ok_unix
                        .map(|t| crate::blocklist_cache::now_unix().saturating_sub(t)),
                })
                .collect(),
            last_refresh_secs_ago: self.last_refresh.map(|t| t.elapsed().as_secs()),
        }
    }
}

fn match_reason(matched: &str, domain: &str, list: &str) -> String {
    let how = if matched == domain {
        "exact match"
    } else if matched.contains('*') {
        "pattern"
    } else {
        "parent domain"
    };
    format!("{how} in {list}")
}

/// First occurrence of each URL wins, order preserved. Fetching the same list
/// twice is pure waste.
pub fn dedup_sources(lists: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    lists
        .iter()
        .filter(|url| seen.insert((*url).clone()))
        .cloned()
        .collect()
}

#[derive(Default)]
pub struct ParsedList {
    pub(crate) names: Names,
    entry_lines: usize,
    parsed_lines: usize,
}

/// Parse a blocklist text file into a set of domains.
pub fn parse_blocklist(text: &str) -> DomainSet {
    DomainSet::new(vec![parse_blocklist_counted(text, SourceKind::Block).names])
}

pub(crate) fn parse_blocklist_counted(text: &str, kind: SourceKind) -> ParsedList {
    let mut list = ParsedList::default();
    parse_into(&mut list, text, kind);
    list
}

/// One walk that also counts how many entry lines yielded a domain, so
/// `source_defect` never re-derives that from a second pass with a filter that
/// could drift. Lines are judged for validity, not novelty: a dual-stack hosts
/// file names every domain on both a `0.0.0.0` and a `::` line, and both count.
fn parse_into(list: &mut ParsedList, text: &str, kind: SourceKind) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        list.entry_lines += 1;

        if line.starts_with("0.0.0.0") || line.starts_with("127.0.0.1") || line.starts_with("::") {
            // BSD hosts(5): an IP followed by N aliases; '#' starts an inline comment.
            let payload = line.split('#').next().unwrap_or(line);
            let mut any = false;
            for alias in payload.split_whitespace().skip(1) {
                any |= push_if_valid(&mut list.names, alias);
            }
            list.parsed_lines += usize::from(any);
            continue;
        }

        if line.contains(' ') || line.contains('\t') {
            continue;
        }

        // Plain domain or adblock filter syntax. An `@@` exception unblocks, so a
        // block list drops it and an allow list keeps it like any other entry.
        let rule = match line.strip_prefix("@@") {
            Some(_) if kind == SourceKind::Block => {
                list.parsed_lines += 1;
                continue;
            }
            Some(rule) => rule,
            None => line,
        };
        let d = rule.trim_start_matches("||");
        let d = d.split('$').next().unwrap_or(d); // strip adblock $options
        list.parsed_lines += usize::from(push_if_valid(
            &mut list.names,
            d.trim_end_matches(['^', '|']),
        ));
    }
}

/// Share of entry lines that must parse as domains for a body to be a list at
/// all. Every format Numa parses — hosts lines, bare domains, adblock syntax —
/// yields a domain from essentially every entry line, so anything under half is
/// something else wearing a 200.
const MIN_PARSED_PERCENT: usize = 50;

/// Why this source is not a usable blocklist, or `None` if it is one.
///
/// Judges shape, never size: a twelve-domain personal list parses all of its
/// entry lines and stays valid, while an error page parses almost none. An
/// empty local file is a deliberate "block nothing"; an empty remote body is a
/// broken upstream, never an instruction.
pub(crate) fn source_defect(source: &str, parsed: &ParsedList) -> Option<String> {
    if parsed.entry_lines == 0 {
        return local_path(source)
            .is_none()
            .then(|| "response body has no entries".to_string());
    }
    if parsed.parsed_lines * 100 < parsed.entry_lines * MIN_PARSED_PERCENT {
        return Some(format!(
            "only {} of {} entry lines parsed as domains",
            parsed.parsed_lines, parsed.entry_lines
        ));
    }
    None
}

pub(crate) fn normalize(domain: &str) -> String {
    domain.to_lowercase().trim_end_matches('.').to_string()
}

/// Exact-or-parent suffix match: `example.com` matches `nas.example.com` but
/// never `evilexample.com`. `domain` must already be normalized. Shared by the
/// blocklist and rebind allowlist.
pub(crate) fn find_in_set<'a>(domain: &'a str, set: &HashSet<String>) -> Option<&'a str> {
    // Most of these sets are empty; don't walk the labels for nothing.
    if set.is_empty() {
        return None;
    }
    name_and_parents(domain).find(|d| set.contains(*d))
}

fn name_and_parents(domain: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(domain), |d| Some(d.split_once('.')?.1))
}

/// The parts of a name that a `*` next to them can't extend.
fn words(name: &str) -> impl Iterator<Item = &str> {
    name.split(|c: char| !c.is_ascii_alphanumeric() && c != '*')
        .filter(|word| word.len() > 1 && !word.contains('*'))
}

fn glob_matches(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().and_then(|first| name.strip_prefix(first));
    first
        .and_then(|rest| rest.strip_suffix(parts.next_back()?))
        .and_then(|rest| parts.try_fold(rest, |rest, part| Some(rest.split_once(part)?.1)))
        .is_some()
}

pub(crate) fn set_heap_bytes(set: &HashSet<String>) -> usize {
    let per_slot_overhead = std::mem::size_of::<u64>() + std::mem::size_of::<String>() + 1;
    set.capacity() * per_slot_overhead + set.iter().map(|d| d.capacity()).sum::<usize>()
}

fn push_if_valid(names: &mut Names, raw: &str) -> bool {
    let mut d = normalize(raw);
    while d.contains("**") {
        d = d.replace("**", "*");
    }
    let d = d.trim_start_matches("*.");
    let valid = d.contains('.') && d != "localhost.localdomain" && d.len() < 254;
    if valid {
        names.push(d);
    }
    valid
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with(domains: &[&str], allowlist: &[&str]) -> BlocklistStore {
        let mut store = BlocklistStore::new(
            PersistedDomainList::unpersisted(),
            PersistedDomainList::unpersisted(),
        );
        store.swap_domains(parse_blocklist(&domains.join("\n")));
        for d in allowlist {
            store.add_to_allowlist(d);
        }
        store
    }

    #[test]
    fn exact_block() {
        let store = store_with(&["ads.example.com"], &[]);
        assert!(store.is_blocked("ads.example.com"));
        assert!(!store.is_blocked("example.com"));
    }

    #[test]
    fn parent_block_covers_subdomain() {
        let store = store_with(&["tracker.com"], &[]);
        assert!(store.is_blocked("tracker.com"));
        assert!(store.is_blocked("www.tracker.com"));
        assert!(store.is_blocked("deep.sub.tracker.com"));
    }

    #[test]
    fn exact_allowlist_unblocks() {
        let store = store_with(&["ads.example.com"], &["ads.example.com"]);
        assert!(!store.is_blocked("ads.example.com"));
    }

    #[test]
    fn parent_allowlist_unblocks_subdomain() {
        let store = store_with(&["example.com", "www.example.com"], &["example.com"]);
        assert!(!store.is_blocked("example.com"));
        assert!(!store.is_blocked("www.example.com"));
        assert!(!store.is_blocked("sub.deep.example.com"));
    }

    #[test]
    fn allowlist_does_not_unblock_sibling() {
        let store = store_with(
            &["www.example.com", "ads.example.com"],
            &["www.example.com"],
        );
        assert!(!store.is_blocked("www.example.com"));
        assert!(store.is_blocked("ads.example.com"));
    }

    #[test]
    fn check_reports_parent_allowlist() {
        let store = store_with(
            &["goatcounter.com", "www.goatcounter.com"],
            &["goatcounter.com"],
        );
        let result = store.check("www.goatcounter.com");
        assert!(!result.blocked);
        assert_eq!(result.matched_rule.as_deref(), Some("goatcounter.com"));
    }

    #[test]
    fn config_allowlist_entry_not_runtime_removable() {
        let mut allow = PersistedDomainList::unpersisted();
        allow.insert_from_config("safe.example.com");
        let mut store = BlocklistStore::new(allow, PersistedDomainList::unpersisted());
        store.swap_domains(parse_blocklist("safe.example.com\nads.example.com"));
        assert!(!store.remove_from_allowlist("safe.example.com"));
        assert!(!store.is_blocked("safe.example.com"));
        // Runtime entries stay removable.
        store.add_to_allowlist("ads.example.com");
        assert!(!store.is_blocked("ads.example.com"));
        assert!(store.remove_from_allowlist("ads.example.com"));
        assert!(store.is_blocked("ads.example.com"));
    }

    #[test]
    fn manual_block_survives_refresh_and_respects_allowlist() {
        let mut store = store_with(&[], &["safe.example.com"]);
        store.add_to_blocklist("bad.example.com");
        store.add_to_blocklist("safe.example.com");
        assert!(store.is_blocked("bad.example.com"));
        assert!(store.is_blocked("sub.bad.example.com"), "suffix match");
        // Allowlist wins over a manual block, same as over list blocks.
        assert!(!store.is_blocked("safe.example.com"));
        // List refresh replaces `domains` wholesale; manual entries survive.
        store.swap_domains(DomainSet::default());
        assert!(store.is_blocked("bad.example.com"));
        assert_eq!(store.check("bad.example.com").reason, "manually blocked");
        assert!(store.remove_from_blocklist("bad.example.com"));
        assert!(!store.is_blocked("bad.example.com"));
    }

    #[test]
    fn disabled_or_paused_never_blocks() {
        let mut disabled = store_with(&["ads.example.com"], &[]);
        disabled.set_enabled(false);
        let mut paused = store_with(&["ads.example.com"], &[]);
        paused.pause(60).unwrap();
        for store in [disabled, paused] {
            assert!(!store.is_blocked("ads.example.com"));
            assert!(!store.check("ads.example.com").blocked);
        }
    }

    #[test]
    fn trailing_dot_normalized() {
        let store = store_with(&["ads.example.com"], &["safe.example.com"]);
        assert!(store.is_blocked("ads.example.com."));
        assert!(!store.is_blocked("safe.example.com."));
        let result = store.check("ads.example.com.");
        assert!(result.blocked);
    }

    #[test]
    fn case_insensitive() {
        let store = store_with(&["ads.example.com"], &["safe.example.com"]);
        assert!(store.is_blocked("ADS.Example.COM"));
        assert!(!store.is_blocked("Safe.Example.COM"));
    }

    #[test]
    fn domain_in_neither_list() {
        let store = store_with(&["ads.example.com"], &[]);
        let result = store.check("clean.example.org");
        assert!(!result.blocked);
        assert_eq!(result.reason, "not in blocklist");
        assert!(result.matched_rule.is_none());
    }

    #[test]
    fn a_name_listed_twice_is_kept_once() {
        let hosts: String = (0..1_000)
            .map(|i| format!("0.0.0.0 d{i}.com\n:: d{i}.com\n"))
            .collect();
        let lists = [hosts.as_str(), "d7.com\nads*.com", "ads*.com\ncdn*.com"];
        let names = lists.map(|text| parse_blocklist_counted(text, SourceKind::Block).names);
        let domains = DomainSet::new(names.into());
        assert_eq!(domains.len(), 1_002);
        assert_eq!(domains.hashes.capacity(), 1_002);
        assert!(domains.index.len() > 1_002 / 16);
        assert_eq!(domains.patterns.len(), 2);
        assert!((0..1_000).all(|i| domains.find(&format!("d{i}.com")).is_some()));
        assert!((1_000..2_000).all(|i| domains.find(&format!("d{i}.com")).is_none()));
        assert!(domains.find("cdn1.com").is_some());
    }

    #[test]
    fn a_single_list_is_not_copied() {
        let mut names = parse_blocklist_counted("a.com\nb.com", SourceKind::Block).names;
        names.hashes.shrink_to_fit();
        let buffer = names.hashes.as_ptr();
        assert_eq!(DomainSet::new(vec![names]).hashes.as_ptr(), buffer);
    }

    #[test]
    fn parses_multi_alias_hosts_line() {
        let domains = parse_blocklist("0.0.0.0 a.com b.com c.com\n");
        assert_eq!(domains.len(), 3);
        assert!(domains.find("a.com").is_some());
        assert!(domains.find("b.com").is_some());
        assert!(domains.find("c.com").is_some());
    }

    #[test]
    fn parses_hosts_inline_comment() {
        let domains = parse_blocklist("0.0.0.0 a.com b.com  # trailing note\n");
        assert_eq!(domains.len(), 2);
        assert!(domains.find("a.com").is_some());
        assert!(domains.find("b.com").is_some());
    }

    #[test]
    fn excludes_localhost_aliases_in_hosts_line() {
        let domains = parse_blocklist("127.0.0.1 localhost localhost.localdomain my.local.dev\n");
        assert_eq!(domains.len(), 1);
        assert!(domains.find("my.local.dev").is_some());
    }

    #[test]
    fn local_path_recognises_file_url() {
        assert_eq!(
            local_path("file:///etc/numa/local.txt"),
            Some(std::path::PathBuf::from("/etc/numa/local.txt"))
        );
    }

    #[test]
    fn local_path_recognises_bare_absolute_unix() {
        #[cfg(unix)]
        assert_eq!(
            local_path("/etc/numa/local.txt"),
            Some(std::path::PathBuf::from("/etc/numa/local.txt"))
        );
    }

    #[test]
    fn local_path_ignores_http_url() {
        assert!(local_path("https://example.com/list.txt").is_none());
        assert!(local_path("http://example.com/list.txt").is_none());
    }

    fn defect(source: &str, text: &str) -> Option<String> {
        source_defect(source, &parse_blocklist_counted(text, SourceKind::Block))
    }

    /// A soft-error page small enough to yield one domain-shaped token still
    /// must not replace a working list — the count is not the test, the share
    /// of entry lines that parsed is.
    #[test]
    fn small_error_page_with_one_domain_shaped_line_is_rejected() {
        let body = "<html>\n<head><title>404 Not Found</title></head>\n<body>\n<center><h1>404 Not Found</h1></center>\n<hr><center>nginx/1.18.0</center>\n</body>\n</html>\n";
        assert!(
            !parse_blocklist(body).is_empty(),
            "precondition: parses > 0"
        );
        assert!(defect("https://cdn.example/list.txt", body).is_some());
    }

    /// Size is never the test — a tiny personal list must survive validation
    /// that an error page fails.
    #[test]
    fn tiny_custom_list_is_accepted() {
        assert!(defect("https://cdn.example/list.txt", "# mine\nads.example.com\n").is_none());
    }

    #[test]
    fn real_list_shapes_are_accepted() {
        assert!(defect("https://cdn.example/l.txt", "a.com\nb.com\nc.com\n").is_none());
        assert!(defect(
            "https://cdn.example/l.txt",
            "0.0.0.0 a.com\n0.0.0.0 b.com\n"
        )
        .is_none());
        assert!(defect("https://cdn.example/l.txt", "||a.com^\n||b.com^\n").is_none());
    }

    /// A dual-stack hosts file carries every domain on two entry lines
    /// (`0.0.0.0 d` and `:: d`) plus localhost boilerplate, so unique domains
    /// land under half the entry count. v0.22.0 loaded these; the parse-ratio
    /// gate must not read one as an error page.
    #[test]
    fn dual_stack_hosts_list_is_not_a_defect() {
        let body = "# StevenBlack-style header\n\
            127.0.0.1 localhost\n\
            ::1 localhost\n\
            255.255.255.255 broadcasthost\n\
            0.0.0.0 ads.example\n\
            :: ads.example\n\
            0.0.0.0 tracker.example\n\
            :: tracker.example\n\
            0.0.0.0 metrics.example\n\
            :: metrics.example\n";
        let domains = parse_blocklist(body);
        assert_eq!(domains.len(), 3, "precondition: aliases parse");
        assert_eq!(defect("https://cdn.example/hosts", body), None);
    }

    /// All remote lists down while the user holds manual blocks: `is_blocked`
    /// still consults the manual list, so "failed" (rendered as `all lists
    /// failed · not blocking`) contradicts what the resolver actually does.
    #[test]
    fn manual_blocks_keep_health_out_of_failed() {
        let mut store = empty_store();
        let a = "https://a.example/l.txt";
        store.set_sources(&[a.to_string()]);
        store.record_outcomes(&[(a.to_string(), SourceResult::Failed("HTTP 403".to_string()))]);
        store.add_to_blocklist("ads.example.com");
        assert!(store.is_blocked("ads.example.com"));
        assert_eq!(store.health(), "degraded", "still blocking manual domains");
    }

    /// Emptying your own list file is an instruction to block nothing; an empty
    /// remote body is a broken upstream.
    #[test]
    fn empty_local_file_is_valid_but_empty_remote_body_is_not() {
        // temp_dir() rather than a literal: `/etc/...` has no drive prefix, so
        // Path::is_absolute is false for it on Windows.
        let local = std::env::temp_dir().join("numa-local.txt");
        assert!(defect(&local.display().to_string(), "# all clear\n").is_none());
        assert!(defect("https://cdn.example/list.txt", "").is_some());
    }

    #[test]
    fn heap_bytes_grows_with_domains() {
        let mut store = BlocklistStore::new(
            PersistedDomainList::unpersisted(),
            PersistedDomainList::unpersisted(),
        );
        let empty = store.heap_bytes();
        store.swap_domains(parse_blocklist("example.com\nexample.org\ntest.net"));
        assert!(store.heap_bytes() > empty);
    }

    #[test]
    fn only_a_pattern_takes_memory_for_its_text() {
        let heap_bytes = |name| {
            let mut store = empty_store();
            store.swap_domains(parse_blocklist(name));
            store.heap_bytes()
        };
        assert_eq!(heap_bytes("a.com"), heap_bytes("much-longer.example.com"));
        let kept_as_text = heap_bytes("a*.com") - heap_bytes("a.com");
        assert_eq!(
            kept_as_text,
            "a*.com".len() + std::mem::size_of::<(u64, String)>()
        );
    }

    fn empty_store() -> BlocklistStore {
        BlocklistStore::new(
            PersistedDomainList::unpersisted(),
            PersistedDomainList::unpersisted(),
        )
    }

    #[test]
    fn allow_source_unblocks_child_of_blocked_parent() {
        let mut store = store_with(&["example.com"], &[]);
        store.swap_allow_domains(parse_blocklist("go.example.com"));
        assert!(!store.is_blocked("www.go.example.com"));
        assert!(store.is_blocked("ads.example.com"));
        let check = store.check("www.go.example.com");
        assert!(!check.blocked);
        assert_eq!(check.reason, "parent domain in allowlist source");
    }

    #[test]
    fn star_in_a_list_entry_matches_any_characters() {
        let list = "||t*.example.com^\n||*cdn.example.com^\n||go.example.*^|\n||x*-*.example.com^\n||cdn*.example*^\n";
        let mut blocking = empty_store();
        blocking.swap_domains(parse_blocklist(list));
        let mut allowing = store_with(&["example.com", "example.org"], &[]);
        allowing.swap_allow_domains(parse_blocklist(list));
        for (domain, listed) in [
            ("ti.example.com", true),
            ("www.ts.example.com", true),
            ("cdn.example.com", true),
            ("img-cdn.example.com", true),
            ("go.example.org", true),
            ("x1-2.example.com", true),
            ("cdn2.example.org", true),
            ("x1.example.com", false),
            ("ads.example.com", false),
            ("example.com", false),
        ] {
            assert_eq!(blocking.is_blocked(domain), listed, "{domain}");
            assert_eq!(blocking.check(domain).blocked, listed, "{domain}");
            assert_eq!(allowing.is_blocked(domain), !listed, "{domain}");
            assert_eq!(allowing.check(domain).blocked, !listed, "{domain}");
        }
        let check = blocking.check("ti.example.com");
        assert_eq!(check.matched_rule.as_deref(), Some("t*.example.com"));
        assert_eq!(check.reason, "pattern in blocklist");
    }

    #[test]
    fn a_pattern_is_filed_under_the_top_level_domain_only_as_a_last_resort() {
        let filed_under = |pattern, word| {
            let list = parse_blocklist(pattern);
            list.patterns[0].0 == hash_name(word)
        };
        assert!(filed_under("ads*.fc2.com", "fc2"));
        assert!(filed_under("ads*.com", "com"));
    }

    #[test]
    fn a_star_label_in_front_means_the_same_in_every_format() {
        for entry in ["*.com", "*.*", "**.com", "**.*", "*.**.com"] {
            let list = format!("{entry}\n||{entry}^\n0.0.0.0 {entry}");
            assert!(parse_blocklist(&list).is_empty(), "{entry}");
        }
        for entry in [
            "*.example.com",
            "||**.example.com^",
            "0.0.0.0 *.example.com",
        ] {
            let list = parse_blocklist(entry);
            assert_eq!(list.find("a.example.com"), Some("example.com"), "{entry}");
        }
    }

    #[test]
    fn an_entry_longer_than_any_name_is_dropped() {
        assert!(parse_blocklist(&format!("||{}.com^", "a*".repeat(125))).is_empty());
    }

    #[test]
    fn manual_block_beats_allow_source() {
        let mut store = empty_store();
        store.add_to_blocklist("tracker.example.com");
        store.swap_allow_domains(parse_blocklist("example.com"));
        assert!(
            store.is_blocked("tracker.example.com"),
            "a list someone else keeps must not undo a local block"
        );
        assert_eq!(
            store.check("tracker.example.com").reason,
            "manually blocked"
        );
    }

    #[test]
    fn only_allow_lists_keep_adblock_exceptions() {
        let text = "@@||go.example.com^\n||ads.example.com^\n";
        let blocks = parse_blocklist_counted(text, SourceKind::Block);
        assert_eq!(blocks.names.hashes, [hash_name("ads.example.com")]);
        assert_eq!(blocks.parsed_lines, 2, "a dropped exception still parsed");
        let allows = parse_blocklist_counted(text, SourceKind::Allow);
        assert_eq!(
            allows.names.hashes,
            ["go.example.com", "ads.example.com"].map(hash_name)
        );
    }

    #[test]
    fn sources_of_each_kind_are_seeded_and_reported_apart() {
        let mut store = empty_store();
        store.set_allow_sources(&["https://b.example/allow.txt".to_string()]);
        assert_eq!(
            store.health(),
            "unconfigured",
            "allow sources alone block nothing"
        );
        store.set_sources(&["https://a.example/l.txt".to_string()]);
        let kinds: Vec<&str> = store.stats().list_sources.iter().map(|s| s.kind).collect();
        assert_eq!(kinds, ["allow", "block"]);
    }

    /// The dashboard's "refreshed" is the block set's age, so a refresh that
    /// kept a dead block side must not read as fresh.
    #[test]
    fn allow_swap_alone_is_not_a_refresh() {
        let mut store = empty_store();
        store.swap_allow_domains(parse_blocklist("go.example.com"));
        assert_eq!(store.stats().last_refresh_secs_ago, None);
    }

    #[test]
    fn health_walks_from_unconfigured_to_failed() {
        let mut store = empty_store();
        assert_eq!(store.health(), "unconfigured");

        let (a, b) = ("https://a.example/l.txt", "https://b.example/l.txt");
        store.set_sources(&[a.to_string(), b.to_string()]);
        assert_eq!(store.health(), "loading", "configured but not yet fetched");
        assert_eq!(
            store.stats().list_sources[0].status,
            "pending",
            "not yet fetched is not the same as failed"
        );

        store.record_outcomes(&[
            (a.to_string(), SourceResult::Loaded),
            (b.to_string(), SourceResult::Loaded),
        ]);
        assert_eq!(
            store.health(),
            "ok",
            "sources that loaded and parsed to nothing are an emptied list"
        );

        store.swap_domains(parse_blocklist("ads.example.com"));
        store.record_outcomes(&[(b.to_string(), SourceResult::Failed("HTTP 404".to_string()))]);
        assert_eq!(
            store.health(),
            "degraded",
            "one source down, still blocking"
        );

        store.swap_domains(DomainSet::default());
        assert_eq!(store.health(), "failed", "nothing left to block with");
    }

    /// `record_outcomes` matches by URL, so a repeated entry used to strand a
    /// second state in Pending and pin health at "loading" forever.
    #[test]
    fn a_duplicate_source_does_not_pin_health_at_loading() {
        let mut store = empty_store();
        let a = "https://a.example/l.txt";
        store.set_sources(&[a.to_string(), a.to_string()]);
        assert_eq!(store.stats().list_sources.len(), 1, "deduplicated");

        store.record_outcomes(&[(a.to_string(), SourceResult::Loaded)]);
        assert_eq!(store.health(), "ok");
    }

    /// Blocking switched off must not report the same as a box with no lists.
    #[test]
    fn a_disabled_store_keeps_its_sources() {
        let mut store = empty_store();
        store.set_sources(&["https://a.example/l.txt".to_string()]);
        store.set_enabled(false);

        assert_eq!(store.health(), "off");
        let sources = store.stats().list_sources;
        assert_eq!(sources.len(), 1, "still configured, just not running");
        assert_eq!(sources[0].status, "pending");
    }

    /// The #336 shape: a source that failed has to keep its identity, or the
    /// dashboard cannot tell it apart from a source nobody configured.
    #[test]
    fn a_failed_source_keeps_its_url_and_reason() {
        let mut store = empty_store();
        let (a, b) = ("https://a.example/l.txt", "https://b.example/l.txt");
        store.set_sources(&[a.to_string(), b.to_string()]);
        store.record_outcomes(&[
            (a.to_string(), SourceResult::Loaded),
            (b.to_string(), SourceResult::Failed("HTTP 404".to_string())),
        ]);

        let stats = store.stats();
        assert_eq!(stats.list_sources.len(), 2);
        let good = stats.list_sources.iter().find(|s| s.url == a).unwrap();
        assert_eq!(good.status, "ok");
        assert!(good.error.is_none());
        assert!(good.last_ok_secs_ago.is_some());
        let bad = stats.list_sources.iter().find(|s| s.url == b).unwrap();
        assert_eq!(bad.status, "failed");
        assert_eq!(bad.error.as_deref(), Some("HTTP 404"));
        assert!(bad.last_ok_secs_ago.is_none(), "it never loaded");
    }

    /// Serving a cached copy is not a failure — it is still blocking, and the
    /// cache is never refused for being old.
    #[test]
    fn a_cached_copy_reports_stale_and_still_counts_as_blocking() {
        let mut store = empty_store();
        let a = "https://a.example/l.txt";
        store.set_sources(&[a.to_string()]);
        store.swap_domains(parse_blocklist("ads.example.com"));
        store.record_outcomes(&[(
            a.to_string(),
            SourceResult::Cached {
                error: "HTTP 404".to_string(),
                fetched_unix: crate::blocklist_cache::now_unix() - 3 * 86400,
            },
        )]);

        assert_eq!(store.health(), "stale");
        let s = &store.stats().list_sources[0];
        assert_eq!(s.status, "stale", "a served cache is still blocking");
        assert_eq!(s.error.as_deref(), Some("HTTP 404"), "why it went stale");
        assert!(s.last_ok_secs_ago.unwrap() >= 3 * 86400, "age survives");
    }

    /// A source contributing nothing is worse news than an old copy.
    #[test]
    fn a_dead_source_outranks_a_stale_one() {
        let mut store = empty_store();
        let (a, b) = ("https://a.example/l.txt", "https://b.example/l.txt");
        store.set_sources(&[a.to_string(), b.to_string()]);
        store.swap_domains(parse_blocklist("ads.example.com"));
        store.record_outcomes(&[
            (
                a.to_string(),
                SourceResult::Cached {
                    error: "timeout".to_string(),
                    fetched_unix: crate::blocklist_cache::now_unix(),
                },
            ),
            (b.to_string(), SourceResult::Failed("HTTP 404".to_string())),
        ]);
        assert_eq!(store.health(), "degraded");
    }

    /// A source that recovers must stop reporting the old error.
    #[test]
    fn a_recovered_source_clears_its_error() {
        let mut store = empty_store();
        let a = "https://a.example/l.txt";
        store.set_sources(&[a.to_string()]);
        store.record_outcomes(&[(a.to_string(), SourceResult::Failed("timeout".to_string()))]);
        store.record_outcomes(&[(a.to_string(), SourceResult::Loaded)]);

        let stats = store.stats();
        assert_eq!(stats.list_sources[0].status, "ok");
        assert!(stats.list_sources[0].error.is_none());
        assert_eq!(store.health(), "ok");
    }
}

/// The largest public list found in December 2026 is 26 MB.
const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;

/// Covers the parsing too, which takes a slow core about 15 s per million domains.
const LIST_TIMEOUT: Duration = Duration::from_secs(300);

const RETRY_DELAYS_SECS: &[u64] = &[2, 10, 30];

/// One parse of a source for each kind it is listed as, or why it has none.
pub(crate) type Fetched = Result<Vec<(SourceKind, ParsedList)>, String>;

/// Parses each source while it arrives, because its text is many times larger
/// than the domains on it.
pub(crate) async fn download_blocklists(
    block: &[String],
    allow: &[String],
    cache: &BlocklistCache,
    resolver: Option<std::sync::Arc<crate::ctx::PipelineResolver>>,
) -> Vec<(String, Fetched)> {
    let mut builder = crate::forward::numa_tls_builder()
        .read_timeout(Duration::from_secs(30))
        .timeout(LIST_TIMEOUT)
        .gzip(true);
    if let Some(r) = resolver {
        builder = builder.dns_resolver(r);
    }
    let client = builder.build().unwrap_or_default();

    let sources = dedup_sources(&[block, allow].concat());
    let fetches = sources.iter().map(|source| {
        let client = &client;
        async move {
            let kinds: Vec<_> = [(SourceKind::Block, block), (SourceKind::Allow, allow)]
                .into_iter()
                .filter_map(|(kind, listed)| listed.contains(source).then_some(kind))
                .collect();
            let fetched = match local_path(source) {
                Some(path) => read_local(source, &path, &kinds).await,
                None => fetch_with_retry(client, source, &kinds, cache, RETRY_DELAYS_SECS).await,
            };
            (source.clone(), fetched)
        }
    });
    futures::future::join_all(fetches).await
}

async fn read_list(
    source: &str,
    text: impl AsyncBufRead,
    kinds: &[SourceKind],
    mut copy: Option<std::io::Result<AtomicFile>>,
) -> std::io::Result<Fetched> {
    let mut text = std::pin::pin!(text);
    let mut parses: Vec<_> = kinds.iter().map(|k| (*k, ParsedList::default())).collect();
    let mut line = Vec::new();
    while text.read_until(b'\n', &mut line).await? > 0 {
        let entry = String::from_utf8_lossy(&line);
        for (kind, list) in &mut parses {
            parse_into(list, &entry, *kind);
        }
        if let Some(Ok(open)) = &mut copy {
            if let Err(e) = open.file.write_all(entry.as_bytes()) {
                copy = Some(Err(e));
            }
        }
        line.clear();
    }
    for (_, parsed) in &parses {
        if let Some(why) = source_defect(source, parsed) {
            error!("list source failed: {source} — {why}");
            return Ok(Err("not a domain list".to_string()));
        }
        info!("list: {} entries from {source}", parsed.names.hashes.len());
    }
    if let Some(Err(e)) = copy.map(|copy| copy.and_then(AtomicFile::commit)) {
        warn!("no copy of {source}: {e}");
    }
    Ok(Ok(parses))
}

async fn read_local(source: &str, path: &std::path::Path, kinds: &[SourceKind]) -> Fetched {
    let read = match std::fs::File::open(path) {
        Ok(file) => {
            let text = AllowStdIo::new(std::io::BufReader::new(file));
            read_list(source, text, kinds, None).await
        }
        Err(e) => Err(e),
    };
    read.unwrap_or_else(|e| {
        warn!("list {source} unreadable: {e} — skipping");
        Err("unreadable".to_string())
    })
}

/// The rule `lists` uses, shared with `allowlist`, which holds domains too.
pub(crate) fn is_list_source(entry: &str) -> bool {
    crate::blocklist_cache::is_remote(entry) || local_path(entry).is_some()
}

fn local_path(source: &str) -> Option<std::path::PathBuf> {
    if let Some(rest) = source.strip_prefix("file://") {
        return Some(std::path::PathBuf::from(rest));
    }
    if std::path::Path::new(source).is_absolute() {
        return Some(std::path::PathBuf::from(source));
    }
    None
}

async fn fetch_with_retry(
    client: &reqwest::Client,
    url: &str,
    kinds: &[SourceKind],
    cache: &BlocklistCache,
    delays: &[u64],
) -> Fetched {
    let total = delays.len() + 1;
    let mut last = "fetch failed".to_string();
    for attempt in 1..=total {
        match fetch_once(client, url, kinds, cache).await {
            Ok(fetched) => return fetched,
            Err(e) if attempt < total => {
                let delay = delays[attempt - 1];
                warn!(
                    "list {} attempt {}/{} failed: {} — retrying in {}s",
                    url, attempt, total, e.detail, delay
                );
                last = e.short;
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
            Err(e) => {
                warn!(
                    "list {} attempt {}/{} failed: {} — giving up",
                    url, attempt, total, e.detail
                );
                last = e.short;
            }
        }
    }
    Err(last)
}

/// `short` is for the dashboard and must stay a terse token; `detail` is the
/// full chain the logs already carried.
struct FetchError {
    short: String,
    detail: String,
}

impl FetchError {
    fn new(e: reqwest::Error) -> Self {
        let short = if let Some(status) = e.status() {
            format!("HTTP {}", status.as_u16())
        } else if e.is_timeout() {
            "timeout".to_string()
        } else if e.is_connect() {
            "connection failed".to_string()
        } else {
            "fetch failed".to_string()
        };
        FetchError {
            short,
            detail: crate::format_error_chain(&e),
        }
    }
}

async fn fetch_once(
    client: &reqwest::Client,
    url: &str,
    kinds: &[SourceKind],
    cache: &BlocklistCache,
) -> Result<Fetched, FetchError> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(FetchError::new)?
        .error_for_status()
        .map_err(FetchError::new)?;
    let body = Limited::new(reqwest::Body::from(resp), MAX_LIST_BYTES);
    let text = BodyDataStream::new(body)
        .map_err(std::io::Error::other)
        .into_async_read();
    let read = read_list(url, text, kinds, Some(cache.create(url))).await;
    read.map_err(|e| match e.downcast::<reqwest::Error>() {
        Ok(e) => FetchError::new(e),
        Err(_) => FetchError {
            short: "too large".to_string(),
            detail: format!("larger than {MAX_LIST_BYTES} bytes"),
        },
    })
}

#[cfg(test)]
mod retry_tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn flaky_http_server(
        drop_first_n: usize,
        status: &'static str,
        body: &'static str,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..drop_first_n {
                if let Ok((sock, _)) = listener.accept().await {
                    drop(sock);
                }
            }
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let response = format!(
                        "HTTP/1.1 {}\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
                        status,
                        body.len(),
                        body,
                    );
                    let _ = sock.write_all(response.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        addr
    }

    fn cache_that_refuses_copies() -> BlocklistCache {
        BlocklistCache::new(std::path::Path::new("Cargo.toml"))
    }

    async fn fetch(addr: SocketAddr, delays: &[u64]) -> Result<DomainSet, String> {
        let (client, cache) = (
            crate::forward::default_client(),
            cache_that_refuses_copies(),
        );
        let (url, kinds) = (format!("http://{addr}/"), [SourceKind::Block]);
        let fetched = fetch_with_retry(&client, &url, &kinds, &cache, delays).await;
        fetched.map(|mut parses| DomainSet::new(vec![parses.remove(0).1.names]))
    }

    async fn download(source: &str) -> Result<DomainSet, String> {
        let cache = cache_that_refuses_copies();
        let mut result = download_blocklists(&[source.to_string()], &[], &cache, None).await;
        assert_eq!(result.len(), 1);
        let (listed, fetched) = result.remove(0);
        assert_eq!(listed, source);
        fetched.map(|mut parses| DomainSet::new(vec![parses.remove(0).1.names]))
    }

    fn zero_delays() -> Vec<u64> {
        vec![0; RETRY_DELAYS_SECS.len()]
    }

    #[tokio::test]
    async fn retry_succeeds_on_final_attempt() {
        let body = "ads.example.com\ntracker.example.net\n";
        let delays = zero_delays();
        let addr = flaky_http_server(delays.len(), "200 OK", body).await;
        let result = fetch(addr, &delays).await;
        assert_eq!(result.unwrap().len(), 2);
    }

    fn unique_temp_path(prefix: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("{prefix}_{nanos}.txt"))
    }

    #[tokio::test]
    async fn download_blocklists_reads_file_url() {
        let path = unique_temp_path("numa_blocklist");
        tokio::fs::write(&path, "0.0.0.0 a.com b.com\n")
            .await
            .unwrap();

        let url = format!("file://{}", path.display());
        let domains = download(&url).await.unwrap();
        let _ = tokio::fs::remove_file(&path).await;

        assert!(domains.find("a.com").is_some());
        assert!(domains.find("b.com").is_some());
    }

    #[tokio::test]
    async fn download_blocklists_reads_bare_absolute_path() {
        let path = unique_temp_path("numa_blocklist_bare");
        tokio::fs::write(&path, "ads.example.com\n").await.unwrap();

        let domains = download(&path.display().to_string()).await.unwrap();
        let _ = tokio::fs::remove_file(&path).await;

        assert!(domains.find("ads.example.com").is_some());
    }

    /// A missing file is reported as a failed source, not dropped: dropping it
    /// is what made a dead list indistinguishable from no list (#336).
    #[tokio::test]
    async fn download_blocklists_reports_missing_local_file() {
        let path = unique_temp_path("numa_blocklist_missing");
        let url = format!(
            "file:///does/not/exist/{}",
            path.file_name().unwrap().to_string_lossy()
        );
        assert_eq!(download(&url).await.unwrap_err(), "unreadable");
    }

    #[tokio::test]
    async fn a_disk_that_fails_halfway_does_not_cost_the_list() {
        let dir = unique_temp_path("numa_broken_copy");
        let mut copy = AtomicFile::create(&dir.join("list.txt")).unwrap();
        let read_only = std::fs::File::open("Cargo.toml").unwrap();
        copy.file = std::io::BufWriter::with_capacity(0, read_only);

        let text = b"a.com\nb.com\n".as_slice();
        let read = read_list("list", text, &[SourceKind::Block], Some(Ok(copy))).await;

        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(read.unwrap().unwrap()[0].1.names.hashes.len(), 2);
    }

    #[tokio::test]
    async fn retry_gives_up_when_all_attempts_fail() {
        let delays = zero_delays();
        let addr = flaky_http_server(delays.len() + 2, "200 OK", "unreachable").await;
        assert!(fetch(addr, &delays).await.is_err());
    }

    /// The issue #336 outage: jsDelivr answered 403 with a plain-text error
    /// body, which was accepted as a successful download of zero domains.
    #[tokio::test]
    async fn non_2xx_is_a_failure_not_an_empty_list() {
        let addr = flaky_http_server(
            0,
            "403 Forbidden",
            "Package size exceeded the configured limit of 150 MB.",
        )
        .await;
        assert_eq!(
            fetch(addr, &[0]).await.unwrap_err(),
            "HTTP 403",
            "403 body must not be taken as a blocklist"
        );
    }

    #[tokio::test]
    async fn a_list_that_is_too_large_or_stalls_says_so() {
        for (len, timeout_ms, short) in [
            (MAX_LIST_BYTES + 1, 10_000, "too large"),
            (1, 100, "timeout"),
        ] {
            let body = move || async move { crate::testutil::body_then_stall(len) };
            let addr = crate::testutil::serve(axum::Router::new().fallback(body)).await;
            let client = crate::forward::numa_tls_builder()
                .read_timeout(Duration::from_millis(timeout_ms))
                .build()
                .unwrap();
            let cache = cache_that_refuses_copies();
            let read = fetch_once(&client, &format!("http://{addr}/"), &[], &cache).await;
            assert_eq!(read.err().unwrap().short, short);
        }
    }

    /// CI canary. Fetches the URL actually compiled into the binary and parses
    /// it with Numa's own parser, so a discontinued format fails here rather
    /// than in the field.
    #[tokio::test]
    #[ignore = "network"]
    async fn shipped_default_blocklist_still_loads() {
        for source in &crate::config::default_blocklists() {
            let domains = download(source)
                .await
                .unwrap_or_else(|e| panic!("default blocklist {source} failed: {e}"));
            assert!(
                domains.len() > 100_000,
                "default blocklist {source} parsed only {} domains",
                domains.len()
            );
        }
    }
}
