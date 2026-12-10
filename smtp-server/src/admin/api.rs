//! JSON views the admin console polls, built from a dispatcher
//! [`QueueSnapshot`]. Pure functions: no I/O, so they run on a blocking
//! task and are tested without a server.

use std::collections::HashMap;
use std::sync::Arc;

use serde::Serialize;

use crate::logqueue::dispatcher::{JobView, JobViewState, QueueSnapshot};
use crate::logqueue::{JobLocation, MessageId};
use crate::metrics::DeliveryTotals;

/// Domains listed in the overview, busiest first.
const TOP_DOMAINS: usize = 8;
pub const DEFAULT_PAGE_SIZE: usize = 50;
pub const MAX_PAGE_SIZE: usize = 500;

#[derive(Debug, Clone, Serialize)]
pub struct ServerInfo {
    pub version: &'static str,
    pub hostname: String,
    pub started_at_ms: i64,
    pub storage: String,
    pub outbound: bool,
    pub workers: usize,
}

#[derive(Debug, Serialize)]
pub struct Overview<'a> {
    pub server: &'a ServerInfo,
    pub counters: DeliveryTotals,
    /// `None` on the legacy filesystem backend, which has no live queue
    /// state to inspect.
    pub queue: Option<QueueCounts>,
    pub domains: Option<Vec<DomainCounts>>,
    pub storage: Option<StorageView>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct QueueCounts {
    pub ready: usize,
    pub inflight: usize,
    pub deferred: usize,
    pub throttled: usize,
    pub oldest_ready_ms: Option<i64>,
    pub oldest_deferred_ms: Option<i64>,
}

/// Pending recipients for one destination domain, by job state.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct DomainCounts {
    pub domain: String,
    pub ready: usize,
    pub inflight: usize,
    pub deferred: usize,
    pub throttled: usize,
}

impl DomainCounts {
    fn total(&self) -> usize {
        self.ready + self.inflight + self.deferred + self.throttled
    }
}

#[derive(Debug, Serialize)]
pub struct StorageView {
    /// Payload bytes of mail still queued.
    pub live_bytes: u64,
    /// Bytes in sealed segments that GC or compaction can reclaim.
    pub dead_bytes: u64,
    pub sealed_segments: usize,
    pub disk_free_bytes: Option<u64>,
    pub tracked_jobs: usize,
    pub tracking_limit: usize,
    pub shards: Vec<ShardSummary>,
}

#[derive(Debug, Serialize)]
pub struct ShardSummary {
    pub shard: u16,
    pub jobs: usize,
    pub segments: usize,
    pub live_bytes: u64,
    pub lag_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateFilter {
    Ready,
    InFlight,
    Deferred,
    Throttled,
}

impl StateFilter {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ready" => Some(Self::Ready),
            "inflight" => Some(Self::InFlight),
            "deferred" => Some(Self::Deferred),
            "throttled" => Some(Self::Throttled),
            _ => None,
        }
    }

    fn matches(self, state: JobViewState) -> bool {
        matches!(
            (self, state),
            (Self::Ready, JobViewState::Ready)
                | (Self::InFlight, JobViewState::InFlight)
                | (Self::Deferred, JobViewState::Deferred { .. })
                | (Self::Throttled, JobViewState::Throttled { .. })
        )
    }
}

#[derive(Debug, Default, Clone)]
pub struct MessageQuery {
    pub state: Option<StateFilter>,
    /// Case-insensitive substring of the message ID, sender or a recipient.
    pub search: Option<String>,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Serialize)]
pub struct MessagePage {
    pub total: usize,
    pub items: Vec<MessageView>,
}

#[derive(Debug, Serialize)]
pub struct MessageView {
    pub id: String,
    pub state: &'static str,
    pub attempts: u32,
    pub enqueued_ms: i64,
    pub next_attempt_ms: Option<i64>,
    /// `None` until the payload header has been read; the server fills it
    /// before responding where it can.
    pub sender: Option<Arc<str>>,
    pub recipients: Option<Arc<[String]>>,
    /// Recipients not yet accepted by their MX.
    pub pending: Option<Arc<[String]>>,
    pub last_error: Option<Arc<str>>,
    pub size_bytes: u32,
    pub location: LocationView,
    /// Identity for reading the payload header.
    #[serde(skip)]
    pub key: (MessageId, JobLocation),
}

#[derive(Debug, Serialize)]
pub struct LocationView {
    pub shard: u16,
    pub segment: u64,
    pub offset: u64,
    pub length: u32,
    pub generation: u32,
}

impl MessageView {
    pub fn from_job(job: &JobView) -> Self {
        let (state, next_attempt_ms) = match job.state {
            JobViewState::Ready => ("ready", None),
            JobViewState::InFlight => ("inflight", None),
            JobViewState::Deferred { due_ms } => ("deferred", Some(due_ms)),
            JobViewState::Throttled { due_ms } => ("throttled", Some(due_ms)),
        };
        let (sender, recipients) = match &job.envelope {
            Some((s, r)) => (Some(Arc::clone(s)), Some(Arc::clone(r))),
            None => (None, None),
        };
        let pending = job.remaining.clone().or_else(|| recipients.clone());
        let loc = job.location;
        Self {
            id: job.id.to_string(),
            state,
            attempts: job.attempts,
            enqueued_ms: job.enqueue_ms,
            next_attempt_ms,
            sender,
            recipients,
            pending,
            last_error: job.last_error.clone(),
            size_bytes: loc.length,
            location: LocationView {
                shard: loc.shard,
                segment: loc.segment,
                offset: loc.offset,
                length: loc.length,
                generation: loc.generation,
            },
            key: (job.id, loc),
        }
    }

    /// Fill an envelope read from the payload header.
    pub fn set_envelope(&mut self, sender: String, recipients: Vec<String>, enqueue_ms: i64) {
        let recipients: Arc<[String]> = Arc::from(recipients);
        if self.pending.is_none() {
            self.pending = Some(Arc::clone(&recipients));
        }
        self.sender = Some(Arc::from(sender));
        self.recipients = Some(recipients);
        self.enqueued_ms = enqueue_ms;
    }

    pub fn needs_envelope(&self) -> bool {
        self.sender.is_none()
    }
}

pub fn queue_counts(snapshot: &QueueSnapshot) -> QueueCounts {
    let mut c = QueueCounts::default();
    let oldest = |slot: &mut Option<i64>, ms: i64| *slot = Some(slot.map_or(ms, |o| o.min(ms)));
    for job in &snapshot.jobs {
        match job.state {
            JobViewState::Ready => {
                c.ready += 1;
                oldest(&mut c.oldest_ready_ms, job.enqueue_ms);
            }
            JobViewState::InFlight => c.inflight += 1,
            JobViewState::Deferred { .. } => {
                c.deferred += 1;
                oldest(&mut c.oldest_deferred_ms, job.enqueue_ms);
            }
            JobViewState::Throttled { .. } => c.throttled += 1,
        }
    }
    c
}

/// Normalized destination domain of an envelope recipient.
fn recipient_domain(address: &str) -> String {
    let address = address.trim_matches(|c| c == '<' || c == '>');
    address
        .rsplit_once('@')
        .map_or(address, |(_, d)| d)
        .to_ascii_lowercase()
}

/// Pending recipients per destination domain, busiest first. Jobs whose
/// envelope has not been read yet are left out.
pub fn domain_counts(snapshot: &QueueSnapshot) -> Vec<DomainCounts> {
    let mut by_domain: HashMap<String, DomainCounts> = HashMap::new();
    for job in &snapshot.jobs {
        let pending = job
            .remaining
            .as_deref()
            .or(job.envelope.as_ref().map(|(_, r)| &**r));
        for rcpt in pending.into_iter().flatten() {
            let domain = recipient_domain(rcpt);
            let entry = by_domain
                .entry(domain)
                .or_insert_with_key(|d| DomainCounts {
                    domain: d.clone(),
                    ..Default::default()
                });
            match job.state {
                JobViewState::Ready => entry.ready += 1,
                JobViewState::InFlight => entry.inflight += 1,
                JobViewState::Deferred { .. } => entry.deferred += 1,
                JobViewState::Throttled { .. } => entry.throttled += 1,
            }
        }
    }
    let mut domains: Vec<_> = by_domain.into_values().collect();
    domains.sort_by(|a, b| b.total().cmp(&a.total()).then(a.domain.cmp(&b.domain)));
    domains.truncate(TOP_DOMAINS);
    domains
}

pub fn storage_view(snapshot: &QueueSnapshot, disk_free_bytes: Option<u64>) -> StorageView {
    let mut jobs_per_shard: HashMap<u16, usize> = HashMap::new();
    for job in &snapshot.jobs {
        *jobs_per_shard.entry(job.location.shard).or_default() += 1;
    }
    let shards: Vec<ShardSummary> = snapshot
        .shards
        .iter()
        .map(|s| ShardSummary {
            shard: s.shard,
            jobs: jobs_per_shard.get(&s.shard).copied().unwrap_or(0),
            segments: s.segments,
            live_bytes: s.live_bytes,
            lag_bytes: s.lag_bytes,
        })
        .collect();
    StorageView {
        live_bytes: snapshot.shards.iter().map(|s| s.live_bytes).sum(),
        dead_bytes: snapshot.shards.iter().map(|s| s.reclaimable_bytes).sum(),
        sealed_segments: snapshot.shards.iter().map(|s| s.sealed_segments).sum(),
        disk_free_bytes,
        tracked_jobs: snapshot.jobs.len(),
        tracking_limit: snapshot.max_tracked_jobs,
        shards,
    }
}

fn matches_search(job: &JobView, needle: &str) -> bool {
    let hit = |s: &str| s.to_ascii_lowercase().contains(needle);
    if hit(&job.id.to_string()) {
        return true;
    }
    if let Some((sender, recipients)) = &job.envelope {
        if hit(sender) || recipients.iter().any(|r| hit(r)) {
            return true;
        }
    }
    job.remaining
        .as_deref()
        .is_some_and(|r| r.iter().any(|r| hit(r)))
}

/// Filter, order (oldest first) and paginate the snapshot's jobs.
pub fn message_page(snapshot: &QueueSnapshot, query: &MessageQuery) -> MessagePage {
    let needle = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let mut hits: Vec<&JobView> = snapshot
        .jobs
        .iter()
        .filter(|j| query.state.is_none_or(|f| f.matches(j.state)))
        .filter(|j| needle.as_deref().is_none_or(|n| matches_search(j, n)))
        .collect();
    let total = hits.len();
    let limit = query.limit.clamp(1, MAX_PAGE_SIZE);
    let end = query.offset.saturating_add(limit).min(total);
    let start = query.offset.min(end);
    if end < total {
        // Only the first `end` positions need to be in order.
        hits.select_nth_unstable_by_key(end, |j| (j.enqueue_ms, j.id));
        hits.truncate(end);
    }
    hits.sort_unstable_by_key(|j| (j.enqueue_ms, j.id));
    MessagePage {
        total,
        items: hits[start..end]
            .iter()
            .map(|j| MessageView::from_job(j))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logqueue::dispatcher::ShardView;

    fn job(seq: u64, state: JobViewState, rcpts: Option<&[&str]>) -> JobView {
        JobView {
            id: MessageId::from_ulid(ulid::Ulid::from_parts(seq, seq as u128)),
            state,
            attempts: 0,
            enqueue_ms: 1_000 + seq as i64,
            location: JobLocation {
                shard: (seq % 2) as u16,
                segment: 1,
                offset: seq * 100,
                length: 100,
                ordinal: seq as u32,
                generation: 0,
            },
            envelope: rcpts.map(|r| {
                (
                    Arc::from("sender@example.com"),
                    r.iter().map(|s| s.to_string()).collect::<Vec<_>>().into(),
                )
            }),
            remaining: None,
            last_error: None,
        }
    }

    fn snapshot(jobs: Vec<JobView>) -> QueueSnapshot {
        QueueSnapshot {
            jobs,
            shards: vec![
                ShardView {
                    shard: 0,
                    dir: "/spool/shard-0000".into(),
                    segments: 3,
                    sealed_segments: 2,
                    live_bytes: 600,
                    reclaimable_bytes: 400,
                    lag_bytes: 0,
                },
                ShardView {
                    shard: 1,
                    dir: "/spool/shard-0001".into(),
                    segments: 1,
                    sealed_segments: 0,
                    live_bytes: 0,
                    reclaimable_bytes: 0,
                    lag_bytes: 64,
                },
            ],
            max_tracked_jobs: 100,
        }
    }

    #[test]
    fn queue_counts_by_state_with_oldest_ages() {
        let snap = snapshot(vec![
            job(5, JobViewState::Ready, None),
            job(2, JobViewState::Ready, None),
            job(3, JobViewState::InFlight, None),
            job(4, JobViewState::Deferred { due_ms: 9_000 }, None),
            job(6, JobViewState::Throttled { due_ms: 9_000 }, None),
        ]);
        assert_eq!(
            queue_counts(&snap),
            QueueCounts {
                ready: 2,
                inflight: 1,
                deferred: 1,
                throttled: 1,
                oldest_ready_ms: Some(1_002),
                oldest_deferred_ms: Some(1_004),
            }
        );
    }

    #[test]
    fn domain_counts_use_pending_recipients_and_normalize_domains() {
        let mut partial = job(
            1,
            JobViewState::Deferred { due_ms: 0 },
            Some(&["a@Gmail.com", "b@yahoo.com"]),
        );
        partial.remaining = Some(Arc::from(vec!["<b@Yahoo.COM>".to_string()]));
        let snap = snapshot(vec![
            partial,
            job(
                2,
                JobViewState::Ready,
                Some(&["c@gmail.com", "d@gmail.com"]),
            ),
            job(3, JobViewState::Ready, None), // envelope not read yet
        ]);
        let domains = domain_counts(&snap);
        assert_eq!(domains.len(), 2);
        assert_eq!(domains[0].domain, "gmail.com");
        assert_eq!(domains[0].ready, 2);
        assert_eq!(domains[0].deferred, 0, "accepted recipient is not pending");
        assert_eq!(domains[1].domain, "yahoo.com");
        assert_eq!(domains[1].deferred, 1);
    }

    #[test]
    fn storage_view_sums_shards() {
        let snap = snapshot(vec![
            job(1, JobViewState::Ready, None),
            job(2, JobViewState::Ready, None),
            job(3, JobViewState::Ready, None),
        ]);
        let view = storage_view(&snap, Some(42));
        assert_eq!(view.live_bytes, 600);
        assert_eq!(view.dead_bytes, 400);
        assert_eq!(view.sealed_segments, 2);
        assert_eq!(view.tracked_jobs, 3);
        assert_eq!(view.shards[0].jobs, 1);
        assert_eq!(view.shards[1].jobs, 2);
        assert_eq!(view.shards[1].lag_bytes, 64);
    }

    #[test]
    fn message_page_orders_oldest_first_and_paginates() {
        let jobs = (1..=10)
            .rev()
            .map(|i| job(i, JobViewState::Ready, None))
            .collect();
        let snap = snapshot(jobs);
        let page = message_page(
            &snap,
            &MessageQuery {
                limit: 3,
                offset: 3,
                ..Default::default()
            },
        );
        assert_eq!(page.total, 10);
        let enqueued: Vec<_> = page.items.iter().map(|m| m.enqueued_ms).collect();
        assert_eq!(enqueued, [1_004, 1_005, 1_006]);

        let past_end = message_page(
            &snap,
            &MessageQuery {
                limit: 3,
                offset: 50,
                ..Default::default()
            },
        );
        assert_eq!(past_end.total, 10);
        assert!(past_end.items.is_empty());
    }

    #[test]
    fn message_page_filters_by_state_and_search() {
        let snap = snapshot(vec![
            job(1, JobViewState::Ready, Some(&["alice@example.org"])),
            job(
                2,
                JobViewState::Deferred { due_ms: 5 },
                Some(&["bob@Example.net"]),
            ),
            job(
                3,
                JobViewState::Deferred { due_ms: 6 },
                Some(&["carol@example.org"]),
            ),
        ]);
        let deferred = message_page(
            &snap,
            &MessageQuery {
                state: Some(StateFilter::Deferred),
                limit: 50,
                ..Default::default()
            },
        );
        assert_eq!(deferred.total, 2);
        assert_eq!(deferred.items[0].next_attempt_ms, Some(5));

        let search = message_page(
            &snap,
            &MessageQuery {
                search: Some("  EXAMPLE.NET ".into()),
                limit: 50,
                ..Default::default()
            },
        );
        assert_eq!(search.total, 1);
        assert_eq!(search.items[0].state, "deferred");

        let by_id = snap.jobs[2].id.to_string();
        let search = message_page(
            &snap,
            &MessageQuery {
                search: Some(by_id[16..].to_ascii_lowercase()),
                limit: 50,
                ..Default::default()
            },
        );
        assert_eq!(search.total, 1);
        assert_eq!(search.items[0].id, by_id);
    }

    #[test]
    fn message_view_fills_envelope_from_header() {
        let mut view = MessageView::from_job(&job(1, JobViewState::Ready, None));
        assert!(view.needs_envelope());
        assert!(view.pending.is_none());
        view.set_envelope("s@example.com".into(), vec!["r@example.com".into()], 77);
        assert_eq!(view.sender.as_deref(), Some("s@example.com"));
        assert_eq!(
            view.pending.as_deref(),
            Some(&["r@example.com".to_string()][..])
        );
        assert_eq!(view.enqueued_ms, 77);
    }
}
