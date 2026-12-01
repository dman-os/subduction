//! What one peer's frame holds the node's keyhive for.
//!
//! The protocol is handed its keyhive behind a mutex (`Arc<Mutex<K>>`, the constructor's shape).
//! Every call into the keyhive of every peer's frame goes through it, and a call that holds the
//! guard across its await makes the frames of all the node's peers wait for it, however short
//! theirs are: an ingest of one peer (for a driver that runs it as an exclusive operation, a
//! transaction of its own) queues every read and hint of every other peer behind it, so the
//! shared-call concurrency such an access is built for is lost. The guard is for the handle, taken
//! to copy it ([`Dupe`]) and not held across a call.

use alloc::sync::Arc;
use core::time::Duration;

use async_lock::Mutex;
use dupe::Dupe;
use future_form::Local;
use futures::FutureExt as _;

use super::*;
use crate::{
    access::{AgentEventIndex, ArchiveBytes, KeyhiveAccess, NotIngested, Undecodable},
    message::{EventBytes, EventHash},
    storage::MemoryKeyhiveStorage,
    test_utils::{
        ChannelConnection, SimpleKeyhive, create_channel_pair, exchange_all_contact_cards,
        keyhive_peer_id, make_keyhive,
    },
};

/// A keyhive whose calls cost time, as a driver's do: an ingest is an exclusive operation (one at
/// a time, its own `driver` lock), a read or a hint a shared call. `entered` and `release` hold an
/// ingest where a test wants it held.
#[derive(Clone)]
struct Costly {
    inner: SimpleKeyhive,
    driver: Arc<Mutex<()>>,
    ingest: Duration,
    read: Duration,
    hold: Option<(async_channel::Sender<()>, async_channel::Receiver<()>)>,
}

impl Dupe for Costly {}

impl Costly {
    fn new(inner: SimpleKeyhive, ingest: Duration, read: Duration) -> Self {
        Self {
            inner,
            driver: Arc::default(),
            ingest,
            read,
            hold: None,
        }
    }

    async fn read(&self) {
        if !self.read.is_zero() {
            tokio::time::sleep(self.read).await;
        }
    }
}

type Err = <SimpleKeyhive as KeyhiveAccess<Local>>::Error;

impl KeyhiveAccess<Local> for Costly {
    type Error = Err;

    fn total_ops(&self) -> <Local as future_form::FutureForm>::Future<'_, Result<u64, Err>> {
        async move {
            self.read().await;
            KeyhiveAccess::<Local>::total_ops(&self.inner).await
        }
        .boxed_local()
    }

    fn pending_event_hashes(
        &self,
    ) -> <Local as future_form::FutureForm>::Future<'_, Result<Vec<EventHash>, Err>> {
        async move {
            self.read().await;
            KeyhiveAccess::<Local>::pending_event_hashes(&self.inner).await
        }
        .boxed_local()
    }

    fn is_known_agent(
        &self,
        id: Identifier,
    ) -> <Local as future_form::FutureForm>::Future<'_, Result<bool, Err>> {
        async move {
            self.read().await;
            KeyhiveAccess::<Local>::is_known_agent(&self.inner, id).await
        }
        .boxed_local()
    }

    fn events_for_agent<'a>(
        &'a self,
        id: Identifier,
        within: Option<&'a alloc::collections::BTreeSet<EventHash>>,
    ) -> <Local as future_form::FutureForm>::Future<
        'a,
        Result<alloc::collections::BTreeMap<EventHash, EventBytes>, Err>,
    > {
        async move {
            self.read().await;
            KeyhiveAccess::<Local>::events_for_agent(&self.inner, id, within).await
        }
        .boxed_local()
    }

    fn event_hashes_for_agent(
        &self,
        id: Identifier,
    ) -> <Local as future_form::FutureForm>::Future<
        '_,
        Result<alloc::collections::BTreeSet<EventHash>, Err>,
    > {
        async move {
            self.read().await;
            KeyhiveAccess::<Local>::event_hashes_for_agent(&self.inner, id).await
        }
        .boxed_local()
    }

    fn all_agent_events<'a>(
        &'a self,
        skip: &'a alloc::collections::BTreeSet<EventHash>,
    ) -> <Local as future_form::FutureForm>::Future<'a, Result<AgentEventIndex, Err>> {
        async move {
            self.read().await;
            KeyhiveAccess::<Local>::all_agent_events(&self.inner, skip).await
        }
        .boxed_local()
    }

    fn sign_bytes(
        &self,
        payload: Vec<u8>,
    ) -> <Local as future_form::FutureForm>::Future<'_, Result<Vec<u8>, Err>> {
        KeyhiveAccess::<Local>::sign_bytes(&self.inner, payload)
    }

    fn ingest_events(
        &self,
        from: Option<&KeyhivePeerId>,
        events: Vec<EventBytes>,
    ) -> <Local as future_form::FutureForm>::Future<'_, Result<NotIngested, Err>> {
        let from = from.cloned();
        async move {
            // an exclusive operation: one at a time, whoever asks
            let _operation = self.driver.lock().await;
            match &self.hold {
                Some((entered, release)) => {
                    entered.send(()).await.expect("the test waits for it");
                    release.recv().await.expect("the test releases it");
                }
                None => tokio::time::sleep(self.ingest).await,
            }
            KeyhiveAccess::<Local>::ingest_events(&self.inner, from.as_ref(), events).await
        }
        .boxed_local()
    }

    fn receive_contact_card<'a>(
        &'a self,
        card: &'a [u8],
    ) -> <Local as future_form::FutureForm>::Future<'a, Result<EventBytes, Err>> {
        KeyhiveAccess::<Local>::receive_contact_card(&self.inner, card)
    }

    fn to_archive(
        &self,
    ) -> <Local as future_form::FutureForm>::Future<'_, Result<ArchiveBytes, Err>> {
        KeyhiveAccess::<Local>::to_archive(&self.inner)
    }

    fn is_current_archive(&self, archive: &[u8]) -> Result<bool, Err> {
        KeyhiveAccess::<Local>::is_current_archive(&self.inner, archive)
    }

    fn ingest_archive<'a>(
        &'a self,
        archive: &'a [u8],
    ) -> <Local as future_form::FutureForm>::Future<'a, Result<Result<(), Undecodable>, Err>> {
        KeyhiveAccess::<Local>::ingest_archive(&self.inner, archive)
    }
}

type Proto = KeyhiveProtocol<Costly, ChannelConnection, MemoryKeyhiveStorage, Local>;

/// A protocol over a costly keyhive that knows one other agent, and that agent's id.
async fn node(costly: impl FnOnce(SimpleKeyhive) -> Costly) -> (Proto, KeyhivePeerId) {
    let ours = make_keyhive().await;
    let theirs = make_keyhive().await;
    exchange_all_contact_cards(&[&ours, &theirs]).await;
    let (our_id, their_id) = (keyhive_peer_id(&ours), keyhive_peer_id(&theirs));
    let card = ours.generate_contact_card().await.unwrap().to_bytes();
    let (conn, _theirs) = create_channel_pair(our_id.clone(), &their_id);
    let proto = Proto::new(
        Arc::new(Mutex::new(costly(ours))),
        MemoryKeyhiveStorage::new(),
        our_id,
        card,
    );
    proto.add_peer(their_id.clone(), conn).await;
    (proto, their_id)
}

/// A read is not held up by an ingest of another peer's frame: the ingest is in the keyhive (held
/// there, as a driver's exclusive operation is), and a read of the same node is answered.
#[tokio::test(flavor = "current_thread")]
async fn a_read_is_answered_while_another_peers_ingest_is_in_the_keyhive() {
    let (entered, entered_rx) = async_channel::unbounded();
    let (release_tx, release) = async_channel::unbounded();
    let (proto, other) = node(|keyhive| Costly {
        hold: Some((entered, release)),
        ..Costly::new(keyhive, Duration::ZERO, Duration::ZERO)
    })
    .await;

    let events = [vec![1u8]];
    let ingest = proto.ingest_events(Some(&other), &events);
    futures::pin_mut!(ingest);
    // the ingest is in the keyhive and held there
    assert!(futures::poll!(ingest.as_mut()).is_pending());
    entered_rx
        .recv()
        .await
        .expect("the ingest reached the keyhive");

    // another peer's frame, a read: answered with the ingest still held
    let read = proto.get_events_for_agent(&other);
    futures::pin_mut!(read);
    assert!(
        futures::poll!(read.as_mut()).is_ready(),
        "a read waits behind another peer's ingest"
    );

    release_tx.send(()).await.unwrap();
    let _ = ingest.await;
}

/// Frames of P peers against one node: every peer sends reads (a shared call each) and, now and then,
/// an ingest (an exclusive operation, 10 ms). Prints the latency of the reads and of the ingests,
/// and how long the whole took (the throughput), for P = 1, 4 and 16, and requires that, with 16
/// peers, a read does not cost what the ingests ahead of it cost.
#[tokio::test(flavor = "current_thread")]
async fn reads_of_p_peers_do_not_queue_behind_their_ingests() {
    const INGEST: Duration = Duration::from_millis(10);
    const READ: Duration = Duration::from_micros(500);
    const ROUNDS: usize = 5;
    let local = tokio::task::LocalSet::new();
    let mut slow = Vec::new();
    local
        .run_until(async {
            for peers in [1usize, 4, 16] {
                let (proto, other) = node(|keyhive| Costly::new(keyhive, INGEST, READ)).await;
                let proto = Arc::new(proto);
                let started = tokio::time::Instant::now();
                let mut tasks = Vec::new();
                for _ in 0..peers {
                    let (proto, other) = (Arc::clone(&proto), other.clone());
                    tasks.push(tokio::task::spawn_local(async move {
                        let (mut reads, mut ingests) = (Vec::new(), Vec::new());
                        for _ in 0..ROUNDS {
                            for _ in 0..3 {
                                let at = tokio::time::Instant::now();
                                proto.get_events_for_agent(&other).await.expect("a read");
                                reads.push(at.elapsed());
                            }
                            let at = tokio::time::Instant::now();
                            proto
                                .ingest_events(Some(&other), &[vec![1u8]])
                                .await
                                .ok();
                            ingests.push(at.elapsed());
                        }
                        (reads, ingests)
                    }));
                }
                let (mut reads, mut ingests) = (Vec::new(), Vec::new());
                for task in tasks {
                    let (r, i) = task.await.expect("a peer finishes");
                    reads.extend(r);
                    ingests.extend(i);
                }
                let took = started.elapsed();
                reads.sort();
                ingests.sort();
                let pick = |sorted: &[Duration], quantile: usize| {
                    sorted[(sorted.len() * quantile / 100).min(sorted.len() - 1)]
                };
                let frames = reads.len() + ingests.len();
                println!(
                    "P={peers:>2}: reads p50 {:?} p99 {:?}; ingests p50 {:?} p99 {:?}; {frames} frames in {took:?} ({:.0} frames/s)",
                    pick(&reads, 50),
                    pick(&reads, 99),
                    pick(&ingests, 50),
                    pick(&ingests, 99),
                    frames as f64 / took.as_secs_f64(),
                );
                // 16 peers queue 80 ingests of 10 ms: a read that waited for them waited for far more
                // than five of them (it was 166 ms)
                if peers == 16 && pick(&reads, 99) >= INGEST * 5 {
                    slow.push((peers, pick(&reads, 99)));
                }
            }
        })
        .await;
    assert!(
        slow.is_empty(),
        "a read waited for what ingests cost: {slow:?}"
    );
}
