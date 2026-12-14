//! Raw packet sessions own all data-plane tasks and the address lease.
//!
//! This API transports packets only. Callers must enforce resource authorization,
//! source-address mapping and platform socket protection separately.
use std::fmt;
use std::future::Future;
use std::io;
use std::net::Ipv4Addr;

use smelly_tls::TunnelConnection;
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::resource::ResourceSet;

/// Maximum queued packets in each direction. Packets are limited to 65515 bytes (a TLS record minus its SHA1 MAC).
pub const PACKET_QUEUE_CAPACITY: usize = 64;
const MAX_PACKET_SIZE: usize = 65515;

/// Terminal packet-session errors contain no packet contents or credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PacketSessionError {
    Closed,
    InvalidPacketLength,
    Receive(io::ErrorKind),
    Send(io::ErrorKind),
    ConsumerClosed,
    ProducerClosed,
    TaskFailed,
}

impl fmt::Display for PacketSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("packet session closed"),
            Self::InvalidPacketLength => f.write_str("packet length must be 1..=65515 bytes"),
            Self::Receive(kind) => write!(f, "packet receive failed: {kind:?}"),
            Self::Send(kind) => write!(f, "packet send failed: {kind:?}"),
            Self::ConsumerClosed => f.write_str("packet consumer closed"),
            Self::ProducerClosed => f.write_str("packet producer closed"),
            Self::TaskFailed => f.write_str("packet worker failed"),
        }
    }
}

impl std::error::Error for PacketSessionError {}

#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Running,
    Stopping,
    Failing(PacketSessionError),
    Stopped,
    Failed(PacketSessionError),
}

fn admission(state: &State) -> Result<(), PacketSessionError> {
    match state {
        State::Running => Ok(()),
        State::Failing(err) | State::Failed(err) => Err(err.clone()),
        _ => Err(PacketSessionError::Closed),
    }
}

/// Cloneable packet admission handle. Successful send means queued, not delivered.
#[derive(Clone)]
pub struct PacketSender {
    tx: mpsc::Sender<Vec<u8>>,
    state: watch::Receiver<State>,
}

impl PacketSender {
    /// Queue one packet, applying bounded backpressure. Terminal sessions reject
    /// new packets, including senders cloned before cancellation.
    pub async fn send(&self, packet: Vec<u8>) -> Result<(), PacketSessionError> {
        if packet.is_empty() || packet.len() > MAX_PACKET_SIZE {
            return Err(PacketSessionError::InvalidPacketLength);
        }
        let mut state = self.state.clone();
        loop {
            admission(&state.borrow_and_update())?;
            tokio::select! {
                biased;
                changed = state.changed() => {
                    if changed.is_err() { return Err(PacketSessionError::Closed); }
                }
                permit = self.tx.reserve() => {
                    let permit = match permit {
                        Ok(permit) => permit,
                        Err(_) => return Err(terminal_error(&mut state).await),
                    };
                    let status = state.borrow();
                    admission(&status)?;
                    // Hold the state read lock until admission commits, so cancel
                    // cannot return before this already-admitted send completes.
                    permit.send(packet);
                    return Ok(());
                }
            }
        }
    }
}

/// Raw packet data plane and its server-issued lease/resources.
///
/// The lease remains owned until both packet workers have ended. `cancel` and
/// Drop request cancellation; only `shutdown().await` proves workers were drained.
/// No smoltcp stack or local proxy is started by this type.
pub struct PacketSession {
    client_ip: Ipv4Addr,
    resources: ResourceSet,
    sender: PacketSender,
    inbound: mpsc::Receiver<Vec<u8>>,
    state: watch::Sender<State>,
    cancel: watch::Sender<bool>,
    task: Option<JoinHandle<Result<(), PacketSessionError>>>,
}

impl PacketSession {
    /// Own already-established lease, receive and send TLS connections.
    ///
    /// The caller must have completed the corresponding EasyConnect handshakes
    /// and verified all three connections belong to this lease. This constructor
    /// does not authenticate, authorize packets, resolve names or protect sockets.
    ///
    /// # Panics
    /// Panics if called outside an entered Tokio runtime.
    pub fn from_tunnels(
        client_ip: Ipv4Addr,
        resources: ResourceSet,
        lease: TunnelConnection,
        recv: TunnelConnection,
        send: TunnelConnection,
    ) -> Self {
        Self::start(client_ip, resources, lease, recv, send)
    }

    fn start<L, R, W>(
        client_ip: Ipv4Addr,
        resources: ResourceSet,
        lease: L,
        recv: R,
        send: W,
    ) -> Self
    where
        L: Send + 'static,
        R: PacketRead,
        W: PacketWrite,
    {
        let (out_tx, out_rx) = mpsc::channel(PACKET_QUEUE_CAPACITY);
        let (in_tx, in_rx) = mpsc::channel(PACKET_QUEUE_CAPACITY);
        let (state, state_rx) = watch::channel(State::Running);
        let (cancel, cancel_rx) = watch::channel(false);
        let terminal = state.clone();
        let task = tokio::spawn(async move {
            let result = supervise(lease, recv, send, in_tx, out_rx, cancel_rx, &terminal).await;
            terminal.send_replace(match &result {
                Ok(()) => State::Stopped,
                Err(err) => State::Failed(err.clone()),
            });
            result
        });
        Self {
            client_ip,
            resources,
            sender: PacketSender {
                tx: out_tx,
                state: state_rx,
            },
            inbound: in_rx,
            state,
            cancel,
            task: Some(task),
        }
    }

    /// Server-assigned address; callers must map their TUN source address as needed.
    pub fn client_ip(&self) -> Ipv4Addr {
        self.client_ip
    }

    /// Server-issued resources. Raw packet forwarding does not bypass their policy.
    pub fn resources(&self) -> &ResourceSet {
        &self.resources
    }

    /// Obtain an admission handle for concurrent sending while receiving packets.
    pub fn sender(&self) -> PacketSender {
        self.sender.clone()
    }

    /// Receive a packet. After terminal failure/cancel, queued stale packets are
    /// rejected. Dropping this future does not interrupt an underlying TLS record.
    pub async fn recv(&mut self) -> Result<Vec<u8>, PacketSessionError> {
        let mut state = self.sender.state.clone();
        loop {
            admission(&state.borrow_and_update())?;
            tokio::select! {
                biased;
                changed = state.changed() => {
                    if changed.is_err() { return Err(PacketSessionError::Closed); }
                }
                packet = self.inbound.recv() => {
                    admission(&state.borrow())?;
                    return match packet {
                        Some(packet) => Ok(packet),
                        None => Err(terminal_error(&mut state).await),
                    };
                }
            }
        }
    }

    /// Close admission and request cancellation, without claiming tasks have ended.
    pub fn cancel(&self) {
        self.state.send_if_modified(|state| {
            if *state == State::Running {
                *state = State::Stopping;
                true
            } else {
                false
            }
        });
        self.cancel.send_replace(true);
    }

    /// Cancel blocked I/O and wait for all workers and the lease to be released.
    /// This is cancellation-safe: if this future is dropped, another call can
    /// continue awaiting the same supervisor. Repeated calls preserve its result.
    pub async fn shutdown(&mut self) -> Result<(), PacketSessionError> {
        self.cancel();
        if let Some(task) = self.task.as_mut() {
            let result = task.await.unwrap_or(Err(PacketSessionError::TaskFailed));
            self.task = None;
            self.inbound.close();
            while self.inbound.try_recv().is_ok() {}
            if let Err(err) = &result {
                self.state.send_replace(State::Failed(err.clone()));
            }
            result
        } else {
            match &*self.state.borrow() {
                State::Failing(err) | State::Failed(err) => Err(err.clone()),
                _ => Ok(()),
            }
        }
    }
}

impl Drop for PacketSession {
    fn drop(&mut self) {
        self.cancel();
    }
}

async fn terminal_error(state: &mut watch::Receiver<State>) -> PacketSessionError {
    loop {
        match &*state.borrow_and_update() {
            State::Failing(err) | State::Failed(err) => return err.clone(),
            State::Stopping | State::Stopped => return PacketSessionError::Closed,
            State::Running => {}
        }
        if state.changed().await.is_err() {
            return PacketSessionError::Closed;
        }
    }
}

trait PacketRead: Send + 'static {
    fn read_packet(&mut self) -> impl Future<Output = io::Result<Vec<u8>>> + Send;
}
trait PacketWrite: Send + 'static {
    fn write_packet(&mut self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}
impl PacketRead for TunnelConnection {
    async fn read_packet(&mut self) -> io::Result<Vec<u8>> {
        self.read_application_data().await
    }
}
impl PacketWrite for TunnelConnection {
    async fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        self.send_application_data(packet).await
    }
}

async fn supervise<L: Send + 'static, R: PacketRead, W: PacketWrite>(
    lease: L,
    mut recv: R,
    mut send: W,
    inbound: mpsc::Sender<Vec<u8>>,
    mut outbound: mpsc::Receiver<Vec<u8>>,
    mut cancel: watch::Receiver<bool>,
    state: &watch::Sender<State>,
) -> Result<(), PacketSessionError> {
    let mut workers = JoinSet::new();
    workers.spawn(async move {
        loop {
            let packet = recv
                .read_packet()
                .await
                .map_err(|err| PacketSessionError::Receive(err.kind()))?;
            if packet.is_empty() || packet.len() > MAX_PACKET_SIZE {
                return Err(PacketSessionError::InvalidPacketLength);
            }
            inbound
                .send(packet)
                .await
                .map_err(|_| PacketSessionError::ConsumerClosed)?;
        }
    });
    workers.spawn(async move {
        while let Some(packet) = outbound.recv().await {
            send.write_packet(&packet)
                .await
                .map_err(|err| PacketSessionError::Send(err.kind()))?;
        }
        Err(PacketSessionError::ProducerClosed)
    });
    let result = tokio::select! {
        biased;
        result = workers.join_next() => {
            match result {
                Some(Ok(result)) => result,
                _ => Err(PacketSessionError::TaskFailed),
            }
        }
        _ = async { if !*cancel.borrow_and_update() { let _ = cancel.changed().await; } } => Ok(()),
    };
    state.send_replace(match &result {
        Ok(()) => State::Stopping,
        Err(err) => State::Failing(err.clone()),
    });
    // Record I/O futures are canceled only when their entire connection is
    // discarded. Never cancel and then reuse a partially read/written TLS record.
    workers.abort_all();
    while workers.join_next().await.is_some() {}
    drop(lease);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::task::Poll;
    use tokio::sync::oneshot;
    use tokio::time::{Duration, timeout};

    #[derive(Default)]
    struct Lifetimes {
        workers: AtomicUsize,
        lease_dropped: AtomicBool,
        early_lease_drop: AtomicBool,
    }
    struct Worker(Arc<Lifetimes>);
    impl Drop for Worker {
        fn drop(&mut self) {
            self.0.workers.fetch_sub(1, Ordering::SeqCst);
        }
    }
    struct Lease(Arc<Lifetimes>);
    impl Drop for Lease {
        fn drop(&mut self) {
            self.0
                .early_lease_drop
                .store(self.0.workers.load(Ordering::SeqCst) != 0, Ordering::SeqCst);
            self.0.lease_dropped.store(true, Ordering::SeqCst);
        }
    }
    struct Reader {
        rx: mpsc::Receiver<io::Result<Vec<u8>>>,
        _worker: Worker,
    }
    impl PacketRead for Reader {
        async fn read_packet(&mut self) -> io::Result<Vec<u8>> {
            self.rx
                .recv()
                .await
                .unwrap_or_else(|| Err(io::ErrorKind::UnexpectedEof.into()))
        }
    }
    struct Writer {
        tx: mpsc::Sender<Vec<u8>>,
        started: Option<oneshot::Sender<()>>,
        fail: bool,
        _worker: Worker,
    }
    impl PacketWrite for Writer {
        async fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
            if let Some(tx) = self.started.take() {
                let _ = tx.send(());
            }
            if self.fail {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.tx
                .send(packet.to_vec())
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
        }
    }
    struct Harness {
        session: PacketSession,
        to_client: mpsc::Sender<io::Result<Vec<u8>>>,
        from_client: mpsc::Receiver<Vec<u8>>,
        write_fill: mpsc::Sender<Vec<u8>>,
        write_started: oneshot::Receiver<()>,
        lifetimes: Arc<Lifetimes>,
    }
    fn harness(fail: bool) -> Harness {
        let lifetimes = Arc::new(Lifetimes::default());
        lifetimes.workers.store(2, Ordering::SeqCst);
        let (to_client, rx) = mpsc::channel(1);
        let (tx, from_client) = mpsc::channel(1);
        let write_fill = tx.clone();
        let (started, write_started) = oneshot::channel();
        let session = PacketSession::start(
            Ipv4Addr::new(192, 0, 2, 2),
            ResourceSet::default(),
            Lease(lifetimes.clone()),
            Reader {
                rx,
                _worker: Worker(lifetimes.clone()),
            },
            Writer {
                tx,
                started: Some(started),
                fail,
                _worker: Worker(lifetimes.clone()),
            },
        );
        Harness {
            session,
            to_client,
            from_client,
            write_fill,
            write_started,
            lifetimes,
        }
    }
    fn drained(lifetimes: &Lifetimes) {
        assert!(lifetimes.lease_dropped.load(Ordering::SeqCst));
        assert!(!lifetimes.early_lease_drop.load(Ordering::SeqCst));
        assert_eq!(lifetimes.workers.load(Ordering::SeqCst), 0);
    }
    async fn terminal(session: &PacketSession) {
        let mut state = session.sender.state.clone();
        timeout(Duration::from_secs(2), async {
            while matches!(
                *state.borrow_and_update(),
                State::Running | State::Stopping | State::Failing(_)
            ) {
                state.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn raw_bidirectional_packets_and_repeated_shutdown_drain_lease() {
        let mut h = harness(false);
        assert_eq!(h.session.client_ip(), Ipv4Addr::new(192, 0, 2, 2));
        assert!(h.session.resources().ip_rules.is_empty());
        let sender = h.session.sender();
        sender.send(vec![1, 2, 3]).await.unwrap();
        assert_eq!(h.from_client.recv().await.unwrap(), vec![1, 2, 3]);
        h.to_client.send(Ok(vec![4, 5])).await.unwrap();
        assert_eq!(h.session.recv().await.unwrap(), vec![4, 5]);
        assert!(!h.lifetimes.lease_dropped.load(Ordering::SeqCst));
        timeout(Duration::from_secs(2), h.session.shutdown())
            .await
            .unwrap()
            .unwrap();
        h.session.shutdown().await.unwrap();
        assert_eq!(sender.send(vec![6]).await, Err(PacketSessionError::Closed));
        assert_eq!(h.session.recv().await, Err(PacketSessionError::Closed));
        drained(&h.lifetimes);
    }

    #[tokio::test]
    async fn blocked_write_full_queue_and_cancelled_shutdown_are_recoverable() {
        let mut h = harness(false);
        h.write_fill.send(vec![0]).await.unwrap();
        let sender = h.session.sender();
        sender.send(vec![1]).await.unwrap();
        h.write_started.await.unwrap(); // writer is now blocked on its full sink
        for _ in 0..PACKET_QUEUE_CAPACITY {
            sender.send(vec![2]).await.unwrap();
        }
        let mut waiting = Box::pin(sender.send(vec![3]));
        assert!(matches!(
            std::future::poll_fn(|cx| Poll::Ready(waiting.as_mut().poll(cx))).await,
            Poll::Pending
        ));
        let mut shutdown = Box::pin(h.session.shutdown());
        assert!(matches!(
            std::future::poll_fn(|cx| Poll::Ready(shutdown.as_mut().poll(cx))).await,
            Poll::Pending
        ));
        drop(shutdown); // a second shutdown must join the same supervisor
        assert_eq!(waiting.await, Err(PacketSessionError::Closed));
        timeout(Duration::from_secs(2), h.session.shutdown())
            .await
            .unwrap()
            .unwrap();
        drained(&h.lifetimes);
    }

    #[tokio::test]
    async fn receive_failure_is_sticky_and_discards_queued_packets() {
        let mut h = harness(false);
        h.to_client.send(Ok(vec![1])).await.unwrap();
        h.to_client
            .send(Err(io::ErrorKind::InvalidData.into()))
            .await
            .unwrap();
        terminal(&h.session).await;
        let expected = PacketSessionError::Receive(io::ErrorKind::InvalidData);
        assert_eq!(h.session.recv().await, Err(expected.clone()));
        assert_eq!(
            h.session.sender().send(vec![2]).await,
            Err(expected.clone())
        );
        assert_eq!(h.session.shutdown().await, Err(expected.clone()));
        assert_eq!(h.session.shutdown().await, Err(expected));
        drained(&h.lifetimes);
    }

    #[tokio::test]
    async fn send_failure_stops_receive_worker_and_is_reported() {
        let mut h = harness(true);
        h.session.sender().send(vec![1]).await.unwrap();
        terminal(&h.session).await;
        assert_eq!(
            h.session.recv().await,
            Err(PacketSessionError::Send(io::ErrorKind::BrokenPipe))
        );
        assert_eq!(
            h.session.shutdown().await,
            Err(PacketSessionError::Send(io::ErrorKind::BrokenPipe))
        );
        drained(&h.lifetimes);
    }

    #[tokio::test]
    async fn full_inbound_queue_does_not_prevent_shutdown() {
        let mut h = harness(false);
        for _ in 0..PACKET_QUEUE_CAPACITY + 1 {
            h.to_client.send(Ok(vec![1])).await.unwrap();
        }
        timeout(Duration::from_secs(2), h.session.shutdown())
            .await
            .unwrap()
            .unwrap();
        assert!(h.session.inbound.is_empty());
        drained(&h.lifetimes);
    }

    #[tokio::test]
    async fn closed_packet_consumer_is_terminal_not_a_silent_drop() {
        let mut h = harness(false);
        h.session.inbound.close();
        h.to_client.send(Ok(vec![1])).await.unwrap();
        terminal(&h.session).await;
        assert_eq!(
            *h.session.state.borrow(),
            State::Failed(PacketSessionError::ConsumerClosed)
        );
        drained(&h.lifetimes);
    }

    #[tokio::test]
    async fn dropping_session_cancels_even_with_sender_clones_alive() {
        let h = harness(false);
        let sender = h.session.sender();
        let mut state = sender.state.clone();
        drop(h.session);
        timeout(Duration::from_secs(2), async {
            loop {
                if matches!(*state.borrow_and_update(), State::Stopped) {
                    break;
                }
                state.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(sender.send(vec![1]).await, Err(PacketSessionError::Closed));
        drained(&h.lifetimes);
    }

    #[tokio::test]
    async fn invalid_packet_lengths_fail_before_admission() {
        let mut h = harness(false);
        let sender = h.session.sender();
        assert_eq!(
            sender.send(vec![]).await,
            Err(PacketSessionError::InvalidPacketLength)
        );
        assert_eq!(
            sender.send(vec![0; MAX_PACKET_SIZE + 1]).await,
            Err(PacketSessionError::InvalidPacketLength)
        );
        sender.send(vec![0; MAX_PACKET_SIZE]).await.unwrap();
        assert_eq!(h.from_client.recv().await.unwrap().len(), MAX_PACKET_SIZE);
        h.session.shutdown().await.unwrap();
        drained(&h.lifetimes);
    }

    #[tokio::test]
    async fn oversized_tunnel_packet_is_terminal() {
        let mut h = harness(false);
        h.to_client
            .send(Ok(vec![0; MAX_PACKET_SIZE + 1]))
            .await
            .unwrap();
        terminal(&h.session).await;
        assert_eq!(
            h.session.recv().await,
            Err(PacketSessionError::InvalidPacketLength)
        );
        assert_eq!(
            h.session.shutdown().await,
            Err(PacketSessionError::InvalidPacketLength)
        );
        drained(&h.lifetimes);
    }

    #[tokio::test]
    async fn worker_panic_is_terminal_and_still_drains_lease() {
        struct PanickingReader {
            _worker: Worker,
        }
        impl PacketRead for PanickingReader {
            async fn read_packet(&mut self) -> io::Result<Vec<u8>> {
                panic!("fixture worker panic")
            }
        }
        let lifetimes = Arc::new(Lifetimes::default());
        lifetimes.workers.store(2, Ordering::SeqCst);
        let (tx, _rx) = mpsc::channel(1);
        let mut session = PacketSession::start(
            Ipv4Addr::new(192, 0, 2, 2),
            ResourceSet::default(),
            Lease(lifetimes.clone()),
            PanickingReader {
                _worker: Worker(lifetimes.clone()),
            },
            Writer {
                tx,
                started: None,
                fail: false,
                _worker: Worker(lifetimes.clone()),
            },
        );
        terminal(&session).await;
        assert_eq!(
            session.shutdown().await,
            Err(PacketSessionError::TaskFailed)
        );
        drained(&lifetimes);
    }

    #[tokio::test]
    async fn raw_connect_rejects_stream_keepalive_before_network() {
        let config = crate::EasyConnectConfig::new("never-contact.invalid", "", "")
            .with_icmp_keepalive("192.0.2.1");
        assert!(matches!(
            config.connect_packets().await,
            Err(crate::Error::Integration(_))
        ));
    }
}
