//! The machine's network card: a virtio network device (Virtual I/O Device
//! specification 1.2, 5.1) on a network of its own, which galavm's router
//! (`nat`) connects to the host's. The card and the router are one thread
//! that takes the guest's frames and gives it the router's; as a disk's
//! (`disk`), it looks for more for a moment before it sleeps. The router is
//! there as long as the machine is: a guest that resets its card (a driver
//! that starts it again, a kernel that hands over to the next) finds its
//! connections as they were.

pub mod nat;
mod servers;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{JoinHandle, Thread};
use std::time::{Duration, Instant};

pub use servers::servers;

use crate::output::say;
use crate::virtio::{Backend, Queue, split};
use nat::Nat;

// Features (5.1.3).
const F_MAC: u64 = 1 << 5;
const F_STATUS: u64 = 1 << 16;

/// The header before each frame (5.1.6): nothing in it that galavm uses.
const HEADER: u32 = 12;
/// Its field that says how many buffers a frame is in, at this offset: 1.
const NUM_BUFFERS: usize = 10;

const RECEIVE: usize = 0;
const TRANSMIT: usize = 1;

/// How long the thread looks for more after the last frame before it
/// sleeps.
const LINGER: Duration = Duration::from_micros(50);

/// Frames taken from the guest before it is given some.
const BURST: usize = 64;

pub struct Card {
    /// The router, while the card is not running.
    idle: Mutex<Option<Network>>,
    worker: Mutex<Option<Worker>>,
    /// The thread the router's sockets wake.
    awake: Arc<Mutex<Option<Thread>>>,
}

struct Worker {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<Network>,
}

/// What stays when the card is reset.
struct Network {
    nat: Nat,
    counts: Counts,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Card {
    pub fn new(options: nat::Options) -> Card {
        let awake = Arc::new(Mutex::new(None::<Thread>));
        let sleeper = awake.clone();
        let nat = Nat::new(
            options,
            Arc::new(move || {
                if let Some(t) = &*lock(&sleeper) {
                    t.unpark();
                }
            }),
        );
        let network = Network { nat, counts: Counts::default() };
        Card { idle: Mutex::new(Some(network)), worker: Mutex::default(), awake }
    }
}

impl Backend for Card {
    fn kind(&self) -> u16 {
        1
    }

    fn class(&self) -> [u8; 3] {
        // Ethernet.
        [0x02, 0x00, 0x00]
    }

    fn features(&self) -> u64 {
        F_MAC | F_STATUS
    }

    fn config(&self) -> Vec<u8> {
        // The MAC address, the status (the link is up), then the pairs of
        // queues and the MTU, of which nothing is offered.
        let mut config = nat::GUEST_MAC.to_vec();
        config.extend([1, 0, 1, 0, 0, 0]);
        config
    }

    fn queues(&self) -> usize {
        2
    }

    fn start(&self, _features: u64, mut queues: Vec<Option<Queue>>) {
        let mut take = |index: usize| queues.get_mut(index).and_then(Option::take);
        let (Some(receive), Some(transmit)) = (take(RECEIVE), take(TRANSMIT)) else {
            return say(format_args!("galavm: net: the guest started the card without its queues"));
        };
        let Some(network) = lock(&self.idle).take() else { return };
        let stop = Arc::new(AtomicBool::new(false));
        let (stopped, awake) = (stop.clone(), self.awake.clone());
        // Its thread may not start: the router is then handed over by it.
        let (hand, taken) = channel();
        let work = move || {
            *lock(&awake) = Some(std::thread::current());
            // Sent right after the thread was made.
            let network = taken.recv().expect("the router");
            Serving { receive, transmit, network }.run(&stopped)
        };
        match std::thread::Builder::new().name("net".into()).spawn(work) {
            Ok(thread) => {
                let _ = hand.send(network);
                *lock(&self.worker) = Some(Worker { stop, thread });
            }
            Err(e) => {
                *lock(&self.idle) = Some(network);
                say(format_args!("galavm: net: no thread for it: {e}"));
            }
        }
    }

    fn notified(&self, _index: usize) {
        if let Some(w) = &*lock(&self.worker) {
            w.thread.thread().unpark();
        }
    }

    fn stop(&self) {
        let worker = lock(&self.worker).take();
        if let Some(w) = worker {
            w.stop.store(true, Ordering::Release);
            w.thread.thread().unpark();
            *lock(&self.idle) = w.thread.join().ok();
        }
    }
}

/// What went over the card, and how often its thread slept.
#[derive(Default)]
struct Counts {
    from_guest: u64,
    to_guest: u64,
    slept: u64,
}

/// The card's thread.
struct Serving {
    receive: Queue,
    transmit: Queue,
    network: Network,
}

impl Serving {
    fn run(mut self, stop: &AtomicBool) -> Network {
        self.ask(false);
        let mut last = Instant::now();
        while !stop.load(Ordering::Acquire) {
            if self.once() {
                last = Instant::now();
            } else if last.elapsed() < LINGER {
                std::hint::spin_loop();
            } else {
                self.ask(true);
                // New buffers matter only when there is something for them.
                if !self.transmit.waiting() && !(self.network.nat.stuck() && self.receive.waiting())
                {
                    self.network.counts.slept += 1;
                    std::thread::park_timeout(self.network.nat.due());
                }
                self.ask(false);
                last = Instant::now();
            }
        }
        say(format_args!(
            "galavm: net: {} frames from the machine, {} to it; {}; slept {} times",
            self.network.counts.from_guest,
            self.network.counts.to_guest,
            self.network.nat.report(),
            self.network.counts.slept
        ));
        self.network
    }

    fn ask(&mut self, on: bool) {
        self.receive.ask_for_notifications(on);
        self.transmit.ask_for_notifications(on);
    }

    /// Takes what the guest sent and gives it what there is for it:
    /// whether there was anything.
    fn once(&mut self) -> bool {
        let mut busy = false;
        for _ in 0..BURST {
            let Some(chain) = self.transmit.take() else { break };
            busy = true;
            let (_, frame) = split(&chain.reads, HEADER);
            let mut bytes = Vec::with_capacity(nat::FRAME);
            for (gpa, len) in frame {
                let whole = bytes.len() + len as usize <= nat::FRAME;
                let part = whole.then(|| self.transmit.ram().read(gpa, len.into())).flatten();
                bytes.extend(part.into_iter().flatten());
            }
            self.transmit.give_back(&chain, 0);
            self.network.counts.from_guest += 1;
            self.network.nat.from_guest(bytes);
        }
        if busy {
            self.transmit.signal();
        }
        busy |= self.network.nat.poll(self.receive.count());
        let before = self.network.counts.to_guest;
        while self.receive.waiting() {
            let Some(frame) = self.network.nat.to_guest() else { break };
            let Some(chain) = self.receive.take() else { break };
            busy = true;
            let mut bytes = vec![0; HEADER as usize];
            bytes[NUM_BUFFERS] = 1;
            bytes.extend(frame);
            let mut left = &bytes[..];
            for &(gpa, len) in &chain.writes {
                let (part, rest) = left.split_at(left.len().min(len as usize));
                let _ = self.receive.ram().write(gpa, part);
                left = rest;
            }
            // Cut off, if the guest's buffer was too small for it.
            self.receive.give_back(&chain, (bytes.len() - left.len()) as u32);
            self.network.counts.to_guest += 1;
        }
        if self.network.counts.to_guest != before {
            self.receive.signal();
        }
        busy
    }
}
