//! A small pool of threads for the per-packet crypto.
//!
//! Tasks are closures taken off one shared queue in the order they came. A
//! thread that waits for a particular task can run queued tasks itself instead
//! of sleeping, so waiting never leaves its core idle while work is queued.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

/// One unit of work for the pool.
pub(super) enum Task {
    Seal(super::send::SealTask),
    Open(super::receive::OpenTask),
    #[cfg(test)]
    Closure(Box<dyn FnOnce() + Send + 'static>),
}

impl Task {
    fn run(self) {
        match self {
            Task::Seal(task) => task.run(),
            Task::Open(task) => task.run(),
            #[cfg(test)]
            Task::Closure(task) => task(),
        }
    }
}

#[cfg(not(test))]
const _: () = assert!(core::mem::size_of::<Task>() <= 16);

pub(super) struct Pool {
    shared: Arc<Shared>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    size: usize,
}

struct Shared {
    queue: Mutex<Queue>,
    ready: Condvar,
}

struct Queue {
    tasks: VecDeque<Task>,
    stop: bool,
    /// Threads waiting for a task. A submit wakes one only when there is one,
    /// so a pool that is busy anyway takes new work without a system call.
    idle: usize,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        // Tasks run outside the lock, so a panicking task cannot leave the
        // queue half-changed; a poisoned lock still guards a sound queue.
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Pool {
    /// Starts `size` threads named `awg-crypto-N` that log nothing.
    #[cfg(test)]
    pub(super) fn new(size: usize) -> io::Result<Pool> {
        Pool::with_logger(size, super::device::Logger::new())
    }

    /// Starts `size` threads named `awg-crypto-N`, each logging Go's routine
    /// lines as `crypto worker N`, numbered from 1 as Go numbers its
    /// encryption and decryption workers (`device.go:397-401`).
    pub(super) fn with_logger(size: usize, logger: super::device::Logger) -> io::Result<Pool> {
        let pool = Pool {
            shared: Arc::new(Shared {
                queue: Mutex::new(Queue {
                    tasks: VecDeque::new(),
                    stop: false,
                    idle: 0,
                }),
                ready: Condvar::new(),
            }),
            threads: Mutex::new(Vec::with_capacity(size)),
            size,
        };
        for index in 0..size {
            let shared = Arc::clone(&pool.shared);
            let handle = std::thread::Builder::new()
                .name(format!("awg-crypto-{index}"))
                .spawn(move || {
                    let _routine =
                        super::device::Routine::start(logger, "crypto worker", Some(index + 1));
                    work(&shared);
                })?;
            // On an error above, dropping `pool` stops the threads started so far.
            pool.threads
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(handle);
        }
        Ok(pool)
    }

    /// Number of threads.
    pub(super) fn size(&self) -> usize {
        self.size
    }

    /// Queues `task` for the first free thread, waking one if any is asleep.
    pub(super) fn submit(&self, task: Task) {
        let wake = {
            let mut queue = self.shared.lock();
            queue.tasks.push_back(task);
            queue.idle > 0
        };
        if wake {
            self.shared.ready.notify_one();
        }
    }

    /// Runs the oldest queued task on the calling thread; `false` when the
    /// queue was empty.
    pub(super) fn run_one(&self) -> bool {
        let task = self.shared.lock().tasks.pop_front();
        match task {
            Some(task) => {
                task.run();
                true
            }
            None => false,
        }
    }

    /// Lets the threads finish what is queued, then stops them and waits for
    /// them. Returns the number of worker threads that panicked. Idempotent.
    pub(super) fn shutdown(&self) -> usize {
        self.shared.lock().stop = true;
        self.shared.ready.notify_all();
        let handles =
            std::mem::take(&mut *self.threads.lock().unwrap_or_else(PoisonError::into_inner));
        let mut panicked = 0usize;
        for handle in handles {
            // A task that panicked took only its own thread down (and a release
            // build aborts first); report the count so callers can log it.
            if handle.join().is_err() {
                panicked += 1;
            }
        }
        panicked
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn work(shared: &Shared) {
    loop {
        let task = {
            let mut queue = shared.lock();
            loop {
                if let Some(task) = queue.tasks.pop_front() {
                    break Some(task);
                }
                if queue.stop {
                    break None;
                }
                queue.idle += 1;
                queue = shared
                    .ready
                    .wait(queue)
                    .unwrap_or_else(PoisonError::into_inner);
                queue.idle -= 1;
            }
        };
        match task {
            Some(task) => task.run(),
            None => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn every_task_runs_once_and_shutdown_drains_the_queue() {
        let pool = Pool::new(3).unwrap();
        assert_eq!(pool.size(), 3);
        let count = Arc::new(AtomicUsize::new(0));
        for _ in 0..1000 {
            let count = Arc::clone(&count);
            pool.submit(Task::Closure(Box::new(move || {
                count.fetch_add(1, Ordering::Relaxed);
            })));
        }
        assert_eq!(pool.shutdown(), 0);
        assert_eq!(count.load(Ordering::Relaxed), 1000);
        assert_eq!(pool.shutdown(), 0);
    }

    #[test]
    fn shutdown_reports_panicked_worker_threads() {
        let pool = Pool::new(2).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        pool.submit(Task::Closure(Box::new(move || {
            let _ = tx.send(());
            panic!("simulated crypto worker panic");
        })));
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(pool.shutdown(), 1);
        assert_eq!(pool.shutdown(), 0);
    }

    #[test]
    fn a_waiting_thread_can_run_queued_tasks_itself() {
        let pool = Pool::new(0).unwrap();
        let ran = Arc::new(AtomicUsize::new(0));
        let task = Arc::clone(&ran);
        pool.submit(Task::Closure(Box::new(move || {
            task.fetch_add(1, Ordering::Relaxed);
        })));
        assert!(pool.run_one());
        assert!(!pool.run_one(), "the queue is empty now");
        assert_eq!(ran.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_task_for_a_sleeping_pool_wakes_a_thread() {
        let pool = Pool::new(2).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        for round in 0..3 {
            // Both threads asleep: only the submit's wake-up gets the task run.
            while pool.shared.lock().idle < 2 {
                std::thread::yield_now();
            }
            let sender = sender.clone();
            pool.submit(Task::Closure(Box::new(move || sender.send(round).unwrap())));
            assert_eq!(
                receiver.recv_timeout(std::time::Duration::from_secs(5)),
                Ok(round)
            );
        }
    }
}
