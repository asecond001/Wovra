use std::{
    sync::mpsc::{SyncSender, sync_channel},
    thread::JoinHandle,
};

type Job<S> = Box<dyn FnOnce(&mut S) + Send>;

/// Serialises all writes to one store on a dedicated thread. Callers block until
/// their own job has finished, so a returned value means the commit is done.
pub struct WriteQueue<S> {
    jobs: Option<SyncSender<Job<S>>>,
    thread: Option<JoinHandle<S>>,
}

impl<S: Send + 'static> WriteQueue<S> {
    /// `depth` bounds waiting jobs; further callers wait instead of piling up.
    pub fn new(mut store: S, depth: usize) -> Self {
        let (tx, rx) = sync_channel::<Job<S>>(depth);
        let thread = std::thread::spawn(move || {
            for job in rx {
                job(&mut store);
            }
            store
        });
        Self { jobs: Some(tx), thread: Some(thread) }
    }

    /// Runs `f` on the writer thread. `None` if the writer has died.
    pub fn run<R: Send + 'static>(&self, f: impl FnOnce(&mut S) -> R + Send + 'static) -> Option<R> {
        let (tx, rx) = sync_channel(1);
        self.jobs
            .as_ref()?
            .send(Box::new(move |s| {
                let _ = tx.send(f(s));
            }))
            .ok()?;
        rx.recv().ok()
    }

    /// Finishes queued jobs and returns the store.
    pub fn close(mut self) -> Option<S> {
        self.jobs.take();
        self.thread.take()?.join().ok()
    }
}
