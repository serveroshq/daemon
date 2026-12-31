//! Blocking work that gives way to the customer's own: it runs on a
//! blocking thread at low CPU and disk priority, which that thread then
//! gives back. Priorities on Linux belong to the thread, so lowering them
//! on one of the runtime's own threads would slow every worker for good.

/// Runs `work` on a blocking thread at low priority. `None` if it panicked.
pub async fn run<T, F>(work: F) -> Option<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let _low = LowPriority::take();
        work()
    })
    .await
    .ok()
}

#[cfg(target_os = "linux")]
struct LowPriority {
    nice: i32,
    io: libc::c_long,
}

#[cfg(target_os = "linux")]
impl LowPriority {
    /// `IOPRIO_WHO_PROCESS`; with id 0 it means the calling thread.
    const WHO: libc::c_int = 1;
    /// The lowest best-effort level. Not the idle class, which gets no disk
    /// time at all while anything else on the machine wants some.
    const LOWEST_BEST_EFFORT: libc::c_int = (2 << 13) | 7;

    fn take() -> Self {
        unsafe {
            let before = Self {
                nice: libc::getpriority(libc::PRIO_PROCESS, 0),
                io: libc::syscall(libc::SYS_ioprio_get, Self::WHO, 0),
            };
            libc::setpriority(libc::PRIO_PROCESS, 0, 10);
            libc::syscall(libc::SYS_ioprio_set, Self::WHO, 0, Self::LOWEST_BEST_EFFORT);
            before
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for LowPriority {
    fn drop(&mut self) {
        unsafe {
            libc::setpriority(libc::PRIO_PROCESS, 0, self.nice);
            if self.io >= 0 {
                libc::syscall(libc::SYS_ioprio_set, Self::WHO, 0, self.io);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
struct LowPriority;

#[cfg(not(target_os = "linux"))]
impl LowPriority {
    fn take() -> Self {
        Self
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn work_runs_and_a_panic_is_contained() {
        assert_eq!(super::run(|| 2 + 2).await, Some(4));
        assert_eq!(super::run(|| -> i32 { panic!("no") }).await, None);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_runtime_thread_keeps_its_priority() {
        let nice = || unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        let before = nice();

        let during = super::run(nice).await.unwrap();

        assert_eq!(during, 10.max(before));
        assert_eq!(nice(), before);
    }
}
