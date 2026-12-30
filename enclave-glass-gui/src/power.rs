//! Keeps an idle window at zero GPU work.
//!
//! The window draws only when something wakes it: input, a new scene from `enclave-ui-client`, a
//! decoded picture, or a timer that a visible change asked for. The once-a-second `tick` that lets
//! `enclave-ui-client` poll its socket runs on its own thread, because it changes nothing on the
//! screen by itself.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// Shortest time between timed redraws of a window that is not in use.
const UNFOCUSED_REDRAW_FLOOR: Duration = Duration::from_millis(250);

/// How long a minimized window may still get frames that were already on their way. A frame after
/// that means the window is on the screen again.
const MINIMIZE_SETTLE: Duration = Duration::from_millis(1500);

/// Time between two ticks of a window that is in view, and of one that is not. The slow one still
/// lets `enclave-ui-client` see new messages.
pub const TICK: Duration = Duration::from_secs(1);
pub const HIDDEN_TICK: Duration = Duration::from_secs(15);

/// What the window is doing, as far as this process can tell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WindowActivity {
    #[default]
    Focused,
    Unfocused,
    Hidden,
}

/// When to redraw for a timer that wants to fire after `requested`. `None` stops the timer until
/// the window is seen again.
pub fn redraw_wait(activity: WindowActivity, requested: Duration) -> Option<Duration> {
    match activity {
        WindowActivity::Focused => Some(requested),
        WindowActivity::Unfocused => Some(requested.max(UNFOCUSED_REDRAW_FLOOR)),
        WindowActivity::Hidden => None,
    }
}

/// Follows focus and the minimize button.
///
/// Wayland does not tell a client that it is minimized. The compositor stops asking for frames
/// instead, so getting one a while later means that the window is back.
#[derive(Debug, Default)]
pub struct ActivityTracker {
    minimized_at: Option<Instant>,
    focused: bool,
}

impl ActivityTracker {
    pub fn minimized(&mut self, now: Instant) {
        self.minimized_at = Some(now);
    }

    pub fn is_minimized(&self) -> bool {
        self.minimized_at.is_some()
    }

    /// Call it once per frame. `pointer_active` is any pointer movement or button.
    pub fn frame(&mut self, now: Instant, focused: bool, pointer_active: bool) -> WindowActivity {
        let gained_focus = focused && !self.focused;
        self.focused = focused;
        if let Some(at) = self.minimized_at {
            if gained_focus || pointer_active || now.saturating_duration_since(at) > MINIMIZE_SETTLE {
                self.minimized_at = None;
            }
        }
        if self.minimized_at.is_some() {
            WindowActivity::Hidden
        } else if focused {
            WindowActivity::Focused
        } else {
            WindowActivity::Unfocused
        }
    }
}

struct BeatState {
    interval: Duration,
    stop: bool,
}

/// Runs a function at a fixed interval on its own thread, without waking the window.
pub struct Heartbeat {
    shared: Arc<(Mutex<BeatState>, Condvar)>,
}

fn lock(m: &Mutex<BeatState>) -> MutexGuard<'_, BeatState> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Heartbeat {
    pub fn start(interval: Duration, mut beat: impl FnMut() + Send + 'static) -> std::io::Result<Self> {
        let shared = Arc::new((Mutex::new(BeatState { interval, stop: false }), Condvar::new()));
        let state = Arc::clone(&shared);
        thread::Builder::new().name("encl-heartbeat".into()).spawn(move || {
            let (mutex, changed) = &*state;
            loop {
                let last = Instant::now();
                let mut guard = lock(mutex);
                loop {
                    if guard.stop {
                        return;
                    }
                    let wait = guard.interval.saturating_sub(last.elapsed());
                    if wait.is_zero() {
                        break;
                    }
                    guard = changed.wait_timeout(guard, wait).unwrap_or_else(PoisonError::into_inner).0;
                }
                drop(guard);
                beat();
            }
        })?;
        Ok(Self { shared })
    }

    /// Counts from the last beat, so a shorter interval may beat at once.
    pub fn set_interval(&self, interval: Duration) {
        let mut state = lock(&self.shared.0);
        if state.interval != interval {
            state.interval = interval;
            self.shared.1.notify_all();
        }
    }
}

impl Drop for Heartbeat {
    /// The thread is not joined: it may be writing to a pipe that nobody reads any more.
    fn drop(&mut self) {
        lock(&self.shared.0).stop = true;
        self.shared.1.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn redraw_timers_slow_down_unfocused_and_stop_hidden() {
        let fast = Duration::from_millis(66);
        assert_eq!(redraw_wait(WindowActivity::Focused, fast), Some(fast));
        assert_eq!(redraw_wait(WindowActivity::Unfocused, fast), Some(UNFOCUSED_REDRAW_FLOOR));
        let slow = Duration::from_secs(5);
        assert_eq!(redraw_wait(WindowActivity::Unfocused, slow), Some(slow));
        assert_eq!(redraw_wait(WindowActivity::Hidden, slow), None);
    }

    #[test]
    fn minimized_window_is_hidden_until_it_is_used_or_drawn_again() {
        let t0 = Instant::now();
        let ms = |n| t0 + Duration::from_millis(n);
        let mut a = ActivityTracker::default();
        assert_eq!(a.frame(t0, true, false), WindowActivity::Focused);
        a.minimized(t0);
        // The frame that was on its way, with and without the loss of focus.
        assert_eq!(a.frame(ms(16), true, false), WindowActivity::Hidden);
        assert_eq!(a.frame(ms(30), false, false), WindowActivity::Hidden);
        // Restored by the task bar.
        assert_eq!(a.frame(ms(60), true, false), WindowActivity::Focused);
        // Restored without focus: the compositor asks for frames again.
        a.minimized(ms(100));
        assert_eq!(a.frame(ms(120), false, false), WindowActivity::Hidden);
        assert_eq!(a.frame(ms(5000), false, false), WindowActivity::Unfocused);
        // A compositor that ignores the request keeps the window in use.
        a.minimized(ms(6000));
        assert_eq!(a.frame(ms(6010), false, true), WindowActivity::Unfocused);
    }

    #[test]
    fn heartbeat_beats_slows_down_and_stops() {
        let count = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&count);
        let beat = Heartbeat::start(Duration::from_millis(5), move || {
            c.fetch_add(1, Ordering::SeqCst);
        })
        .expect("thread");
        let deadline = Instant::now() + Duration::from_secs(5);
        while count.load(Ordering::SeqCst) < 3 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(count.load(Ordering::SeqCst) >= 3);
        beat.set_interval(Duration::from_secs(600));
        thread::sleep(Duration::from_millis(40));
        let slow = count.load(Ordering::SeqCst);
        thread::sleep(Duration::from_millis(60));
        assert_eq!(count.load(Ordering::SeqCst), slow);
        beat.set_interval(Duration::from_millis(5));
        let deadline = Instant::now() + Duration::from_secs(5);
        while count.load(Ordering::SeqCst) == slow && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(count.load(Ordering::SeqCst) > slow);
        drop(beat);
        thread::sleep(Duration::from_millis(40));
        let stopped = count.load(Ordering::SeqCst);
        thread::sleep(Duration::from_millis(40));
        assert_eq!(count.load(Ordering::SeqCst), stopped);
    }
}
