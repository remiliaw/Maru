use std::{
    env,
    time::{Duration, SystemTime},
};
use tokio::time::Instant;

const DEFAULT_INTERVAL: Duration = Duration::from_secs(180);
const FIRST_RETRY: Duration = Duration::from_secs(5);
const MAX_RETRY: Duration = Duration::from_secs(300);
const WAKE_GAP: Duration = Duration::from_secs(10);

pub struct PollSchedule {
    interval: Duration,
    due: Instant,
    last_wall: SystemTime,
    retry: Duration,
}

impl PollSchedule {
    pub fn from_environment() -> Self {
        let interval = env::var("MARU_SYNC_SECONDS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|seconds| (1..=3600).contains(seconds))
            .map_or(DEFAULT_INTERVAL, Duration::from_secs);
        Self::new(interval, Instant::now(), SystemTime::now())
    }

    pub(super) fn new(interval: Duration, now: Instant, wall: SystemTime) -> Self {
        Self {
            interval,
            due: now + interval,
            last_wall: wall,
            retry: FIRST_RETRY,
        }
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    pub fn deadline(&self) -> Instant {
        self.due
    }

    pub fn is_due(&mut self, now: Instant, wall: SystemTime) -> bool {
        // Wall clock detects suspension even where Instant stops during sleep.
        if wall
            .duration_since(self.last_wall)
            .is_ok_and(|gap| gap >= WAKE_GAP)
        {
            self.due = now;
        }
        self.last_wall = wall;
        now >= self.due
    }

    pub fn completed(&mut self, now: Instant, successful: bool) -> Duration {
        let wait = if successful {
            self.retry = FIRST_RETRY;
            self.interval
        } else {
            let wait = self.retry;
            self.retry = (self.retry * 2).min(MAX_RETRY);
            wait
        };
        self.due = now + wait;
        wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnects_with_bounded_backoff_and_wakes_early() {
        let start = Instant::now();
        let wall = SystemTime::UNIX_EPOCH;
        let mut poll = PollSchedule::new(DEFAULT_INTERVAL, start, wall);
        assert!(!poll.is_due(start, wall));
        for seconds in [5, 10, 20, 40, 80, 160, 300, 300] {
            assert_eq!(poll.completed(start, false), Duration::from_secs(seconds));
        }
        assert!(!poll.is_due(start, wall));
        assert!(poll.is_due(start, wall + Duration::from_secs(90)));
        assert_eq!(poll.completed(start, true), DEFAULT_INTERVAL);
        assert!(poll.is_due(start + DEFAULT_INTERVAL, wall + Duration::from_secs(90)));
        assert_eq!(poll.completed(start, false), FIRST_RETRY);
    }
}
