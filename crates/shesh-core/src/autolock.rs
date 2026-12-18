use std::time::Duration;

pub const GRACE_SECONDS: u64 = 45;

pub fn should_lock(idle: Duration, autolock_minutes: i64) -> bool {
    if autolock_minutes <= 0 {
        return false;
    }
    let minutes = autolock_minutes as u64;
    let deadline = minutes.saturating_mul(60).saturating_add(GRACE_SECONDS);
    idle.as_secs() >= deadline
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn never_lock_is_honoured() {
        assert!(!should_lock(secs(86_400), 0));
        assert!(!should_lock(secs(0), 0));
    }

    #[test]
    fn a_negative_setting_is_treated_as_never() {
        assert!(!should_lock(secs(86_400), -5));
    }

    #[test]
    fn a_fresh_session_is_never_locked() {
        assert!(!should_lock(secs(0), 1));
        assert!(!should_lock(secs(0), 30));
    }

    #[test]
    fn the_webview_timer_is_given_its_grace_first() {
        assert!(!should_lock(secs(300), 5));
        assert!(!should_lock(secs(300 + GRACE_SECONDS - 1), 5));
    }

    #[test]
    fn it_locks_once_the_grace_has_passed() {
        assert!(should_lock(secs(300 + GRACE_SECONDS), 5));
        assert!(should_lock(secs(300 + GRACE_SECONDS + 1), 5));
        assert!(should_lock(secs(86_400), 5));
    }

    #[test]
    fn every_offered_setting_behaves_the_same_way() {
        for minutes in [1_i64, 5, 15, 30, 2] {
            let limit = minutes as u64 * 60 + GRACE_SECONDS;
            assert!(
                !should_lock(secs(limit - 1), minutes),
                "{minutes}m locked one second early"
            );
            assert!(
                should_lock(secs(limit), minutes),
                "{minutes}m failed to lock on its deadline"
            );
        }
    }

    #[test]
    fn a_huge_stored_setting_cannot_wrap_into_an_instant_lock() {
        assert!(!should_lock(secs(u64::MAX / 2), i64::MAX));
        assert!(!should_lock(secs(86_400 * 365), i64::MAX));
    }
}
