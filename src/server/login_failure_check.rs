use crate::AlarmAuditType;
use hbb_common::get_time;
#[cfg(target_os = "windows")]
use hbb_common::tokio::sync::{Mutex as TokioMutex, OwnedMutexGuard};
use std::sync::Mutex;
#[cfg(target_os = "windows")]
use std::sync::Arc;

const OS_CREDENTIAL_LOGIN_TOTAL_IDLE_RESET_MS: i64 = 120 * 60 * 1_000;
const OS_CREDENTIAL_LOGIN_BACKOFF_BASE_SECONDS: i64 = 15;
const OS_CREDENTIAL_LOGIN_BACKOFF_MAX_SECONDS: i64 = 30 * 60;
const PASSWORD_LOGIN_BACKOFF_THRESHOLD: i32 = 20;
const PASSWORD_LOGIN_BACKOFF_BASE_SECONDS: i64 = 60;
const PASSWORD_LOGIN_BACKOFF_MAX_SECONDS: i64 = 30 * 60;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum FailureScope {
    Default,
    TerminalOsLogin,
}

pub(crate) struct OsCredentialPolicyDecision {
    pub allowed: bool,
    pub login_error: Option<String>,
    pub audit: Option<AlarmAuditType>,
}

#[derive(Copy, Clone, Debug, Default)]
struct OsCredentialFailureState {
    total_failures: i32,
    backoff_until_ms: Option<i64>,
    last_failure_ms: Option<i64>,
}

#[derive(Copy, Clone, Debug, Default)]
struct GlobalPasswordFailureState {
    consecutive_failures: i32,
    backoff_until_ms: Option<i64>,
}

lazy_static::lazy_static! {
    static ref OS_CREDENTIAL_LOGIN_FAILURE_STATE: Mutex<OsCredentialFailureState> =
        Mutex::new(OsCredentialFailureState::default());
    static ref GLOBAL_PASSWORD_FAILURE_STATE: Mutex<GlobalPasswordFailureState> =
        Mutex::new(GlobalPasswordFailureState::default());
}

#[cfg(target_os = "windows")]
lazy_static::lazy_static! {
    static ref OS_CREDENTIAL_LOGIN_MUTEX: Arc<TokioMutex<()>> = Arc::new(TokioMutex::new(()));
}

fn is_os_credential_scope(scope: FailureScope) -> bool {
    matches!(scope, FailureScope::TerminalOsLogin)
}

fn state_for_os_credential_scope(
    scope: FailureScope,
) -> Option<&'static Mutex<OsCredentialFailureState>> {
    if is_os_credential_scope(scope) {
        Some(&OS_CREDENTIAL_LOGIN_FAILURE_STATE)
    } else {
        None
    }
}

fn backoff_audit_type_for_scope(scope: FailureScope) -> Option<AlarmAuditType> {
    match scope {
        FailureScope::TerminalOsLogin => Some(AlarmAuditType::TerminalOsLoginBackoff),
        FailureScope::Default => None,
    }
}

fn os_credential_login_backoff_seconds(total_failures: i32) -> i64 {
    if total_failures <= 2 {
        return 0;
    }
    let exp = (total_failures - 3).min(7);
    let seconds = OS_CREDENTIAL_LOGIN_BACKOFF_BASE_SECONDS * (1_i64 << exp);
    seconds.min(OS_CREDENTIAL_LOGIN_BACKOFF_MAX_SECONDS)
}

fn normalize_backoff(state: &mut OsCredentialFailureState, now_ms: i64) {
    if let Some(until_ms) = state.backoff_until_ms {
        if until_ms <= now_ms {
            state.backoff_until_ms = None;
        }
    }
}

fn reset_totals_on_idle(state: &mut OsCredentialFailureState, now_ms: i64) {
    if let Some(last_ms) = state.last_failure_ms {
        if now_ms.saturating_sub(last_ms) >= OS_CREDENTIAL_LOGIN_TOTAL_IDLE_RESET_MS {
            state.total_failures = 0;
            state.backoff_until_ms = None;
            state.last_failure_ms = None;
        }
    }
}

fn allow_decision() -> OsCredentialPolicyDecision {
    OsCredentialPolicyDecision {
        allowed: true,
        login_error: None,
        audit: None,
    }
}

fn block_decision(
    login_error: String,
    alarm_type: Option<AlarmAuditType>,
) -> OsCredentialPolicyDecision {
    OsCredentialPolicyDecision {
        allowed: false,
        login_error: Some(login_error),
        audit: alarm_type,
    }
}

pub(crate) fn evaluate_os_credential_policy(
    scope: FailureScope,
    now_ms: i64,
) -> OsCredentialPolicyDecision {
    if !is_os_credential_scope(scope) {
        return allow_decision();
    }
    let Some(state_mutex) = state_for_os_credential_scope(scope) else {
        return allow_decision();
    };
    let mut state = state_mutex.lock().unwrap();
    reset_totals_on_idle(&mut state, now_ms);
    normalize_backoff(&mut state, now_ms);

    if let Some(until_ms) = state.backoff_until_ms {
        let remaining_ms = (until_ms - now_ms).max(0);
        let remaining_seconds = ((remaining_ms + 999) / 1_000).max(1);
        let seconds_label = if remaining_seconds == 1 {
            "second"
        } else {
            "seconds"
        };
        block_decision(
            format!(
                "Please try again in {} {}.",
                remaining_seconds, seconds_label
            ),
            backoff_audit_type_for_scope(scope),
        )
    } else {
        allow_decision()
    }
}

pub(crate) fn record_os_credential_failure(scope: FailureScope) {
    if !is_os_credential_scope(scope) {
        return;
    }
    let Some(state_mutex) = state_for_os_credential_scope(scope) else {
        return;
    };
    let mut state = state_mutex.lock().unwrap();
    let now_ms = get_time();
    reset_totals_on_idle(&mut state, now_ms);
    normalize_backoff(&mut state, now_ms);
    state.total_failures = state.total_failures.saturating_add(1);
    state.last_failure_ms = Some(now_ms);
    let backoff_seconds = os_credential_login_backoff_seconds(state.total_failures);
    if backoff_seconds > 0 {
        state.backoff_until_ms = Some(now_ms + backoff_seconds * 1_000);
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn try_acquire_os_credential_login_gate() -> Result<OwnedMutexGuard<()>, ()> {
    OS_CREDENTIAL_LOGIN_MUTEX
        .clone()
        .try_lock_owned()
        .map_err(|_| ())
}

fn global_password_backoff_seconds(consecutive_failures: i32) -> i64 {
    if consecutive_failures < PASSWORD_LOGIN_BACKOFF_THRESHOLD {
        return 0;
    }
    let exp = (consecutive_failures - PASSWORD_LOGIN_BACKOFF_THRESHOLD).min(5);
    let seconds = PASSWORD_LOGIN_BACKOFF_BASE_SECONDS * (1_i64 << exp);
    seconds.min(PASSWORD_LOGIN_BACKOFF_MAX_SECONDS)
}

pub(crate) fn check_global_password_backoff(now_ms: i64) -> Option<String> {
    let mut state = GLOBAL_PASSWORD_FAILURE_STATE.lock().unwrap();
    let until_ms = state.backoff_until_ms?;
    if until_ms <= now_ms {
        state.backoff_until_ms = None;
        return None;
    }
    let remaining_ms = until_ms
        .saturating_sub(now_ms)
        .min(PASSWORD_LOGIN_BACKOFF_MAX_SECONDS * 1_000);
    let remaining_seconds = ((remaining_ms + 999) / 1_000).max(1);
    let seconds_label = if remaining_seconds == 1 {
        "second"
    } else {
        "seconds"
    };
    Some(format!(
        "Please try again in {} {}.",
        remaining_seconds, seconds_label
    ))
}

pub(crate) fn record_global_password_failure(now_ms: i64) {
    let mut state = GLOBAL_PASSWORD_FAILURE_STATE.lock().unwrap();
    state.consecutive_failures = state.consecutive_failures.saturating_add(1);
    let backoff_seconds = global_password_backoff_seconds(state.consecutive_failures);
    if backoff_seconds > 0 {
        state.backoff_until_ms = Some(now_ms.saturating_add(backoff_seconds * 1_000));
    }
}

pub(crate) fn reset_global_password_failures() {
    let mut state = GLOBAL_PASSWORD_FAILURE_STATE.lock().unwrap();
    *state = GlobalPasswordFailureState::default();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clear_os_credential_failure_state(scope: FailureScope) {
        if let Some(state_mutex) = state_for_os_credential_scope(scope) {
            *state_mutex.lock().unwrap() = OsCredentialFailureState::default();
        }
    }

    #[test]
    fn os_credential_policy_prioritizes_backoff() {
        clear_os_credential_failure_state(FailureScope::TerminalOsLogin);
        let now_ms = get_time();
        for _ in 0..3 {
            record_os_credential_failure(FailureScope::TerminalOsLogin);
        }
        let decision = evaluate_os_credential_policy(FailureScope::TerminalOsLogin, now_ms);
        assert!(!decision.allowed);
        assert!(decision.login_error.is_some());
        clear_os_credential_failure_state(FailureScope::TerminalOsLogin);
    }

    #[test]
    fn global_password_backoff_blocks_after_20_failures_and_resets_on_success() {
        reset_global_password_failures();
        let now_ms = 1_000_000_i64;
        for _ in 0..19 {
            record_global_password_failure(now_ms);
        }
        assert!(check_global_password_backoff(now_ms).is_none());

        record_global_password_failure(now_ms);
        assert!(check_global_password_backoff(now_ms).is_some());
        assert!(check_global_password_backoff(now_ms + 60_000).is_none());

        record_global_password_failure(now_ms + 60_000);
        assert!(check_global_password_backoff(now_ms + 60_000 + 119_000).is_some());
        assert!(check_global_password_backoff(now_ms + 60_000 + 120_000).is_none());

        reset_global_password_failures();
        assert!(check_global_password_backoff(now_ms).is_none());
        record_global_password_failure(now_ms);
        assert!(check_global_password_backoff(now_ms).is_none());
        reset_global_password_failures();
    }

    #[test]
    fn global_password_backoff_caps_at_30_minutes() {
        assert_eq!(global_password_backoff_seconds(19), 0);
        assert_eq!(global_password_backoff_seconds(20), 60);
        assert_eq!(global_password_backoff_seconds(21), 120);
        assert_eq!(global_password_backoff_seconds(22), 240);
        assert_eq!(global_password_backoff_seconds(23), 480);
        assert_eq!(global_password_backoff_seconds(24), 960);
        assert_eq!(global_password_backoff_seconds(25), 1800);
        assert_eq!(global_password_backoff_seconds(100), 1800);
    }
}
