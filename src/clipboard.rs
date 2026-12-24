use std::hash::{BuildHasher, RandomState};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
use arboard::SetExtApple;
#[cfg(target_os = "linux")]
use arboard::SetExtLinux;
#[cfg(windows)]
use arboard::SetExtWindows;
use zeroize::{Zeroize, Zeroizing};

/// Keep the native handle alive: on Linux the copying process serves paste requests.
pub struct Clipboard {
    timeout: Duration,
    system: Option<arboard::Clipboard>,
    owned: Option<OwnedCopy>,
}

// Keep a per-copy keyed fingerprint instead of retaining a second plaintext copy.
struct OwnedCopy {
    key: RandomState,
    fingerprint: u64,
    started: Instant,
}

impl OwnedCopy {
    fn new(text: &str, started: Instant) -> Self {
        let key = RandomState::new();
        let fingerprint = key.hash_one(text);
        Self {
            key,
            fingerprint,
            started,
        }
    }

    fn remaining_at(&self, timeout: Duration, now: Instant) -> Duration {
        timeout.saturating_sub(now.duration_since(self.started))
    }

    // arboard has no atomic compare-and-clear. Check immediately before clearing.
    fn clear_if_owned(
        &self,
        current: Result<String, arboard::Error>,
        clear: impl FnOnce() -> Result<(), arboard::Error>,
    ) -> Result<bool, String> {
        let text = match current {
            Ok(text) => Zeroizing::new(text),
            Err(arboard::Error::ContentNotAvailable) => return Ok(false),
            Err(_) => return Err("Cannot verify clipboard contents; clear manually".into()),
        };
        if self.key.hash_one(text.as_str()) != self.fingerprint {
            return Ok(false);
        }
        clear().map_err(|_| "Cannot clear clipboard; clear manually")?;
        Ok(true)
    }
}

impl Clipboard {
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            system: None,
            owned: None,
        }
    }

    pub fn copy(&mut self, mut value: String) -> Result<(), String> {
        // A NUL can truncate native clipboard text, defeating the ownership check.
        if value.contains('\0') {
            value.zeroize();
            return Err("Cannot copy text containing a NUL character".into());
        }
        let system = match &mut self.system {
            Some(system) => system,
            None => self.system.insert(arboard::Clipboard::new().map_err(|_| {
                value.zeroize();
                "System clipboard unavailable"
            })?),
        };
        let copy = OwnedCopy::new(&value, Instant::now());
        let set = system.set();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let set = set.exclude_from_history();
        #[cfg(windows)]
        let set = set.exclude_from_monitoring();

        // Linux takes ownership of the buffer; other backends copy it into native storage.
        #[cfg(target_os = "linux")]
        let result = set.text(value);
        #[cfg(not(target_os = "linux"))]
        let result = set.text(Zeroizing::new(value).as_str());
        if result.is_err() {
            // Some backends write the text before applying privacy hints.
            let _ = copy.clear_if_owned(system.get_text(), || system.clear());
            return Err("Clipboard write failed; check the clipboard and clear manually".into());
        }
        self.owned = Some(copy);
        Ok(())
    }

    pub fn remaining(&self) -> Option<Duration> {
        self.owned
            .as_ref()
            .map(|copy| copy.remaining_at(self.timeout, Instant::now()))
    }

    pub fn tick(&mut self) -> Result<(), String> {
        if self.remaining() == Some(Duration::ZERO) {
            self.clear()?;
        }
        Ok(())
    }

    pub fn clear(&mut self) -> Result<(), String> {
        self.cleanup().map(|_| ())
    }

    fn cleanup(&mut self) -> Result<bool, String> {
        let (Some(copy), Some(system)) = (&self.owned, &mut self.system) else {
            return Ok(false);
        };
        let cleared = copy.clear_if_owned(system.get_text(), || system.clear())?;
        self.owned = None;
        Ok(cleared)
    }
}

impl Drop for Clipboard {
    fn drop(&mut self) {
        let _ = self.clear();
    }
}

pub async fn copy_once(value: String, timeout: Duration) -> Result<(), String> {
    let mut clipboard = Clipboard::new(timeout);
    let result = tokio::select! {
        // Register the interrupt handler before putting anything on the clipboard.
        biased;
        signal = tokio::signal::ctrl_c() => signal.map_err(|_| "Cannot listen for Ctrl+C".to_owned()),
        result = async {
            clipboard.copy(value)?;
            let expiry = tokio::time::sleep(timeout);
            eprintln!("Copied. Clearing in {timeout:?} if unchanged; press Ctrl+C to clear now.");
            expiry.await;
            Ok(())
        } => result,
    };
    result?;
    if clipboard.cleanup()? {
        eprintln!("Clipboard cleared.");
    } else {
        eprintln!("Clipboard changed; left untouched.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_preserves_replacement_text_and_non_text() {
        let copy = OwnedCopy::new("first", Instant::now());
        for current in [
            Ok("second".to_owned()),
            Err(arboard::Error::ContentNotAvailable),
        ] {
            let cleared = copy
                .clear_if_owned(current, || panic!("cleared replacement"))
                .unwrap();
            assert!(!cleared);
        }
    }

    #[test]
    fn exact_match_is_cleared_but_unreadable_clipboard_is_preserved() {
        let copy = OwnedCopy::new("first\n", Instant::now());
        let mut text = "first\n".to_owned();
        assert!(
            copy.clear_if_owned(Err(arboard::Error::ClipboardOccupied), || panic!(
                "cleared without checking"
            ))
            .is_err()
        );
        copy.clear_if_owned(Ok(text.clone()), || {
            text.clear();
            Ok(())
        })
        .unwrap();
        assert!(text.is_empty());
    }

    #[test]
    fn deadline_is_inclusive_and_countdown_never_underflows() {
        let start = Instant::now();
        let timeout = Duration::from_secs(30);
        let copy = OwnedCopy::new("first", start);
        let deadline = start + timeout;
        let step = Duration::from_millis(1);
        assert_eq!(copy.remaining_at(timeout, deadline - step), step);
        assert_eq!(copy.remaining_at(timeout, deadline), Duration::ZERO);
        assert_eq!(copy.remaining_at(timeout, deadline + step), Duration::ZERO);
    }
}
