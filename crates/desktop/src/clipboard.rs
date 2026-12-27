use arboard::Clipboard;
#[cfg(target_os = "macos")]
use arboard::SetExtApple;
#[cfg(target_os = "linux")]
use arboard::SetExtLinux;
#[cfg(windows)]
use arboard::SetExtWindows;
use zeroize::Zeroizing;

// Keep the clipboard alive for Linux selection ownership.
#[derive(Default)]
pub(crate) struct Copies {
    board: Option<Clipboard>,
    secret: Option<Zeroizing<String>>,
    #[cfg(windows)]
    sequence: Option<std::num::NonZeroU32>,
}

// Forget ownership only after a verified replacement or successful erase.
fn reconcile(
    pending: &mut Option<Zeroizing<String>>,
    current: Result<&[u8], ()>,
    erase: impl FnOnce() -> Result<(), ()>,
) {
    if let (Some(expected), Ok(bytes)) = (pending.as_ref(), current)
        && (bytes != expected.as_bytes() || erase().is_ok())
    {
        *pending = None;
    }
}

impl Copies {
    pub fn put(&mut self, value: Zeroizing<String>, sensitive: bool) -> Result<(), ()> {
        if value.is_empty() || value.contains('\0') {
            return Err(());
        }
        // A failed sensitive write may leave either the old or the new text.
        // Resolve the old cleanup first so we never lose track of it.
        if sensitive && self.secret.is_some() {
            self.clear();
            if self.secret.is_some() {
                return Err(());
            }
        }
        if self.board.is_none() {
            self.board = Clipboard::new().ok();
        }
        let board = self.board.as_mut().ok_or(())?;
        let result = if sensitive {
            let set = board.set().exclude_from_history();
            #[cfg(windows)]
            let set = set.exclude_from_cloud().exclude_from_monitoring();
            set.text(value.as_str())
        } else {
            board.set_text(value.as_str())
        };
        if result.is_err() && !sensitive {
            return Err(());
        }
        // A platform can write the text but fail to set history exclusions.
        self.secret = sensitive.then_some(value);
        #[cfg(windows)]
        {
            self.sequence = clipboard_win::raw::seq_num();
        }
        if result.is_err() {
            self.clear();
            return Err(());
        }
        Ok(())
    }

    pub fn clear(&mut self) {
        if self.secret.is_none() {
            return;
        }
        #[cfg(windows)]
        {
            use clipboard_win::{Clipboard, raw};
            let Ok(_lock) = Clipboard::new_attempts(10) else {
                return;
            };
            let Some(sequence) = raw::seq_num() else {
                return;
            };
            if self.sequence != Some(sequence) {
                self.secret = None;
                return;
            }
            let mut bytes = Zeroizing::new(Vec::new());
            let current = raw::get_string(&mut bytes)
                .map(|_| bytes.as_slice())
                .map_err(|_| ());
            reconcile(&mut self.secret, current, || raw::empty().map_err(|_| ()));
        }
        #[cfg(not(windows))]
        if let Some(board) = self.board.as_mut() {
            let text = board.get_text().map(Zeroizing::new);
            let current = text.as_ref().map(|s| s.as_bytes()).map_err(|_| ());
            reconcile(&mut self.secret, current, || board.clear().map_err(|_| ()));
        }
    }
}

impl Drop for Copies {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_and_erase_failures_leave_cleanup_retryable() {
        let mut pending = Some(Zeroizing::new(String::from("fixture")));
        reconcile(&mut pending, Err(()), || panic!("unverified erase"));
        assert!(pending.is_some());
        reconcile(&mut pending, Ok(b"fixture"), || Err(()));
        assert!(pending.is_some());
        let mut erased = false;
        reconcile(&mut pending, Ok(b"fixture"), || {
            erased = true;
            Ok(())
        });
        assert!(erased && pending.is_none());
    }

    #[test]
    fn replacement_ends_cleanup_even_if_original_text_returns() {
        let mut pending = Some(Zeroizing::new(String::from("fixture")));
        reconcile(&mut pending, Ok(b"other"), || panic!("replacement erased"));
        assert!(pending.is_none());
        reconcile(&mut pending, Ok(b"fixture"), || panic!("stale erase"));
    }
}
