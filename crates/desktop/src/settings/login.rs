//! The Run entry is a command line, not a general-purpose executable path.
#[derive(Clone, Copy)]
pub(super) enum Request {
    Inspect,
    Initialize,
    Set(bool),
}

use Request::*;

trait RunValue {
    // Outer None means unreadable or unsupported; only inner None means absent.
    fn read(&self) -> Option<Option<String>>;
    fn write(&mut self, value: Option<&str>) -> Option<()>;
}

fn decode(bytes: &[u8]) -> Option<String> {
    let mut chunks = bytes.chunks_exact(2);
    let mut units: Vec<_> = chunks
        .by_ref()
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();
    if !chunks.remainder().is_empty() || units.pop() != Some(0) || units.contains(&0) {
        return None;
    }
    String::from_utf16(&units).ok()
}

fn old_copy(command: &str) -> bool {
    let Some(path) = command.strip_prefix('"').and_then(|p| p.strip_suffix('"')) else {
        return false;
    };
    let Some((drive, rest)) = path.split_once(':') else {
        return false;
    };
    if drive.len() != 1 || !drive.as_bytes()[0].is_ascii_alphabetic() {
        return false;
    }
    let Some(rest) = rest.strip_prefix(['\\', '/']) else {
        return false;
    };
    let mut parts = rest.rsplit(['\\', '/']);
    parts
        .next()
        .is_some_and(|p| p.eq_ignore_ascii_case("Dot Way.exe"))
        && parts
            .next()
            .is_some_and(|p| p.eq_ignore_ascii_case("Dot Way"))
        && parts.all(|p| {
            !p.is_empty()
                && !p.ends_with(['.', ' '])
                && !p.contains(['"', ':', '*', '?', '<', '>', '|'])
                && !p.chars().any(char::is_control)
        })
}

fn apply(run: &mut impl RunValue, exe: &str, request: Request) -> Option<bool> {
    let quoted = format!("\"{exe}\"");
    let current = run.read()?;
    let enabled = match current.as_deref() {
        None => false,
        Some(s) if s.eq_ignore_ascii_case(&quoted) => true,
        Some(s) if s.eq_ignore_ascii_case(exe) || old_copy(s) => false,
        Some(_) => return None,
    };
    let on = match request {
        Inspect => return Some(enabled),
        Initialize if current.is_some() => return Some(enabled),
        Initialize => true,
        Set(on) => on,
    };
    let desired = on.then_some(quoted.as_str());
    if current.as_deref() != desired {
        // Don't replace an entry that changed while deciding what to do.
        if run.read()? != current {
            return None;
        }
        run.write(desired)?;
        if run.read()?.as_deref() != desired {
            return None;
        }
    }
    Some(on)
}

#[cfg(windows)]
mod registry {
    use super::*;
    use std::io::ErrorKind;
    use winreg::{RegKey, enums::*};

    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const NAME: &str = "Dot Way";

    struct Login;

    impl RunValue for Login {
        fn read(&self) -> Option<Option<String>> {
            let result = RegKey::predef(HKEY_CURRENT_USER)
                .open_subkey_with_flags(RUN, KEY_QUERY_VALUE)
                .and_then(|key| key.get_raw_value(NAME));
            match result {
                Ok(value) if value.vtype == REG_SZ => decode(&value.bytes).map(Some),
                Err(e) if e.kind() == ErrorKind::NotFound => Some(None),
                _ => None,
            }
        }

        fn write(&mut self, value: Option<&str>) -> Option<()> {
            let user = RegKey::predef(HKEY_CURRENT_USER);
            if let Some(command) = value {
                let (key, _) = user.create_subkey_with_flags(RUN, KEY_SET_VALUE).ok()?;
                key.set_value(NAME, &command).ok()
            } else {
                let key = user.open_subkey_with_flags(RUN, KEY_SET_VALUE).ok()?;
                key.delete_value(NAME).ok()
            }
        }
    }

    pub(in crate::settings) fn startup(request: Request) -> Option<bool> {
        let exe = std::env::current_exe().ok()?;
        apply(&mut Login, exe.to_str()?, request)
    }
}

#[cfg(windows)]
pub(super) use registry::startup;

#[cfg(test)]
mod tests {
    use super::*;

    const EXE: &str = r"C:\用户\Zoë 🚀\Dot Way\Dot Way.exe";
    const OLD: &str = r#""D:\old debug\Dot Way\Dot Way.exe""#;

    #[derive(Default)]
    struct Fake {
        value: Option<String>,
        writes: usize,
        ignore: bool,
        unreadable: bool,
    }

    impl RunValue for Fake {
        fn read(&self) -> Option<Option<String>> {
            (!self.unreadable).then(|| self.value.clone())
        }

        fn write(&mut self, value: Option<&str>) -> Option<()> {
            self.writes += 1;
            if !self.ignore {
                self.value = value.map(String::from);
            }
            Some(())
        }
    }

    #[test]
    fn current_unquoted_install_can_be_repaired_without_automatic_writes() {
        let mut run = Fake {
            value: Some(EXE.to_ascii_lowercase()),
            ..Fake::default()
        };
        assert_eq!(apply(&mut run, EXE, Initialize), Some(false));
        assert_eq!(run.writes, 0);
        assert_eq!(apply(&mut run, EXE, Set(true)), Some(true));
        assert_eq!(
            apply(&mut run, &EXE.to_ascii_uppercase(), Inspect),
            Some(true)
        );
        assert_eq!(run.writes, 1);
    }

    #[test]
    fn stale_is_off_until_explicit_retarget() {
        let mut run = Fake {
            value: Some(OLD.into()),
            ..Fake::default()
        };
        assert_eq!(apply(&mut run, EXE, Inspect), Some(false));
        assert_ne!(apply(&mut run, EXE, Initialize), Some(true));
        assert_eq!(run.writes, 0);
        assert_eq!(apply(&mut run, EXE, Set(true)), Some(true));
        assert_eq!(run.value, Some(format!("\"{EXE}\"")));
        assert_eq!(apply(&mut run, EXE, Inspect), Some(true));
        assert_eq!(apply(&mut run, EXE, Set(true)), Some(true));
        assert_eq!(run.writes, 1);
        assert_eq!(apply(&mut run, EXE, Set(false)), Some(false));
        assert_eq!(run.value, None);
    }

    #[test]
    fn never_replace_other_commands() {
        for command in [
            r#""C:\other\Dot Way.exe""#,
            r#""C:\other\Dot Way\other.exe""#,
            r#""..\Dot Way\Dot Way.exe""#,
            r#""C:\..\Dot Way\Dot Way.exe""#,
            r#"C:\old\Dot Way\Dot Way.exe"#,
            r#""C:\old\Dot Way\Dot Way.exe" --flag"#,
            r#""C:\tool.exe" "C:\old\Dot Way\Dot Way.exe""#,
            r#"cmd /c "C:\old\Dot Way\Dot Way.exe""#,
            r#""C:\bad:stream\Dot Way\Dot Way.exe""#,
        ] {
            let mut run = Fake {
                value: Some(command.into()),
                ..Fake::default()
            };
            for change in [Inspect, Initialize, Set(true), Set(false)] {
                assert_eq!(apply(&mut run, EXE, change), None, "{command}");
            }
            assert_eq!(run.writes, 0);
        }
    }

    #[test]
    fn require_readable_value_and_confirm_both_changes() {
        let mut run = Fake {
            unreadable: true,
            ..Fake::default()
        };
        assert_eq!(apply(&mut run, EXE, Initialize), None);
        assert_eq!(run.writes, 0);
        run.unreadable = false;
        run.ignore = true;
        assert_eq!(apply(&mut run, EXE, Initialize), None);
        run.ignore = false;
        assert_eq!(apply(&mut run, EXE, Initialize), Some(true));
        run.ignore = true;
        assert_eq!(apply(&mut run, EXE, Set(false)), None);
    }

    #[test]
    fn only_one_terminated_utf16_string() {
        let mut bytes: Vec<_> = EXE.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode(&bytes), None);
        bytes.extend([0, 0]);
        assert_eq!(decode(&bytes).as_deref(), Some(EXE));
        bytes.push(0);
        assert_eq!(decode(&bytes), None);
        bytes.push(0);
        assert_eq!(decode(&bytes), None);
        assert_eq!(decode(&[0, 216, 0, 0]), None);
    }
}
