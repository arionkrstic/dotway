fn main() -> std::process::ExitCode {
    let mut raw: Vec<_> = std::env::args_os().skip(1).collect();
    let wait = if raw.len() >= 3 && raw[raw.len() - 2] == "--wait" {
        let id = raw.pop().unwrap();
        raw.pop();
        Some(id)
    } else {
        None
    };
    let connect = |ticket: &[u8]| match &wait {
        None => dotway_cloud::stdio(ticket),
        Some(id) => {
            let key = id.to_str().ok_or(std::io::ErrorKind::InvalidInput)?;
            dotway_cloud::wait_reply(ticket, key)?;
            println!("Dot replied. Read bridge_receipt for requestId {key}.");
            Ok(())
        }
    };
    let report = |error: std::io::Error| {
        use std::io::ErrorKind::*;
        let message = match (wait.is_some(), error.kind()) {
            (true, NotFound) => {
                "No matching request in this profile. Check the original requestId and profile. Don’t resend automatically."
            }
            (true, PermissionDenied) => "The request was rejected. Check its bridge_receipt.",
            (true, TimedOut) => {
                "Still waiting for Dot. Check bridge_receipt with the original requestId."
            }
            _ => {
                "Dot Way connection interrupted. Reconnect the MCP or ACP client and check any pending receipt before sending again."
            }
        };
        eprintln!("{message}");
        std::process::ExitCode::FAILURE
    };
    let args = raw.into_iter();
    let mut args = args.peekable();
    if args.peek().is_some_and(|a| a == "--profile") {
        args.next();
        let ticket = args
            .next()
            .and_then(|v| v.into_string().ok())
            .filter(|name| {
                args.next().is_none() && (name.starts_with("mcp-") || name.starts_with("acp-"))
            })
            .and_then(|name| {
                keyring::Entry::new("app.dotbridge.ipc", &name)
                    .ok()?
                    .get_password()
                    .ok()
            });
        let Some(ticket) = ticket else {
            eprintln!(
                "Dot Way profile unavailable. Check the profile name and the bridge connection in Dot Way."
            );
            return std::process::ExitCode::FAILURE;
        };
        return connect(ticket.as_bytes()).map_or_else(report, |_| std::process::ExitCode::SUCCESS);
    }
    let Some(path) = args
        .next()
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute() && args.next().is_none())
    else {
        eprintln!("usage: dotway-stdio ABSOLUTE_TICKET_PATH");
        return std::process::ExitCode::FAILURE;
    };
    let Ok(ticket) = std::fs::read(path) else {
        eprintln!("Couldn’t read the Dot Way ticket file.");
        return std::process::ExitCode::FAILURE;
    };
    if let Err(error) = connect(&ticket) {
        return report(error);
    }
    std::process::ExitCode::SUCCESS
}
