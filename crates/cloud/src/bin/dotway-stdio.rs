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
        if ticket.is_some_and(|t| connect(t.as_bytes()).is_ok()) {
            return std::process::ExitCode::SUCCESS;
        }
        eprintln!("Allow local agents in Dot Way and check the profile name.");
        return std::process::ExitCode::FAILURE;
    }
    let Some(path) = args
        .next()
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute() && args.next().is_none())
    else {
        eprintln!("usage: dotway-stdio ABSOLUTE_TICKET_PATH");
        return std::process::ExitCode::FAILURE;
    };
    if std::fs::read(path)
        .and_then(|bytes| connect(&bytes))
        .is_err()
    {
        eprintln!("Dot Way connection unavailable");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
