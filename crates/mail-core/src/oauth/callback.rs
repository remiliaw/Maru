use super::OAuthError;
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use url::form_urlencoded;

fn parse(target: &str, expected: &str) -> Result<String, OAuthError> {
    let query = target.strip_prefix("/?").ok_or(OAuthError::Callback)?;
    let (mut state, mut code, mut error) = (None, None, None);
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        let slot = match name.as_ref() {
            "state" => &mut state,
            "code" => &mut code,
            "error" => &mut error,
            _ => continue,
        };
        if slot.replace(value).is_some() {
            return Err(OAuthError::Callback);
        }
    }
    if state.as_deref() != Some(expected) {
        return Err(OAuthError::State);
    }
    match (code, error.as_deref()) {
        (Some(code), None) if !code.is_empty() => Ok(code.into_owned()),
        (None, Some("access_denied")) => Err(OAuthError::Cancelled),
        _ => Err(OAuthError::Rejected),
    }
}

async fn target(socket: &mut TcpStream, host: &str) -> Option<String> {
    let mut reader = BufReader::new(socket.take(8193));
    let mut line = String::new();
    reader.read_line(&mut line).await.ok()?;
    let mut parts = line.split_ascii_whitespace();
    if parts.next()? != "GET" {
        return None;
    }
    let path = parts.next()?.to_owned();
    if !path.starts_with("/?") || parts.next()? != "HTTP/1.1" || parts.next().is_some() {
        return None;
    }
    let mut correct_host = false;
    loop {
        line.clear();
        reader.read_line(&mut line).await.ok()?;
        if line == "\r\n" {
            return correct_host.then_some(path);
        }
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("host") {
            if correct_host || value.trim() != host {
                return None;
            }
            correct_host = true;
        }
    }
}

pub(super) async fn receive(
    listener: TcpListener,
    state: &str,
    deadline: Duration,
) -> Result<String, OAuthError> {
    let host = listener
        .local_addr()
        .map_err(|_| OAuthError::Callback)?
        .to_string();
    timeout(deadline, async move {
        loop {
            let (mut stream, _) = listener.accept().await.map_err(|_| OAuthError::Callback)?;
            let Ok(Some(path)) = timeout(Duration::from_secs(2), target(&mut stream,&host)).await else {continue};
            let result = parse(&path,state);
            drop(listener);
            let response = if result.is_ok() {"200 OK"} else {"400 Bad Request"};
            let reply = format!("HTTP/1.1 {response}\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\nReturn to Maru to see the authorization result.");
            let _ = stream.write_all(reply.as_bytes()).await;
            return result;
        }
    }).await.map_err(|_| OAuthError::Timeout)?
}
