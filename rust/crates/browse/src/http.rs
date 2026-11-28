//! A tiny blocking HTTP/1.1 client with keep-alive connection pooling for the local relay.
//! The relay is always on loopback, so no TLS is needed, and reusing warm TCP sockets eliminates
//! per-call TCP setup/teardown overhead across rapid MCP tool calls.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_IDLE_CONNS: usize = 8;
const IDLE_TTL: Duration = Duration::from_secs(30);

struct IdleConn {
    authority: String,
    stream: TcpStream,
    idle_since: Instant,
}

static POOL: Mutex<Vec<IdleConn>> = Mutex::new(Vec::new());

fn take_pooled(authority: &str) -> Option<TcpStream> {
    let mut pool = POOL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let now = Instant::now();
    pool.retain(|entry| now.duration_since(entry.idle_since) < IDLE_TTL);
    let pos = pool.iter().rposition(|entry| entry.authority == authority)?;
    Some(pool.remove(pos).stream)
}

fn return_pooled(authority: String, stream: TcpStream) {
    if stream.set_read_timeout(None).is_err() {
        return;
    }
    let mut pool = POOL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let now = Instant::now();
    pool.retain(|entry| now.duration_since(entry.idle_since) < IDLE_TTL);
    if pool.len() >= MAX_IDLE_CONNS {
        pool.remove(0);
    }
    pool.push(IdleConn { authority, stream, idle_since: now });
}

/// Drops all idle keep-alive sockets (e.g. after stopping or restarting the relay).
pub fn clear_pool() {
    POOL.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clear();
}

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub enum Error {
    /// Nothing accepted the connection: the request was never sent.
    Unreachable(io::Error),
    /// The request may have reached the server.
    Io(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unreachable(e) | Error::Io(e) => e.fmt(f),
        }
    }
}

fn connect(authority: &str) -> Result<TcpStream, Error> {
    let addr = authority
        .to_socket_addrs()
        .map_err(Error::Unreachable)?
        .next()
        .ok_or_else(|| Error::Unreachable(io::Error::other("no address")))?;
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(Error::Unreachable)?;
    stream.set_nodelay(true).ok();
    Ok(stream)
}

fn build_head(authority: &str, method: &str, path: &str, headers: &[(&str, &str)], body_len: usize) -> String {
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\nAccept: application/json\r\n"
    );
    if !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("x-mybrowser-client-pid")) {
        head.push_str(&format!("X-MyBrowser-Client-Pid: {}\r\n", std::process::id()));
    }
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if method != "GET" {
        head.push_str(&format!("Content-Type: application/json\r\nContent-Length: {body_len}\r\n"));
    }
    head.push_str("\r\n");
    head
}

enum ReadOutcome {
    /// The server closed an idle keep-alive socket before sending any response bytes.
    StalePool,
    Err(io::Error),
}

fn send_and_read(
    authority: &str,
    mut stream: TcpStream,
    reused: bool,
    head: &[u8],
    body: &[u8],
    timeout: Option<Duration>,
) -> Result<Response, ReadOutcome> {
    if let Err(err) = stream.set_read_timeout(timeout) {
        return Err(if reused { ReadOutcome::StalePool } else { ReadOutcome::Err(err) });
    }
    if let Err(err) = stream.write_all(head).and_then(|_| stream.write_all(body)) {
        return Err(if reused { ReadOutcome::StalePool } else { ReadOutcome::Err(err) });
    }
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) if reused => return Err(ReadOutcome::StalePool),
        Ok(0) => return Err(ReadOutcome::Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty HTTP response"))),
        Err(err) if reused && matches!(err.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted | io::ErrorKind::UnexpectedEof) => {
            return Err(ReadOutcome::StalePool);
        }
        Err(err) => return Err(ReadOutcome::Err(err)),
        Ok(_) => {}
    }
    let status = line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| ReadOutcome::Err(io::Error::new(io::ErrorKind::InvalidData, "not an HTTP response")))?;
    let (mut length, mut chunked, mut server_close) = (None, false, false);
    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(ReadOutcome::Err)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            length = value.parse::<usize>().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.to_ascii_lowercase().contains("chunked");
        } else if name.eq_ignore_ascii_case("connection") {
            server_close = value.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("close"));
        }
    }
    let mut response_body = Vec::new();
    if chunked {
        loop {
            line.clear();
            reader.read_line(&mut line).map_err(ReadOutcome::Err)?;
            let size = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
                .map_err(|_| ReadOutcome::Err(io::Error::new(io::ErrorKind::InvalidData, "bad chunk")))?;
            if size == 0 {
                // Consume trailing headers / final CRLF so the stream is clean for keep-alive reuse.
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).map_err(ReadOutcome::Err)?;
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                break;
            }
            let start = response_body.len();
            response_body.resize(start + size, 0);
            reader.read_exact(&mut response_body[start..]).map_err(ReadOutcome::Err)?;
            line.clear();
            reader.read_line(&mut line).map_err(ReadOutcome::Err)?;
        }
    } else if let Some(length) = length {
        response_body.resize(length, 0);
        reader.read_exact(&mut response_body).map_err(ReadOutcome::Err)?;
    } else {
        server_close = true;
        reader.read_to_end(&mut response_body).map_err(ReadOutcome::Err)?;
    }
    let keep_alive = !server_close && (chunked || length.is_some()) && reader.buffer().is_empty();
    if keep_alive {
        return_pooled(authority.to_owned(), reader.into_inner());
    }
    Ok(Response { status, body: response_body })
}

pub fn request(
    endpoint: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Option<Duration>,
) -> Result<Response, Error> {
    let authority = endpoint.trim_start_matches("http://").trim_end_matches('/');
    let body = body.unwrap_or_default();
    let head = build_head(authority, method, path, headers, body.len());
    if let Some(pooled) = take_pooled(authority) {
        match send_and_read(authority, pooled, true, head.as_bytes(), body, timeout) {
            Ok(response) => return Ok(response),
            Err(ReadOutcome::StalePool) => {}
            Err(ReadOutcome::Err(err)) => return Err(Error::Io(err)),
        }
    }
    let stream = connect(authority)?;
    match send_and_read(authority, stream, false, head.as_bytes(), body, timeout) {
        Ok(response) => Ok(response),
        Err(ReadOutcome::Err(err)) => Err(Error::Io(err)),
        Err(ReadOutcome::StalePool) => Err(Error::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn reuses_keep_alive_connections_and_recovers_from_server_close() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let server_accepts = accepts.clone();
        let server = std::thread::spawn(move || {
            // Connection 1 handles two keep-alive requests, then closes.
            let (mut sock, _) = listener.accept().unwrap();
            server_accepts.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            for i in 0..2 {
                let _ = sock.read(&mut buf).unwrap();
                let body = format!("{{\"n\":{i}}}");
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(reply.as_bytes()).unwrap();
            }
            drop(sock);
            // Connection 2 handles one request after the first idle connection was closed by the server.
            let (mut sock2, _) = listener.accept().unwrap();
            server_accepts.fetch_add(1, Ordering::SeqCst);
            let _ = sock2.read(&mut buf).unwrap();
            let body = r#"{"n":2}"#;
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            sock2.write_all(reply.as_bytes()).unwrap();
        });

        let endpoint = format!("http://127.0.0.1:{port}");
        let r0 = request(&endpoint, "GET", "/a", &[], None, Some(Duration::from_secs(2))).unwrap();
        let r1 = request(&endpoint, "GET", "/b", &[], None, Some(Duration::from_secs(2))).unwrap();
        assert_eq!(r0.body, br#"{"n":0}"#);
        assert_eq!(r1.body, br#"{"n":1}"#);
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "second request should reuse the pooled socket");

        // Give the server a moment to drop the first socket so the pooled connection is stale.
        std::thread::sleep(Duration::from_millis(20));
        let r2 = request(&endpoint, "GET", "/c", &[], None, Some(Duration::from_secs(2))).unwrap();
        assert_eq!(r2.body, br#"{"n":2}"#);
        assert_eq!(accepts.load(Ordering::SeqCst), 2, "stale pooled socket should transparently reconnect");
        server.join().unwrap();
    }
}
