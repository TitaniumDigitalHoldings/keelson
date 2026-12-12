//! A minimal HTTP/1.1 client for the update repositories.
//!
//! It does only what the updater needs: `GET` for metadata and images and
//! `PUT` for the signed version manifest, over plain TCP, one request per
//! connection, a byte cap on every response, a timeout on every socket
//! operation and a deadline on the whole request. Plain HTTP is enough
//! because Uptane does not trust the transport: every byte is checked against
//! signed metadata before it is used, and the manifest is signed (DECISIONS
//! D22, D30).

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Largest status line plus headers accepted from a server.
const MAX_HEAD_BYTES: usize = 16 * 1024;

/// Why a request failed.
#[derive(Debug)]
pub enum HttpError {
    /// The URL is not `http://host[:port][/path]`.
    BadUrl(String),
    /// The server answered 404.
    NotFound,
    /// The server answered with another status than 200 or 404.
    Status(u16),
    /// The response broke the protocol or a limit.
    BadResponse(&'static str),
    /// The request took longer than its deadline (slow retrieval).
    Deadline,
    /// The connection failed.
    Io(io::Error),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadUrl(url) => write!(f, "not an http:// URL: {url}"),
            Self::NotFound => f.write_str("not found (404)"),
            Self::Status(code) => write!(f, "server answered {code}"),
            Self::BadResponse(what) => write!(f, "bad response: {what}"),
            Self::Deadline => f.write_str("the download took longer than allowed"),
            Self::Io(error) => write!(f, "connection failed: {error}"),
        }
    }
}

impl std::error::Error for HttpError {}

impl From<io::Error> for HttpError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Deadline,
            _ => Self::Io(error),
        }
    }
}

/// A base URL that files are fetched under, such as `http://10.0.2.2:8080/director`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    host: String,
    port: u16,
    path: String,
    timeout: Duration,
}

impl Endpoint {
    /// Parses `http://host[:port][/path]`. Each socket operation times out
    /// after `timeout`, and a whole request after ten times that.
    ///
    /// # Errors
    ///
    /// [`HttpError::BadUrl`] for anything else, including `https://`.
    pub fn parse(url: &str, timeout: Duration) -> Result<Self, HttpError> {
        let bad = || HttpError::BadUrl(url.to_owned());
        let rest = url.strip_prefix("http://").ok_or_else(bad)?;
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, port.parse().map_err(|_| bad())?),
            None => (authority, 80),
        };
        if host.is_empty() || host.contains(['@', ' ']) {
            return Err(bad());
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            path: match path.trim_end_matches('/') {
                "" => String::new(),
                trimmed => format!("/{trimmed}"),
            },
            timeout,
        })
    }

    /// Requests `name` under this endpoint and returns its body, cut off
    /// after `limit` bytes. A caller that needs to notice an over-long
    /// response asks for one byte more than it accepts. One deadline covers
    /// the whole request: connecting, sending, the headers and the body.
    ///
    /// # Errors
    ///
    /// [`HttpError::NotFound`] for 404, and the other variants for failures.
    pub fn get(&self, name: &str, limit: u64) -> Result<Body, HttpError> {
        let (reader, head) = self.send("GET", name, None)?;
        match head.status {
            200 => {}
            404 => return Err(HttpError::NotFound),
            other => return Err(HttpError::Status(other)),
        }
        let limit = head
            .content_length
            .map_or(limit, |length| length.min(limit));
        Ok(Body {
            reader: reader.take(limit),
        })
    }

    /// Sends `body`, a JSON document, to `name` under this endpoint with
    /// `PUT`, as a vehicle sends its version manifest to the Director. Any
    /// 2xx answer is success; its body is not read. The same deadline as
    /// [`Endpoint::get`] covers the whole request.
    ///
    /// # Errors
    ///
    /// [`HttpError::NotFound`] for 404, [`HttpError::Status`] for any other
    /// answer, and the other variants for failures.
    pub fn put(&self, name: &str, body: &[u8]) -> Result<(), HttpError> {
        let (_, head) = self.send("PUT", name, Some(body))?;
        match head.status {
            200..=299 => Ok(()),
            404 => Err(HttpError::NotFound),
            other => Err(HttpError::Status(other)),
        }
    }

    /// Connects, sends one request and reads the status line and headers,
    /// all within one deadline.
    fn send(
        &self,
        method: &str,
        name: &str,
        body: Option<&[u8]>,
    ) -> Result<(BufReader<Timed>, Head), HttpError> {
        let deadline = Instant::now()
            .checked_add(self.timeout.saturating_mul(10))
            .ok_or(HttpError::Deadline)?;
        let address = (self.host.as_str(), self.port)
            .to_socket_addrs()?
            .next()
            .ok_or(HttpError::BadResponse("host name did not resolve"))?;
        let stream = TcpStream::connect_timeout(&address, self.timeout)?;
        let mut stream = Timed {
            stream,
            deadline,
            timeout: self.timeout,
        };
        let mut request = format!(
            "{method} {}/{} HTTP/1.1\r\nHost: {}:{}\r\n",
            self.path,
            encode_path(name),
            self.host,
            self.port
        );
        if let Some(body) = body {
            request.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        request.push_str("Connection: close\r\n\r\n");
        stream.write_all(request.as_bytes())?;
        if let Some(body) = body {
            stream.write_all(body)?;
        }

        let mut reader = BufReader::new(stream);
        let head = read_head(&mut reader)?;
        Ok((reader, head))
    }
}

/// The body of a response.
#[derive(Debug)]
pub struct Body {
    reader: io::Take<BufReader<Timed>>,
}

impl Body {
    /// Reads the whole body into memory.
    ///
    /// # Errors
    ///
    /// As for [`Read::read`].
    pub fn into_bytes(mut self) -> Result<Vec<u8>, HttpError> {
        let mut bytes = Vec::new();
        self.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buf)
    }
}

/// A connection whose every read and write waits at most `timeout`, and no
/// later than `deadline` in total (slow retrieval, Uptane 4.3.2).
#[derive(Debug)]
struct Timed {
    stream: TcpStream,
    deadline: Instant,
    timeout: Duration,
}

impl Timed {
    /// How long the next operation may wait.
    fn allowance(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .map(|left| left.min(self.timeout))
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let allowance = self.allowance()?;
        self.stream.set_read_timeout(Some(allowance))?;
        self.stream.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let allowance = self.allowance()?;
        self.stream.set_write_timeout(Some(allowance))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

struct Head {
    status: u16,
    content_length: Option<u64>,
}

fn read_head(reader: &mut impl BufRead) -> Result<Head, HttpError> {
    let mut budget = MAX_HEAD_BYTES;
    let status_line = read_line(reader, &mut budget)?;
    let mut parts = status_line.split(' ');
    let version = parts.next().unwrap_or_default();
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpError::BadResponse("not an HTTP/1 status line"));
    }
    let status = parts
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or(HttpError::BadResponse("no status code"))?;

    let mut content_length = None;
    loop {
        let line = read_line(reader, &mut budget)?;
        if line.is_empty() {
            return Ok(Head {
                status,
                content_length,
            });
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(HttpError::BadResponse("header line without a colon"))?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(HttpError::BadResponse("two Content-Length headers"));
            }
            content_length = Some(
                value
                    .parse()
                    .map_err(|_| HttpError::BadResponse("Content-Length is not a number"))?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpError::BadResponse("Transfer-Encoding is not supported"));
        }
    }
}

/// Reads one CRLF-terminated line, charging its length to `budget`.
fn read_line(reader: &mut impl BufRead, budget: &mut usize) -> Result<String, HttpError> {
    let mut line = Vec::new();
    let limit = u64::try_from(*budget).unwrap_or(u64::MAX);
    reader.take(limit).read_until(b'\n', &mut line)?;
    *budget = budget.saturating_sub(line.len());
    let line = line
        .strip_suffix(b"\r\n")
        .ok_or(HttpError::BadResponse("headers too long or cut short"))?;
    String::from_utf8(line.to_vec()).map_err(|_| HttpError::BadResponse("header is not UTF-8"))
}

/// Percent-encodes everything in a path except unreserved characters and `/`.
fn encode_path(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// Serves one connection with `response` and returns the request it got.
    fn serve_once(response: &'static [u8]) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/repo", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            while !request.ends_with(b"\r\n\r\n") {
                reader.read_until(b'\n', &mut request).unwrap();
            }
            // The client may hang up early on purpose; that is not a server failure.
            let _ = stream.write_all(response);
            String::from_utf8(request).unwrap()
        });
        (url, handle)
    }

    fn endpoint(url: &str) -> Endpoint {
        Endpoint::parse(url, Duration::from_secs(5)).unwrap()
    }

    #[test]
    fn parses_host_port_and_path() {
        let e = endpoint("http://192.168.122.1:8080/director/");
        assert_eq!(
            (e.host.as_str(), e.port, e.path.as_str()),
            ("192.168.122.1", 8080, "/director")
        );
        let e = endpoint("http://repo.example");
        assert_eq!(
            (e.host.as_str(), e.port, e.path.as_str()),
            ("repo.example", 80, "")
        );
    }

    #[test]
    fn refuses_other_schemes_and_bad_ports() {
        for url in [
            "https://a/b",
            "ftp://a",
            "http://a:99999/",
            "http://:80/",
            "http://u@a/",
        ] {
            assert!(
                Endpoint::parse(url, Duration::from_secs(1)).is_err(),
                "{url}"
            );
        }
    }

    #[test]
    fn fetches_a_body_and_sends_a_well_formed_request() {
        let (url, server) = serve_once(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        let body = endpoint(&url)
            .get("timestamp.json", 100)
            .unwrap()
            .into_bytes()
            .unwrap();
        assert_eq!(body, b"hello");
        let request = server.join().unwrap();
        assert!(
            request.starts_with("GET /repo/timestamp.json HTTP/1.1\r\n"),
            "{request}"
        );
    }

    #[test]
    fn stops_reading_at_the_limit() {
        let (url, _server) = serve_once(b"HTTP/1.0 200 OK\r\n\r\n0123456789");
        let body = endpoint(&url)
            .get("snapshot.json", 4)
            .unwrap()
            .into_bytes()
            .unwrap();
        assert_eq!(body, b"0123");
    }

    #[test]
    fn reports_not_found_and_other_statuses() {
        let (url, _server) = serve_once(b"HTTP/1.0 404 Not Found\r\n\r\n");
        assert!(matches!(
            endpoint(&url).get("2.root.json", 10),
            Err(HttpError::NotFound)
        ));
        let (url, _server) = serve_once(b"HTTP/1.0 500 Oops\r\n\r\n");
        assert!(matches!(
            endpoint(&url).get("x", 10),
            Err(HttpError::Status(500))
        ));
    }

    #[test]
    fn refuses_chunked_and_endless_headers() {
        let (url, _server) = serve_once(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert!(matches!(
            endpoint(&url).get("x", 10),
            Err(HttpError::BadResponse(_))
        ));
        let huge: &'static [u8] = Box::leak(
            [
                b"HTTP/1.0 200 OK\r\nX: ".as_slice(),
                &[b'a'; 20_000],
                b"\r\n\r\n",
            ]
            .concat()
            .into_boxed_slice(),
        );
        let (url, _server) = serve_once(huge);
        assert!(matches!(
            endpoint(&url).get("x", 10),
            Err(HttpError::BadResponse(_))
        ));
    }

    #[test]
    fn a_server_that_drips_its_headers_hits_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/repo", listener.local_addr().unwrap());
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            for byte in b"HTTP/1.0 200 OK\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n" {
                if stream.write_all(&[*byte]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        // Each byte comes well within the 100 ms timeout; the 1 s deadline still holds.
        let endpoint = Endpoint::parse(&url, Duration::from_millis(100)).unwrap();
        let started = Instant::now();
        let result = endpoint.get("timestamp.json", 100);
        assert!(matches!(result, Err(HttpError::Deadline)), "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn encodes_names_so_they_stay_one_path() {
        assert_eq!(encode_path("ecu/dash v2.img"), "ecu/dash%20v2.img");
        assert_eq!(encode_path("a?b#c"), "a%3Fb%23c");
    }
}
