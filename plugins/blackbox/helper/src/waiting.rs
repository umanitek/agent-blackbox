//! Sockets that wait outside the call: every read, write and accept is non-blocking, and the waiting is done by
//! `poll`. The proxies and the resolver ([`crate::egress::serve`], [`crate::dns`]) use nothing else.
//!
//! WHY (BB-389): when a copy of a socket is closed (a `try_clone`, or the copy a program this process starts holds
//! until it runs) while anything lists its owner's sockets (lsof, netstat, this helper's own reader), macOS marks the
//! socket as draining, for good and for every copy. From then on each call that would wait inside it fails at once
//! with EBADF, and connections accepted from it are marked too: an agent's port still answered and then carried
//! nothing. Data that is there still moves, and `poll` still waits, so a socket used this way works marked or not.
//! WHY not "try again after EBADF": a send that waited may have sent a part and says only EBADF, so the retry sends it
//! twice. WHY not close-on-fork: macOS 26 drops the flag and says it set it.
//!
//! Usage:
//! ```text
//! let (stream, _) = waiting::accept(&listener)?;              // waits as long as it takes
//! let mut stream = waiting::Stream::new(stream)?;
//! stream.read_wait(Some(Duration::from_secs(10)));            // past it a read answers TimedOut
//! let mut other_way = stream.clone();                         // the same descriptor, never a duplicate
//! ```

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Waits until *socket* is ready for *events*, at most *wait* (None: as long as it takes); [`ErrorKind::TimedOut`] past it.
/// A socket that failed or was closed by its peer is ready too: the call that follows says which.
fn ready(socket: &impl AsRawFd, events: libc::c_short, wait: Option<Duration>) -> io::Result<()> {
    let until = wait.map(|wait| Instant::now() + wait);
    loop {
        // Rounded up: a wait of less than a millisecond must not become a loop that never waits.
        let left = until.map_or(-1, |until| until.saturating_duration_since(Instant::now()).as_micros().div_ceil(1000).min(i32::MAX as u128) as i32);
        let mut asked = libc::pollfd { fd: socket.as_raw_fd(), events, revents: 0 };
        // SAFETY: one pollfd, and its count is 1.
        match unsafe { libc::poll(&mut asked, 1, left) } {
            0 => return Err(ErrorKind::TimedOut.into()),
            1.. => return Ok(()),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() != ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

/// Does *call* on the non-blocking *socket* once it is ready, however often it turns out not to be.
fn when_ready<T>(socket: &impl AsRawFd, events: libc::c_short, wait: Option<Duration>, mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        ready(socket, events, wait)?;
        match call() {
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => continue,
            result => return result,
        }
    }
}

/// The next connection of *listener*, which must be non-blocking ([`TcpListener::set_nonblocking`]).
pub fn accept(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    when_ready(listener, libc::POLLIN, None, || listener.accept())
}

/// The next datagram of *socket*, which must be non-blocking, within *wait*.
pub fn recv_from(socket: &UdpSocket, buffer: &mut [u8], wait: Option<Duration>) -> io::Result<(usize, SocketAddr)> {
    when_ready(socket, libc::POLLIN, wait, || socket.recv_from(buffer))
}

/// Sends *datagram* to *to* from *socket*, which must be non-blocking, within *wait*.
pub fn send_to(socket: &UdpSocket, datagram: &[u8], to: SocketAddr, wait: Option<Duration>) -> io::Result<usize> {
    when_ready(socket, libc::POLLOUT, wait, || socket.send_to(datagram, to))
}

/// A TCP connection. Clones share its one descriptor (closed with the last of them) and each has its own bounds.
#[derive(Debug, Clone)]
pub struct Stream {
    socket: Arc<TcpStream>,
    read_wait: Option<Duration>,
    write_wait: Option<Duration>,
}

impl Stream {
    /// *socket* made non-blocking, with no bound on a read or a write yet.
    pub fn new(socket: TcpStream) -> io::Result<Stream> {
        socket.set_nonblocking(true)?;
        Ok(Stream { socket: Arc::new(socket), read_wait: None, write_wait: None })
    }

    /// How long one read may wait (None: as long as it takes).
    pub fn read_wait(&mut self, wait: Option<Duration>) {
        self.read_wait = wait;
    }

    /// How long one write may wait (None: as long as it takes).
    pub fn write_wait(&mut self, wait: Option<Duration>) {
        self.write_wait = wait;
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.socket.shutdown(how)
    }
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        when_ready(&self.socket, libc::POLLIN, self.read_wait, || (&*self.socket).read(buffer))
    }
}

impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        when_ready(&self.socket, libc::POLLOUT, self.write_wait, || (&*self.socket).write(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Stream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let other = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (Stream::new(listener.accept().unwrap().0).unwrap(), other)
    }

    #[test]
    fn a_read_and_a_write_wait_no_longer_than_they_may() {
        let (mut stream, _other) = pair();   // held, never written or read
        let bound = Duration::from_millis(80);
        stream.read_wait(Some(bound));
        stream.write_wait(Some(bound));
        let started = Instant::now();
        assert_eq!(stream.read(&mut [0u8; 8]).unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(started.elapsed() >= bound);
        assert_eq!(stream.write_all(&vec![0u8; 64 * 1024 * 1024]).unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_clone_reads_while_the_other_writes_and_the_peers_end_is_seen() {
        let (mut stream, mut other) = pair();
        let mut reading = stream.clone();
        let reader = std::thread::spawn(move || { let mut got = Vec::new(); reading.read_to_end(&mut got).map(|_| got) });
        stream.write_all(b"out").unwrap();
        let mut got = [0u8; 3];
        other.read_exact(&mut got).unwrap();
        other.write_all(b"back").unwrap();
        drop(other);
        assert_eq!((&got, reader.join().unwrap().unwrap()), (b"out", b"back".to_vec()));
    }

    #[test]
    fn a_datagram_is_waited_for() {
        let (here, there) = (UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
        here.set_nonblocking(true).unwrap();
        let mut buffer = [0u8; 8];
        assert_eq!(recv_from(&here, &mut buffer, Some(Duration::from_millis(20))).unwrap_err().kind(), ErrorKind::TimedOut);
        let to = here.local_addr().unwrap();
        let sender = std::thread::spawn(move || there.send_to(b"hi", to).unwrap());
        assert_eq!(recv_from(&here, &mut buffer, Some(Duration::from_secs(5))).unwrap().0, 2);
        sender.join().unwrap();
    }
}
