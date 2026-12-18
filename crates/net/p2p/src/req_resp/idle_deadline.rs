//! A deadline on a response going quiet, rather than on the whole of it.

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use libp2p::futures::AsyncRead;
use tokio::time::{Instant, Sleep, sleep};

/// How long a by-range answer may go without a byte before it is given up.
///
/// The same 10 s the request-response layer gave the whole exchange before
/// the by-range protocols got [`RANGE_REQUEST_TIMEOUT`]: a peer that sends
/// nothing is dropped as soon as it was, and only a peer that keeps sending
/// gets the longer bound. consensus-specs v1.7.0 sets no response timeout
/// ("A typical approach for the requester is to implement a timeout on the
/// request that depends on the nature of the request and on connectivity
/// parameters"); the phase0 rule it replaced was per chunk, 10 s each.
///
/// [`RANGE_REQUEST_TIMEOUT`]: super::behaviour::RANGE_REQUEST_TIMEOUT
pub(crate) const RANGE_RESPONSE_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// A reader that fails with [`io::ErrorKind::TimedOut`] once `idle` passes
/// with no byte read, and whose deadline moves on with every byte that is.
///
/// Tokio's timer: the swarm runs on tokio (`with_tokio`), so the codec is
/// always polled inside its runtime.
pub(crate) struct IdleDeadline<'a, T> {
    inner: &'a mut T,
    idle: Duration,
    timer: Pin<Box<Sleep>>,
}

impl<'a, T> IdleDeadline<'a, T> {
    pub(crate) fn new(inner: &'a mut T, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            timer: Box::pin(sleep(idle)),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for IdleDeadline<'_, T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut *this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(read)) => {
                if read > 0 {
                    this.timer.as_mut().reset(Instant::now() + this.idle);
                }
                Poll::Ready(Ok(read))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => match this.timer.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("no response bytes for {} s", this.idle.as_secs()),
                ))),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{AsyncReadExt, TryStreamExt};

    /// Bytes that keep coming keep the read alive past the idle bound; a
    /// stream that goes quiet fails once the bound has passed.
    #[tokio::test]
    async fn the_deadline_follows_the_last_byte() {
        let idle = Duration::from_millis(200);
        let (sender, chunks) = futures::channel::mpsc::unbounded::<io::Result<Vec<u8>>>();
        let mut reader = chunks.into_async_read();
        let feed = async move {
            for byte in 0..6_u8 {
                tokio::time::sleep(Duration::from_millis(80)).await;
                sender.unbounded_send(Ok(vec![byte])).expect("sent");
            }
            // Held open and silent past the bound.
            tokio::time::sleep(Duration::from_millis(600)).await;
            drop(sender);
        };
        let read = async {
            let mut deadline = IdleDeadline::new(&mut reader, idle);
            let mut got = [0_u8; 6];
            deadline
                .read_exact(&mut got)
                .await
                .expect("six bytes in 480 ms");
            assert_eq!(got, [0, 1, 2, 3, 4, 5]);
            let mut more = [0_u8; 1];
            let err = deadline.read_exact(&mut more).await.expect_err("silent");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        };
        tokio::join!(feed, read);
    }
}
