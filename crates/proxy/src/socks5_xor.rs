use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, IpVersion, Outbound, OutboundInfo, PacketBuf,
    PacketSession, Stream,
};
use concord_config::proxy::{ProxyDef, Socks5XorOpts, TlsOpts};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::addr_codec::SOCKS;
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::{Encoder, Opener, ReadHeader, UdpRelay, Watch};
use crate::link::simple_link;
use crate::node::{Link, resolve_server};

const VERSION: u8 = 5;
const CMD_CONNECT: u8 = 1;
const CMD_UDP_ASSOCIATE: u8 = 3;
const UDP_REFRESH: Duration = Duration::from_secs(300);
const UDP_HEADER: usize = 6 + 2 + 2 + 4 + 2;

fn fail(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

fn xor1(data: &mut [u8]) {
    for byte in data {
        *byte ^= 1;
    }
}

struct NodeReply {
    bound: [u8; 4],
    port: u16,
}

/// One handshake against a socks5-xor node: greeting, RFC 1929-style credentials and request
/// are written together; the greeting and auth replies are plain, the request reply is XOR 1.
async fn node_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    tail: &[u8],
    username: &str,
    password: &str,
) -> io::Result<NodeReply> {
    let name = username.as_bytes();
    let pass = password.as_bytes();
    let name_len = u8::try_from(name.len()).map_err(|_| fail("username too long"))?;
    let pass_len = u8::try_from(pass.len()).map_err(|_| fail("password too long"))?;

    let mut request = Vec::with_capacity(6 + 1 + name.len() + 1 + pass.len() + tail.len());
    request.extend_from_slice(&[VERSION, 3, 2, 0x80, 0x83]);
    request.extend_from_slice(&[1, name_len]);
    request.extend_from_slice(name);
    request.push(pass_len);
    request.extend_from_slice(pass);
    request.extend_from_slice(tail);

    io.write_all(&request).await?;
    io.flush().await?;

    let mut greeting = [0u8; 2];
    io.read_exact(&mut greeting).await?;
    if greeting != [VERSION, 2] {
        return Err(fail("socks5-xor greeting rejected"));
    }

    let mut auth = [0u8; 2];
    io.read_exact(&mut auth).await?;
    if auth != [1, 0] {
        return Err(fail("socks5-xor authentication failed"));
    }

    let mut head = [0u8; 4];
    io.read_exact(&mut head).await?;
    xor1(&mut head);
    if head[0] != VERSION {
        return Err(fail("socks5-xor reply version error"));
    }
    if head[1] != 0 {
        return Err(CoreError::TargetRefused(format!(
            "socks5-xor request failed, reply code {}",
            head[1]
        ))
        .into());
    }

    let mut rest = [0u8; 6];
    io.read_exact(&mut rest).await?;
    xor1(&mut rest);
    let bound = [rest[0], rest[1], rest[2], rest[3]];
    let port = u16::from_be_bytes([rest[4], rest[5]]);
    Ok(NodeReply { bound, port })
}

struct Socks5Xor {
    info: OutboundInfo,
    link: Link,
    username: String,
    password: String,
    rsv: u8,
}

#[async_trait]
impl Outbound for Socks5Xor {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.link.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let mut stream = self.link.open(cx).await?;
        let mut tail = Vec::with_capacity(3 + 1 + 1 + 255 + 2);
        tail.extend_from_slice(&[VERSION, CMD_CONNECT, self.rsv]);
        SOCKS.write(dst, &mut tail)?;
        node_handshake(&mut stream, &tail, &self.username, &self.password).await?;
        Ok(Box::new(XorStream::new(stream)))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let mut control = self.link.open(cx).await?;
        let peer = control.peer_addr();
        let tail = [VERSION, CMD_UDP_ASSOCIATE, self.rsv, 1, 0, 0, 0, 0, 0, 0];
        let reply = node_handshake(&mut control, &tail, &self.username, &self.password).await?;
        drop(control);

        let magic5 = [1u8, reply.bound[0], reply.bound[1], reply.bound[2], reply.bound[3]];
        let magic = [magic5[0], magic5[1], magic5[2], magic5[3], magic5[4], parity5(&magic5)];
        let ip = self.server_ip(cx, peer).await?;
        let relay = SocketAddr::new(ip, reply.port);

        let closed = Arc::new(AtomicBool::new(false));
        let flag = closed.clone();
        let task = self.link.tasks().spawn(async move {
            tokio::time::sleep(UDP_REFRESH).await;
            flag.store(true, Ordering::Relaxed);
        });
        let watch = Watch::new(closed, task);
        let session = UdpRelay::open(
            &self.link.egress,
            cx,
            relay,
            Socks5XorUdp { magic },
            Some(watch),
        )
        .await?;
        Ok(Arc::new(session))
    }
}

impl Socks5Xor {
    async fn server_ip(&self, cx: &DialCx<'_>, peer: Option<SocketAddr>) -> io::Result<IpAddr> {
        if let Some(peer) = peer.filter(|_| !self.link.egress.is_via()) {
            return Ok(peer.ip());
        }
        let server = resolve_server(cx, &self.link.server, IpVersion::Ipv4Prefer).await?;
        Ok(server.ip())
    }
}

fn parity5(data: &[u8; 5]) -> u8 {
    let mut value = 0u8;
    for byte in data {
        value = (value | (byte & 1)).wrapping_shl(1);
    }
    value
}

/// Upload bytes are XOR 1; download bytes are unchanged.
struct XorStream<S> {
    inner: S,
    scratch: Vec<u8>,
}

impl<S> XorStream<S> {
    fn new(inner: S) -> Self {
        XorStream {
            inner,
            scratch: Vec::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for XorStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: Stream> Stream for XorStream<S> {
    concord_common::stream_policy!(inner;
        forward: read_requirements, poll_read_buffer, peer_addr, write_closed, needs_handshake;
        default: write_requirements, poll_write_buffer, tcp, into_tcp, direct, into_split);
}

impl<S: AsyncWrite + Unpin> AsyncWrite for XorStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.scratch.is_empty() {
            this.scratch.reserve(buf.len());
            this.scratch.extend(buf.iter().map(|byte| byte ^ 1));
        }
        match Pin::new(&mut this.inner).poll_write(cx, &this.scratch) {
            Poll::Ready(Ok(0)) => {
                this.scratch.clear();
                Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
            }
            Poll::Ready(Ok(n)) => {
                this.scratch.clear();
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => {
                this.scratch.clear();
                Poll::Ready(Err(err))
            }
            Poll::Pending => {
                // The caller retries the same buffer; drop the copy so a different buffer never
                // reuses stale bytes.
                this.scratch.clear();
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Socks5XorUdp {
    magic: [u8; 6],
}

impl Encoder for Socks5XorUdp {
    fn headroom(&self) -> usize {
        UDP_HEADER
    }

    fn headroom_to(&self, _dst: &Address) -> usize {
        UDP_HEADER
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        let Address::Socket(SocketAddr::V4(v4)) = dst else {
            return Err(fail("socks5-xor udp supports IPv4 destinations only"));
        };
        let body = pkt
            .len()
            .checked_add(10)
            .filter(|len| *len <= usize::from(u16::MAX))
            .ok_or_else(|| fail("socks5-xor udp packet too long"))?;
        let tag = ((body << 4) & 0xffff) as u16;
        let header = pkt.prepend(UDP_HEADER);
        let (magic, rest) = header.split_at_mut(6);
        magic.copy_from_slice(&self.magic);
        let (tag_slot, rest) = rest.split_at_mut(2);
        tag_slot.copy_from_slice(&tag.to_be_bytes());
        let (kind, rest) = rest.split_at_mut(2);
        kind.copy_from_slice(&[0, 1]);
        let (ip, port) = rest.split_at_mut(4);
        ip.copy_from_slice(&v4.ip().octets());
        port.copy_from_slice(&v4.port().to_be_bytes());
        Ok(())
    }
}

fn read_udp_header(data: &[u8]) -> io::Result<(usize, Address)> {
    if data.len() < 5 {
        return Err(fail("short socks5-xor udp packet"));
    }
    if data.get(2) != Some(&0) {
        return Err(fail("discarding fragmented socks5-xor payload"));
    }
    let (addr, used) = SOCKS
        .parse(data.get(3..).unwrap_or_default())?
        .ok_or_else(|| fail("short socks5-xor udp packet"))?;
    Ok((3 + used, addr))
}

impl Opener for Socks5XorUdp {
    fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address> {
        let (header, from) = read_udp_header(pkt.as_slice())?;
        pkt.consume(header);
        Ok(from)
    }

    fn header_reader(&self) -> Option<ReadHeader> {
        Some(read_udp_header)
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &Socks5XorOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let link = simple_link(def, &opts.server, opts.port, &TlsOpts::default(), ctx)?;
    Ok(Arc::new(Socks5Xor {
        info: link.egress.info(def, &opts.server, opts.port),
        link,
        username: opts.username.clone(),
        password: opts.password.clone(),
        rsv: opts.rsv,
    }))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn handshake_matches_wire_layout_and_decodes_reply() {
        let (mut client, mut server) = duplex(512);
        let task = tokio::spawn(async move {
            let mut greeting = [0u8; 5];
            server.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 3, 2, 0x80, 0x83]);
            let mut head = [0u8; 2];
            server.read_exact(&mut head).await.unwrap();
            assert_eq!(head, [1, 4]);
            let mut user = [0u8; 4];
            server.read_exact(&mut user).await.unwrap();
            assert_eq!(&user, b"user");
            let mut plen = [0u8; 1];
            server.read_exact(&mut plen).await.unwrap();
            assert_eq!(plen, [2]);
            let mut pass = [0u8; 2];
            server.read_exact(&mut pass).await.unwrap();
            assert_eq!(&pass, b"pw");
            let mut tail = [0u8; 13];
            server.read_exact(&mut tail).await.unwrap();
            assert_eq!(tail[..4], [5, 1, 0x6d, 3]);
            assert_eq!(tail[4], 7);
            assert_eq!(&tail[5..11], b"a.test");
            assert_eq!(&tail[11..13], &[1, 187]);

            server.write_all(&[5, 2, 1, 0]).await.unwrap();
            let mut reply = [5, 0, 0, 1, 10, 0, 0, 1, 0x1f, 0x90];
            xor1(&mut reply);
            server.write_all(&reply).await.unwrap();
        });
        let tail = [
            VERSION, CMD_CONNECT, 0x6d, 3, 7, b'a', b'.', b't', b'e', b's', b't', 1, 187,
        ];
        let reply = node_handshake(&mut client, &tail, "user", "pw").await.unwrap();
        assert_eq!(reply.bound, [10, 0, 0, 1]);
        assert_eq!(reply.port, 8080);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn upload_is_xored_and_download_is_plain() {
        let (near, mut far) = duplex(128);
        let mut stream = XorStream::new(near);
        stream.write_all(b"abc").await.unwrap();
        let mut seen = [0u8; 3];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(seen, [b'a' ^ 1, b'b' ^ 1, b'c' ^ 1]);
        far.write_all(b"xyz").await.unwrap();
        let mut back = [0u8; 3];
        stream.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"xyz");
    }

    #[test]
    fn udp_header_carries_magic_tag_and_ipv4_destination() {
        let codec = Socks5XorUdp {
            magic: [1, 2, 3, 4, 5, 6],
        };
        let mut pkt = PacketBuf::with_headroom(codec.headroom());
        pkt.extend_from_slice(b"data");
        codec
            .encode(&mut pkt, &Address::new("1.2.3.4", 53))
            .unwrap();
        assert_eq!(
            pkt.as_slice(),
            [
                1, 2, 3, 4, 5, 6, 0, 224, 0, 1, 1, 2, 3, 4, 0, 53, b'd', b'a', b't', b'a'
            ]
        );
        let mut reply = PacketBuf::from_slice(&[
            0, 0, 0, 1, 1, 2, 3, 4, 0, 53, b'd', b'a', b't', b'a',
        ]);
        let from = codec.open(&mut reply).unwrap();
        assert_eq!(from, Address::new("1.2.3.4", 53));
        assert_eq!(reply.as_slice(), b"data");
    }
}
