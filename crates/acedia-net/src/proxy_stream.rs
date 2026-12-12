#![forbid(unsafe_code)]
//! websocket and server-sent event recording. the proxy relays the bytes of a
//! stream unchanged and reads them only to record the messages in arrival
//! order, each sealed, under the per-stream limits.

use crate::traffic::{MessageRow, StreamBudget, TrafficBook};
use crate::ws::{Assembler, parse_frame};
use acedia_core::{Id, now};
use hyper::body::Bytes;
use parking_lot::Mutex;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// records the messages of one stream exchange.
pub struct StreamSink {
    traffic: TrafficBook,
    exchange_id: Id,
    budget: Mutex<StreamBudget>,
    marker: Mutex<Option<Id>>,
}

impl StreamSink {
    pub fn new(traffic: TrafficBook, exchange_id: Id) -> Self {
        Self {
            traffic,
            exchange_id,
            budget: Mutex::new(StreamBudget::default()),
            marker: Mutex::new(None),
        }
    }

    /// records one message, or counts it as dropped once a limit is reached.
    pub fn message(&self, row: MessageRow) {
        let admitted = self.budget.lock().admit(row.payload.len());
        if !admitted {
            let mut marker = self.marker.lock();
            if marker.is_none()
                && let Ok(id) =
                    self.traffic
                        .record_stream_marker(self.exchange_id, now(), &self.budget.lock())
            {
                *marker = Some(id);
            }
            return;
        }
        let _ = self
            .traffic
            .record_stream_message(self.exchange_id, now(), row);
    }

    /// writes the final counts of the stream on its exchange and its marker.
    pub fn finish(&self, client_to_server: u64, server_to_client: u64) {
        let budget = *self.budget.lock();
        if self.marker.lock().is_some() {
            let _ = self.traffic.update_stream_marker(self.exchange_id, &budget);
        }
        let _ = self.traffic.set_labels(self.exchange_id, |labels| {
            labels.insert("stream_c2s_bytes".into(), client_to_server.to_string());
            labels.insert("stream_s2c_bytes".into(), server_to_client.to_string());
            labels.insert("stream_messages".into(), budget.stored.to_string());
            if budget.exhausted() {
                labels.insert(
                    "stream_dropped_messages".into(),
                    budget.dropped_messages.to_string(),
                );
            }
        });
    }
}

/// relays a websocket between the client and the target and records every text
/// and binary message. a frame the parser refuses ends the recording of that
/// direction; the bytes keep flowing.
pub async fn relay_websocket<C, S>(client: C, server: S, sink: Arc<StreamSink>)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut server_read, mut server_write) = tokio::io::split(server);
    let to_server = {
        let sink = Arc::clone(&sink);
        async move {
            pump(
                &mut client_read,
                &mut server_write,
                true,
                move |binary, payload| {
                    sink.message(MessageRow {
                        direction: "c2s",
                        kind: if binary { 2 } else { 1 },
                        event: String::new(),
                        event_id: String::new(),
                        retry: 0,
                        payload,
                    });
                },
            )
            .await
        }
    };
    let to_client = {
        let sink = Arc::clone(&sink);
        async move {
            pump(
                &mut server_read,
                &mut client_write,
                false,
                move |binary, payload| {
                    sink.message(MessageRow {
                        direction: "s2c",
                        kind: if binary { 2 } else { 1 },
                        event: String::new(),
                        event_id: String::new(),
                        retry: 0,
                        payload,
                    });
                },
            )
            .await
        }
    };
    let (up, down) = tokio::join!(to_server, to_client);
    eprintln!("DBG relay ended up={up:?} down={down:?}");
    sink.finish(up.unwrap_or(0), down.unwrap_or(0));
}

async fn pump<S, W, F>(
    reader: &mut S,
    writer: &mut W,
    masked_side: bool,
    mut on_message: F,
) -> std::io::Result<u64>
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(bool, Vec<u8>),
{
    let mut pending: Vec<u8> = Vec::new();
    let mut assembler = Assembler::default();
    let mut buffer = vec![0_u8; 16 * 1024];
    let mut total = 0_u64;
    let mut recording = true;
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        total += count as u64;
        // the bytes reach the other side untouched.
        writer.write_all(&buffer[..count]).await?;
        if !recording {
            continue;
        }
        pending.extend_from_slice(&buffer[..count]);
        loop {
            match parse_frame(&pending, masked_side) {
                Ok(Some((frame, used))) => {
                    pending.drain(..used);
                    match assembler.push(&frame) {
                        Ok(Some(message)) => on_message(message.binary, message.payload),
                        Ok(None) => {}
                        Err(_) => recording = false,
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    recording = false;
                    break;
                }
            }
        }
    }
    let _ = writer.shutdown().await;
    Ok(total)
}

/// streams a server-sent event response to the client and records each event
/// as it arrives. the stream ends when the target closes or the client leaves.
pub async fn relay_sse<S>(body: S, sink: Arc<StreamSink>, sender: tokio::sync::mpsc::Sender<Bytes>)
where
    S: futures_util::Stream<Item = reqwest::Result<Bytes>> + Unpin,
{
    use futures_util::StreamExt;
    let mut body = body;
    let mut pending: Vec<u8> = Vec::new();
    let mut total = 0_u64;
    while let Some(Ok(chunk)) = body.next().await {
        total += chunk.len() as u64;
        pending.extend_from_slice(&chunk);
        if sender.send(chunk).await.is_err() {
            break;
        }
        while let Some((event, used)) = crate::sse::parse_event(&pending) {
            pending.drain(..used);
            sink.message(MessageRow {
                direction: "s2c",
                kind: 0,
                event: event.event,
                event_id: event.id,
                retry: event.retry,
                payload: event.data.into_bytes(),
            });
        }
    }
    sink.finish(0, total);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::CapturedBody;
    use crate::traffic::Exchange;
    use acedia_core::SecretBox;
    use hyper::body::Bytes;

    fn stream_exchange(traffic: &TrafficBook, kind: &str, url: &str, status: u16) -> Id {
        traffic
            .insert(Exchange {
                id: Id::new_v4(),
                task_id: None,
                session_id: None,
                source: "test".into(),
                created_at: 0,
                method: "GET".into(),
                url: url.into(),
                request_headers: Vec::new(),
                request_body: CapturedBody::new(Vec::new()),
                response_status: Some(status),
                response_headers: Vec::new(),
                response_body: CapturedBody::new(Vec::new()),
                duration_ms: 0,
                parent_id: None,
                labels: [("stream".to_owned(), kind.to_owned())]
                    .into_iter()
                    .collect(),
                sequence: 0,
            })
            .unwrap()
    }

    /// a masked client frame.
    fn masked(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![
            (if fin { 0x80 } else { 0 }) | opcode,
            0x80 | payload.len() as u8,
            1,
            2,
            3,
            4,
        ];
        bytes.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ [1u8, 2, 3, 4][index % 4]),
        );
        bytes
    }

    #[tokio::test]
    async fn a_websocket_relay_records_both_directions_and_ignores_control_frames() {
        let directory = tempfile::tempdir().unwrap();
        let traffic = TrafficBook::new(directory.path(), SecretBox::new([17; 32])).unwrap();
        let exchange = stream_exchange(&traffic, "websocket", "ws://a.test/socket", 101);
        let sink = Arc::new(StreamSink::new(traffic.clone(), exchange));
        // the client and the target each sit on one end of a duplex pair.
        let (client_side, proxy_client) = tokio::io::duplex(64 * 1024);
        let (proxy_server, server_side) = tokio::io::duplex(64 * 1024);
        let relay = tokio::spawn(relay_websocket(proxy_client, proxy_server, sink));
        let (mut client, mut server) = (client_side, server_side);
        // the client sends a masked text frame and a ping.
        client
            .write_all(&masked(0x1, true, b"hello"))
            .await
            .unwrap();
        client.write_all(&masked(0x9, true, b"beat")).await.unwrap();
        // the target answers with an unmasked binary frame.
        server.write_all(&[0x82, 0x02, 0xff, 0x00]).await.unwrap();
        let mut echoed = [0_u8; 4];
        server.read_exact(&mut echoed).await.unwrap();
        // the masked frame reaches the target byte for byte.
        assert_eq!(&echoed[..2], &[0x81, 0x85]);
        let mut client_bytes = [0_u8; 4];
        client.read_exact(&mut client_bytes).await.unwrap();
        assert_eq!(client_bytes, [0x82, 0x02, 0xff, 0x00]);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        drop(client);
        drop(server);
        tokio::time::timeout(std::time::Duration::from_secs(5), relay)
            .await
            .unwrap()
            .unwrap();
        let page = traffic.stream_messages(exchange, None, 0, 50);
        assert_eq!(page.message_total, 2, "{:?}", page.items);
        assert_eq!(
            (
                page.items[0].direction.as_str(),
                page.items[0].payload.clone()
            ),
            ("c2s", b"hello".to_vec())
        );
        assert_eq!(
            (page.items[1].direction.as_str(), page.items[1].kind_label()),
            ("s2c", "binary")
        );
        let labels = &traffic.get(exchange).unwrap().labels;
        assert_eq!(labels["stream_messages"], "2");
        // the text frame and the ping, headers and masks included.
        assert_eq!(labels["stream_c2s_bytes"], "21");
    }

    #[tokio::test]
    async fn an_sse_relay_records_events_as_they_arrive() {
        let directory = tempfile::tempdir().unwrap();
        let traffic = TrafficBook::new(directory.path(), SecretBox::new([18; 32])).unwrap();
        let exchange = stream_exchange(&traffic, "sse", "http://a.test/events", 200);
        let sink = Arc::new(StreamSink::new(traffic.clone(), exchange));
        let (sender, mut receiver) = tokio::sync::mpsc::channel(4);
        let chunks = [
            "data: first\n\nid: 2\nevent: tick\ndata: sec",
            "ond\n\n: comment\n\n",
        ]
        .into_iter()
        .map(|chunk| Ok(Bytes::from_static(chunk.as_bytes())))
        .collect::<Vec<reqwest::Result<Bytes>>>();
        relay_sse(futures_util::stream::iter(chunks), sink, sender).await;
        let mut received = String::new();
        while let Some(chunk) = receiver.recv().await {
            received.push_str(&String::from_utf8_lossy(&chunk));
        }
        assert_eq!(
            received,
            "data: first\n\nid: 2\nevent: tick\ndata: second\n\n: comment\n\n"
        );
        let page = traffic.stream_messages(exchange, None, 0, 50);
        assert_eq!(page.message_total, 2);
        assert_eq!(page.items[0].payload, b"first");
        assert_eq!(
            (
                page.items[1].event.as_str(),
                page.items[1].event_id.as_str()
            ),
            ("tick", "2")
        );
        assert_eq!(page.items[1].kind_label(), "event");
        let labels = &traffic.get(exchange).unwrap().labels;
        assert_eq!(labels["stream_s2c_bytes"], received.len().to_string());
    }
}
