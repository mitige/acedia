#![forbid(unsafe_code)]
//! a recording proxy that runs on its own thread, for desktop hosts without an
//! async runtime.

use crate::proxy::{ProxyError, RecordingProxy};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread::JoinHandle;

use crate::socks5::Socks5Server;

pub struct ProxySupervisor {
    address: SocketAddr,
    socks_address: Option<SocketAddr>,
    stop: Option<tokio::sync::watch::Sender<bool>>,
    thread: Option<JoinHandle<()>>,
}

impl ProxySupervisor {
    /// binds the recording proxy and, when given, the socks5 listener on a
    /// dedicated thread with a single-threaded tokio runtime, and returns once
    /// both listeners are ready.
    pub fn start(
        proxy: Arc<RecordingProxy>,
        listener: SocketAddr,
        socks5: Option<(Arc<Socks5Server>, SocketAddr)>,
    ) -> Result<Self, ProxyError> {
        if !listener.ip().is_loopback()
            || socks5
                .as_ref()
                .is_some_and(|(_, address)| !address.ip().is_loopback())
        {
            return Err(ProxyError::NonLoopback);
        }
        let (ready, ready_rx) = mpsc::channel();
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let thread = std::thread::Builder::new()
            .name("acedia-recording-proxy".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready.send(Err(ProxyError::Io(error)));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let socks_listener = match socks5.as_ref() {
                        Some((_, address)) => match tokio::net::TcpListener::bind(address).await {
                            Err(error) => {
                                let _ = ready.send(Err(ProxyError::Io(error)));
                                return;
                            }
                            Ok(listener) => Some(listener),
                        },
                        None => None,
                    };
                    match tokio::net::TcpListener::bind(listener).await {
                        Err(error) => {
                            let _ = ready.send(Err(ProxyError::Io(error)));
                        }
                        Ok(listener) => {
                            let address = listener
                                .local_addr()
                                .expect("a bound listener has an address");
                            let socks_address = socks_listener
                                .as_ref()
                                .and_then(|listener| listener.local_addr().ok());
                            let _ = ready.send(Ok((address, socks_address)));
                            let socks_stop = stop_rx.clone();
                            let proxy_serve = proxy.serve(listener, stop_rx);
                            let socks_serve = async {
                                match (socks5, socks_listener) {
                                    (Some((server, _)), Some(listener)) => {
                                        server.serve(listener, socks_stop).await
                                    }
                                    _ => std::future::pending::<()>().await,
                                }
                            };
                            tokio::select! {
                                _ = proxy_serve => {}
                                _ = socks_serve => {}
                            }
                        }
                    }
                });
            })
            .map_err(ProxyError::Io)?;
        // the thread ends on its own when a listener cannot be bound.
        let (address, socks_address) = ready_rx.recv().map_err(|_| ProxyError::Stopped)??;
        Ok(Self {
            address,
            socks_address,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn socks_address(&self) -> Option<SocketAddr> {
        self.socks_address
    }

    /// stops the listeners and waits for the thread to finish.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.send(true).ok();
        }
        if let Some(thread) = self.thread.take() {
            thread.join().ok();
        }
    }
}

impl Drop for ProxySupervisor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::TokenBook;
    use crate::ca::CertificateAuthority;
    use crate::noise::{NoiseGovernor, NoiseProfile};
    use crate::traffic::TrafficBook;

    #[tokio::test]
    async fn a_supervised_proxy_binds_both_listeners_and_stops() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let directory = tempfile::tempdir().unwrap();
        let traffic =
            TrafficBook::new(directory.path(), acedia_core::SecretBox::new([9; 32])).unwrap();
        let records = traffic.clone();
        let access = Arc::new(TokenBook::new());
        let proxy = Arc::new(
            RecordingProxy::new(
                CertificateAuthority::ephemeral().unwrap(),
                traffic.clone(),
                NoiseGovernor::new(NoiseProfile::Off),
                access.clone(),
            )
            .unwrap(),
        );
        let socks = Arc::new(crate::socks5::Socks5Server::new(
            traffic,
            NoiseGovernor::new(NoiseProfile::Off),
            access,
            crate::socks5::Socks5Config::default(),
        ));
        let supervisor = ProxySupervisor::start(
            Arc::clone(&proxy),
            "127.0.0.1:0".parse().unwrap(),
            Some((socks, "127.0.0.1:0".parse().unwrap())),
        )
        .unwrap();
        let address = supervisor.address();
        assert!(address.ip().is_loopback());
        let socks_address = supervisor.socks_address().expect("the socks5 listener");
        assert!(socks_address.ip().is_loopback());
        assert_ne!(address, socks_address);
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"CONNECT example.test:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 407"));
        // a refused greeting without credentials is recorded.
        let mut stream = tokio::net::TcpStream::connect(socks_address).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut choice = [0_u8; 2];
        stream.read_exact(&mut choice).await.unwrap();
        assert_eq!(choice, [5, 0xff]);
        // a liveness probe closes before sending anything: it is neither an
        // error nor a recorded refusal on either listener.
        drop(tokio::net::TcpStream::connect(address).await.unwrap());
        drop(tokio::net::TcpStream::connect(socks_address).await.unwrap());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        // only the real unauthenticated connect was recorded, not the probes.
        let exchanges = records.list();
        assert_eq!(exchanges.len(), 1, "{exchanges:?}");
        assert_eq!(
            exchanges[0].labels.get("denied").map(String::as_str),
            Some("unauthenticated")
        );
        let streams = records.streams();
        assert_eq!(streams.len(), 1, "{streams:?}");
        assert_eq!(streams[0].denial.as_deref(), Some("unauthenticated"));
        supervisor.stop();
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
        assert!(tokio::net::TcpStream::connect(socks_address).await.is_err());
        assert!(ProxySupervisor::start(proxy, "0.0.0.0:0".parse().unwrap(), None).is_err());
    }
}
