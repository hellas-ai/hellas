//! Loopback Hub used to exercise the ordinary provider acquisition protocol.
use std::{
    io::{BufRead, Write},
    net::TcpListener,
};
pub(crate) fn framed(bytes: &[u8]) -> Vec<u8> {
    let mut frame = vec![0];
    frame.extend_from_slice(&bytes.len().to_le_bytes()[..3]);
    frame.push(0);
    frame.extend_from_slice(&bytes.len().to_le_bytes()[..3]);
    frame.extend_from_slice(bytes);
    frame
}
pub(crate) fn hub(
    responses: impl FnOnce(&str) -> Vec<(String, u16, Vec<u8>)>,
) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let responses = responses(&base);
    let serving = std::thread::spawn(move || {
        for (expected, status, body) in responses {
            let (mut socket, _) = listener.accept().unwrap();
            let mut input = std::io::BufReader::new(socket.try_clone().unwrap());
            let mut first = String::new();
            input.read_line(&mut first).unwrap();
            assert!(
                first.starts_with(&format!("GET {expected} ")),
                "unexpected Hub request path"
            );
            loop {
                let mut line = String::new();
                input.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                assert!(
                    !line.to_ascii_lowercase().starts_with("authorization:"),
                    "a non-HF origin received a credential"
                );
            }
            write!(
                socket,
                "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            socket.write_all(&body).unwrap();
        }
    });
    (base, serving)
}
