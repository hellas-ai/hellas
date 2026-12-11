//! Waiting on an iroh stream must not allocate.
//!
//! A receiver is polled every time its task wakes, and most wakes find
//! nothing to read. This binary counts heap allocations on the test thread
//! only, so the endpoints' background work on other threads does not count.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::pin::Pin;
use std::task::{Context, Waker};

use bytes::Bytes;
use futures::{Stream as _, StreamExt as _};
use hellas_wire::Metadata;
use hellas_wire::iroh::IrohTransport;
use hellas_wire::transport::{SendHalf as _, Stream as _, StreamTransport as _};
use iroh::{Endpoint, EndpointAddr, SecretKey, TransportAddr, endpoint::presets};

const TEST_ALPN: &[u8] = b"/hellas.wire.recv-alloc-test/1";
const METHOD_ID: u32 = 7;
const IDLE_POLLS: usize = 64;

struct CountingAllocator;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

fn count_allocation() {
    // `try_with`: the allocator also runs while thread-locals are torn down.
    let counting = COUNTING.try_with(Cell::get).unwrap_or(false);
    if counting {
        let _ = ALLOCATIONS.try_with(|allocations| allocations.set(allocations.get() + 1));
    }
}

// SAFETY: every call is forwarded unchanged to the system allocator; the
// counter only touches const-initialised thread-locals, which never allocate.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count_allocation();
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count_allocation();
        // SAFETY: the caller upholds `GlobalAlloc::alloc_zeroed`'s contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count_allocation();
        // SAFETY: the caller upholds `GlobalAlloc::realloc`'s contract.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller upholds `GlobalAlloc::dealloc`'s contract.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// Heap allocations `work` makes on this thread.
fn allocations_during(work: impl FnOnce()) -> usize {
    ALLOCATIONS.with(|allocations| allocations.set(0));
    COUNTING.with(|counting| counting.set(true));
    work();
    COUNTING.with(|counting| counting.set(false));
    ALLOCATIONS.with(Cell::get)
}

async fn bind(seed: u8) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&[seed; 32]))
        .alpns(vec![TEST_ALPN.to_vec()])
        .bind_addr(
            "127.0.0.1:0"
                .parse::<std::net::SocketAddr>()
                .expect("loopback address"),
        )
        .expect("valid bind address")
        .bind()
        .await
        .expect("endpoint binds")
}

#[tokio::test]
async fn an_idle_receive_poll_does_not_allocate() {
    let server = bind(0xa1).await;
    let client = bind(0xa2).await;
    let target = EndpointAddr::from_parts(
        server.id(),
        server.bound_sockets().into_iter().map(TransportAddr::Ip),
    );
    let accept = async {
        server
            .accept()
            .await
            .expect("server receives dial")
            .accept()
            .expect("server accepts dial")
            .await
            .expect("server handshake completes")
    };
    let (client_connection, server_connection) =
        tokio::join!(client.connect(target, TEST_ALPN), accept);
    let caller = IrohTransport::new(client_connection.expect("client handshake completes"));
    let callee = IrohTransport::new(server_connection);

    let stream = caller
        .open(METHOD_ID, Metadata::default())
        .await
        .expect("stream opens");
    let (_send, mut recv) = stream.split();

    let mut cx = Context::from_waker(Waker::noop());
    // The first poll registers the reader with the connection, which may
    // allocate once; every later wait must not.
    assert!(Pin::new(&mut recv).poll_next(&mut cx).is_pending());
    let allocations = allocations_during(|| {
        for _ in 0..IDLE_POLLS {
            assert!(Pin::new(&mut recv).poll_next(&mut cx).is_pending());
        }
    });
    assert_eq!(
        allocations, 0,
        "{IDLE_POLLS} idle receive polls allocated {allocations} times"
    );

    // The receiver still works after the idle polls.
    let inbound = callee
        .accept()
        .await
        .expect("accept succeeds")
        .expect("stream arrives");
    assert_eq!(inbound.method_id, METHOD_ID);
    let (mut reply, _) = inbound.stream.split();
    reply
        .send_body(Bytes::from_static(b"reply"))
        .await
        .expect("reply sends");
    reply.close_send(None).await.expect("reply closes");
    assert_eq!(
        recv.next().await.expect("a body").expect("body reads"),
        Bytes::from_static(b"reply")
    );
    assert!(recv.next().await.is_none());

    client.close().await;
    server.close().await;
}
