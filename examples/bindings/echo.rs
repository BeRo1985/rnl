// Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license in RNL.pas.
use std::ffi::c_void;
use std::os::raw::c_char;
use std::time::{Duration, Instant};

#[repr(C)]
#[derive(Default)]
struct Event {
    kind: u32,
    peer: u32,
    channel: u32,
    size: u32,
}

#[link(name = "RNLC")]
extern "C" {
    fn rnl_abi_version() -> u32;
    fn rnl_host_create(channels: u32) -> *mut c_void;
    fn rnl_host_start(host: *mut c_void, port: u32, family: u32) -> i32;
    fn rnl_connect(host: *mut c_void, address: *const c_char, port: u32) -> i32;
    fn rnl_poll(host: *mut c_void, timeout: u32, event: *mut Event) -> i32;
    fn rnl_event_data(host: *mut c_void) -> *const u8;
    fn rnl_send(host: *mut c_void, peer: u32, channel: u32, data: *const u8, size: u32) -> i32;
    fn rnl_host_destroy(host: *mut c_void) -> i32;
}

struct Host(*mut c_void);

impl Drop for Host {
    fn drop(&mut self) {
        unsafe { rnl_host_destroy(self.0) };
    }
}

impl Host {
    fn start(port: u32) -> Self {
        let handle = unsafe { rnl_host_create(1) };
        assert!(!handle.is_null());
        let host = Host(handle);
        assert_eq!(unsafe { rnl_host_start(host.0, port, 4) }, 0);
        host
    }

    fn send(&self, peer: u32, bytes: &[u8]) {
        let size = u32::try_from(bytes.len()).unwrap();
        assert_eq!(
            unsafe { rnl_send(self.0, peer, 0, bytes.as_ptr(), size) },
            0
        );
    }
}

fn main() {
    const PORT: u32 = 19066;
    const REQUEST: [u8; 3] = [0, 42, 255];
    assert_eq!(unsafe { rnl_abi_version() }, 1);
    let server = Host::start(PORT);
    let client = Host::start(0);
    let address = b"127.0.0.1\0";
    assert!(unsafe { rnl_connect(client.0, address.as_ptr().cast(), PORT) } >= 0);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        for host in [&server, &client] {
            let mut event = Event::default();
            match unsafe { rnl_poll(host.0, 1, &mut event) } {
                0 => continue,
                1 => (),
                _ => panic!("poll failed"),
            }
            match event.kind {
                1 if host.0 == client.0 => host.send(event.peer, &REQUEST),
                2 => {
                    assert_eq!(event.channel, 0);
                    assert_eq!(event.size as usize, REQUEST.len());
                    let data = unsafe { rnl_event_data(host.0) };
                    assert!(!data.is_null());
                    // The borrow ends before this host is polled again.
                    let bytes = unsafe { std::slice::from_raw_parts(data, REQUEST.len()) };
                    assert_eq!(bytes, REQUEST);
                    if host.0 == client.0 {
                        println!("Rust echo passed");
                        return;
                    }
                    host.send(event.peer, bytes);
                }
                _ => (),
            }
        }
    }
    panic!("echo timeout");
}
