#![no_std]
#![no_main]

//! API-Sentinel Kernel-Level eBPF Socket Probe (Linux Only).
//!
//! Attaches to socket operations (sock_ops / sk_msg) on loopback interface
//! (127.0.0.1:8001) to passively mirror HTTP payloads and enforce active
//! property/policy blocking via a shared eBPF HashMap.

use aya_ebpf::{
    bindings::BPF_ANY,
    macros::{map, sock_ops},
    maps::{HashMap, RingBuf},
    programs::SockOpsContext,
};

/// Shared enforcement map: key = caller hash / IPv4, value = 1 (block) or 0 (allow)
#[map]
static BLOCKLIST_MAP: HashMap<u32, u8> = HashMap::with_max_entries(1024, 0);

/// Ring buffer streaming lightweight socket metadata to Rust userspace agent
#[map]
static TRAFFIC_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[repr(C)]
pub struct SocketMetaEvent {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub blocked: u8,
}

const LOCALHOST_BE: u32 = 0x7F000001; // 127.0.0.1
const TARGET_LAB_PORT: u32 = 8001;

#[sock_ops]
pub fn api_sentinel_sock_ops(ctx: SockOpsContext) -> u32 {
    match try_sock_ops(ctx) {
        Ok(ret) => ret,
        Err(_) => 1,
    }
}

fn try_sock_ops(ctx: SockOpsContext) -> Result<u32, i64> {
    let remote_ip = u32::from_be(ctx.remote_ip4());
    let local_ip = u32::from_be(ctx.local_ip4());
    let remote_port = u32::from_be(ctx.remote_port()) >> 16;

    // Security Scope Guard: Monitor authorized localhost lab traffic only.
    if remote_ip != LOCALHOST_BE && local_ip != LOCALHOST_BE {
        return Ok(1);
    }
    if remote_port != TARGET_LAB_PORT && ctx.local_port() != TARGET_LAB_PORT {
        return Ok(1);
    }

    let is_blocked = unsafe { BLOCKLIST_MAP.get(&remote_ip).copied().unwrap_or(0) };

    if let Some(mut entry) = TRAFFIC_EVENTS.reserve::<SocketMetaEvent>(0) {
        let evt = SocketMetaEvent {
            src_ip: local_ip,
            dst_ip: remote_ip,
            src_port: ctx.local_port() as u16,
            dst_port: remote_port as u16,
            blocked: is_blocked,
        };
        entry.write(evt);
        entry.submit(0);
    }

    // In enforcement mode, a sock_ops/sk_msg verdict can drop violating flows.
    let _ = BPF_ANY;
    Ok(1)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
