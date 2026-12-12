# Module 1: Rust + eBPF Kernel Sniffer

This directory contains the Rust + Aya eBPF implementation for Linux environments:

- `ebpf_probe/src/main.rs`: Kernel-space `#[sock_ops]` eBPF program attaching to loopback (`127.0.0.1:8001`) traffic with a shared `BLOCKLIST_MAP` for active enforcement.
- `userspace_agent/src/main.rs`: Rust userspace relay that forwards localhost traffic and streams telemetry to the FastAPI backend (`127.0.0.1:8000/api/v1/ingest`).

## Running on Linux / WSL2 (when Rust + `bpf-linker` + Linux kernel headers are installed)

```bash
# Build userspace agent
cargo build --release -p api-sentinel-agent

# Build eBPF kernel bytecode (requires nightly + bpf-linker on Linux)
cargo +nightly build --target bpfel-unknown-none -Z build-std=core -p api-sentinel-ebpf
```

## Windows Fallback

On Windows, Linux eBPF kernel hooks are unsupported natively, so API-Sentinel automatically uses `interceptor_sidecar/sidecar_proxy.py` with identical localhost scoping, `< 5 ms` overhead instrumentation, and active enforcement blocking.
