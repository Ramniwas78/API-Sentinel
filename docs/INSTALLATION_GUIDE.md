# Installation Guide – API Sentinel

## 1. Prerequisites

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| Python | 3.11+ (verified on 3.15.2) | Runs Lab, Sidecar, and FastAPI Backend |
| Node.js | LTS (18+ / 20+) | Required to run and build the React SOC Dashboard (`frontend/`) |
| Rust & Aya eBPF | Optional (Linux / WSL2) | Required only for compiling `interceptor_rust_ebpf/` natively on Linux |
| OS | Windows 10/11 or Linux/WSL2 | Windows uses `interceptor_sidecar/sidecar_proxy.py` seamlessly |

---

## 2. Python Environment Setup (Backend, Lab, Sidecar)

```powershell
# Clone repository
git clone https://github.com/Ramniwas78/API-Sentinel.git
cd API-Sentinel

# Create virtual environment
python -m venv .venv

# Install dependencies
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

Verify installation:

```powershell
.\.venv\Scripts\python.exe -m pytest tests/ -v
```

---

## 3. React Frontend Setup

Install Node.js LTS from [nodejs.org](https://nodejs.org/), then run:

```powershell
cd frontend
npm install
npm run dev
```

The dashboard will be served at `http://127.0.0.1:5173` and connects to `http://127.0.0.1:8010`.

---

## 4. Optional Linux eBPF + Rust Build (WSL2 / Linux)

```bash
cd interceptor_rust_ebpf
cargo build --release -p api-sentinel-agent
# For kernel eBPF bytecode (Linux + nightly + bpf-linker):
cargo +nightly build --target bpfel-unknown-none -Z build-std=core -p api-sentinel-ebpf
```
