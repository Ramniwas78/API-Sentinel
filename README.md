# API-Sentinel
An advanced API Security Monitoring Engine for Runtime BOLA, BFLA, and Shadow API Detection using eBPF, Rust, Python, and React. Built for Zero-Trust API Security testing in authorized local environments.
# API Sentinel 🛡️

**Runtime API Security Monitoring & Vulnerability Detection Engine**

API Sentinel is a cybersecurity project designed to monitor API traffic and identify potential API security vulnerabilities such as BOLA, BFLA, and Shadow APIs.

The project aims to help developers and security researchers understand API security risks through real-time monitoring and analysis in authorized testing environments.

## 🎯 Project Objectives

- Monitor HTTP/REST API traffic.
- Detect potential BOLA (Broken Object Level Authorization).
- Identify potential BFLA (Broken Function Level Authorization).
- Discover undocumented or Shadow APIs.
- Analyze API behavior and authorization patterns.
- Display security alerts through a web dashboard.

## 🚀 Planned Features

- Runtime API Traffic Monitoring
- BOLA Detection
- BFLA Detection
- Shadow API Discovery
- API Endpoint Inventory
- Security Alerts & Logs
- Interactive Dashboard
- Security Reports

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Rust | High-performance monitoring |
| eBPF | Advanced traffic monitoring (where supported) |
| Python | Backend processing |
| FastAPI | Backend API |
| React | Frontend dashboard |
| SQLite | Local database |

## 🏗️ Project Architecture

```text
API-Sentinel/
│
├── backend/
├── frontend/
├── monitoring/
├── detection/
├── database/
├── tests/
├── docs/
├── README.md
└── .gitignore
```

*Note: The folder structure may change during development.*

## 🔬 Testing Environment

This project is intended for:

- Localhost testing
- Private virtual machines
- Authorized API security labs
- Intentionally vulnerable test applications

## 📌 Project Status

**Status: Under Development 🚧**

Features and modules will be implemented and tested step by step. Only verified functionality will be marked as completed.

## 🔐 Security & Ethical Use

API Sentinel is developed for educational purposes and authorized security testing only.

Do not use this tool against APIs, servers, or systems without proper permission.

## 👨‍💻 Developer

**Cybersecurity Project: API Sentinel**

---

⭐ If you find this project useful, consider giving it a star!

