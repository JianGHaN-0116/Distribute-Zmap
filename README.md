# Distribute Zmap

Distribute Zmap is an enhanced and scalable version of the official [Zmap](https://github.com/zmap/zmap) project, specifically engineered for large-scale distributed scanning and improved IPv6 functionality.

## Core Advantages over Official Zmap

### 1. Robust Distributed Scanning Framework
While the official Zmap is constrained to single-machine executions, this project includes a complete Distributed Wrapper Framework designed for massive, multi-node deployments:
- **Centralized Task Center:** Manages task creation, assignment validation (ensures no scanning overlap), and shard dispatch.
- **Resilient Worker Management:** Worker components feature continuous heartbeats, dynamic shard claim/renewal, and automatic failure handling.
- **Reliable Results Aggregation:** Implements results batch submission with ordered hashing to prevent data loss or duplication across nodes.
- **RESTful Event Monitoring:** SQLite-backed task tracking and status endpoints for tasks, shards, workers, events, and reports via `/api/v1/events`.
- *Architecture Note:* The distributed framework interfaces cleanly with Zmap via CLI—minimizing intrusiveness while vastly amplifying scale.

### 2. Enhanced IPv6 Support and Stability
Official Zmap currently has unpolished edges regarding specific IPv6 probing corner cases. This repository implements multiple low-level fixes specifically targeting the native IPv6 send-path stability:
- **Crash Fixes (`SIGFPE` Resolved):** Patched fatal arithmetic exceptions in `synscan6_make_packet` (num_source_ports=0) due to uninitialized global contexts by correctly invoking `prepare_packet6/global_initialize`.
- **Intelligent IPv6 Auto-detection:** Improved logic wherein if interface (`-i`) is omitted, Zmap automatically preferring the IPv6 default-route interface. Backed up with a `getifaddrs` fallback when standard `ioctl` fails on Linux.
- **Shard & Blocklist Hardening:** Refactored bounds and constraints to prevent `constraint_lookup_index` crashes when routing pure IPv6 shards. IPv6 probes initialize gracefully *after* CLI flag injection, ensuring complete module configuration.

## Getting Started

### Local Zmap Build
Standard CMake workflow is maintained.
```bash
cd Zmap
cmake .
make -j4
```

### Distributed Task Center and Workers
We provide intuitive quickstart scripts to establish a local/remote distributed scanning grid.

**Start the Task Center:**
```bash
./scripts/start_task_center.sh
```

**Start a Worker Node:**
```bash
./scripts/start_worker.sh
```

**Task Lifecycle Management (using `taskctl.py`):**
Create tasks, upload exact shard assignments, and track shard completion statuses rapidly using our python command line scripts.

## License
This project follows the same open-source license as the original Zmap project. Please refer to the `LICENSE` file for more details.
