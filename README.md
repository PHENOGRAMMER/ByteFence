# ByteFence

**A secure, isolated code execution platform for AI agents.**

ByteFence is a Linux-based code execution service designed to
run untrusted code inside isolated environments with controlled
access to system resources.

## Project Goals

- Secure execution of untrusted code.
- Process isolation using Linux namespaces.
- Resource enforcement using cgroups v2.
- System call filtering using seccomp-BPF.
- Restricted filesystem access.
- CPU, memory and process limits.
- Execution timeouts and output limits.
- API and developer-friendly interfaces.
- Support for AI agent integrations.

## Architecture

| Component | Technology | Responsibility |
|---|---|---|
| API | Python, FastAPI | Request handling and validation |
| Supervisor | Go | Sandbox lifecycle management |
| Isolation | Linux namespaces | Process and resource isolation |
| Resource limits | cgroups v2 | CPU, memory and PID limits |
| Syscall filtering | seccomp-BPF | Restrict system calls |

## Development Environment

- Ubuntu on WSL2
- Python 3.14+
- Go 1.26+
- Git
- Visual Studio Code with Remote - WSL

## Project Structure

```text
bytefence/
├── api/
│   ├── app/
│   └── tests/
├── supervisor/
├── docs/
├── .gitignore
└── README.md
```
