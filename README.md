## Crypto Vault GUI

Crypto Vault GUI is a small desktop application that lets you encrypt and decrypt sensitive text locally using Rust and Tauri (AES‑256‑GCM for encryption and Argon2 for key derivation).

This is my **first Rust project**, built as part of my journey to learn the language and get familiar with the Rust ecosystem (error handling, modules, and basic cryptography patterns). The focus of the project is the Rust backend and not frontend design.

The user interface (HTML, CSS, JavaScript) was generated using **Figma Make** and **Claude code**, then integrated into this Tauri app. I intentionally did not hand‑craft the UI so I could keep my attention on learning Rust rather than interface design.

graph TD
    subgraph Frontend ["UI Layer (Vanilla JS, HTML, CSS)"]
        UI[User Interface]
        State[DOM State Management]
    end

    subgraph Bridge ["Tauri IPC (Inter-Process Communication)"]
        Invoke[Tauri Commands Bridge]
    end

    subgraph Backend ["Core Engine (Rust)"]
        Cmds[Command Handlers]
        Crypto[Crypto Module: AES-GCM]
        KDF[Key Derivation: PBKDF2 / Argon2]
        IO[File System I/O]
    end

    subgraph Storage ["Local Operating System"]
        Disk[(Encrypted .vault Files)]
    end

    UI <-->|JSON Payloads| Invoke
    Invoke <--> Cmds
    Cmds --> Crypto
    Cmds --> KDF
    Cmds --> IO
    IO <--> Disk

    style Frontend fill:#1e2229,stroke:#3b82f6,color:#fff
    style Backend fill:#1e2229,stroke:#eab308,color:#fff
    style Disk fill:#0f172a,stroke:#4ade80,color:#fff
    