# Decentralized Self-Rekeying Vault (C++23 MVP)

A modular C++23 implementation of a decentralized, zero-trust cryptographic vault. The system protects sensitive payloads using **AES-256-GCM Envelope Encryption** and splits the Master Key across a mesh of distributed devices using **Shamir's Secret Sharing (SSS)** over $GF(256)$.

When an intrusion is detected on any node in the network, the mesh automatically quarantines the compromised device, gathers a cryptographic quorum from the remaining healthy nodes, rotates the entire key hierarchy, re-encrypts the payload, and invalidates all previous key shards.

---

## Architecture Overview

The project is strictly decoupled into three layers so cryptographic primitives, network topology, and storage lifecycle can evolve independently:

```text
decentralized-rekey/
├── Makefile                 # C++23 debug & release build configuration
├── main.cpp                 # End-to-end simulation & intrusion test
├── crypto/                  # Stateless cryptographic primitives
│   ├── shamir.h / .cpp      # GF(256) Galois Field & Shamir Secret Sharing
│   └── aes_gcm.h / .cpp     # OpenSSL EVP AES-256-GCM authenticated encryption
├── mesh/                    # Node state, quorum management & intrusion events
│   ├── node.h / .cpp        # Individual device shard storage & secure wiping
│   └── network.h / .cpp     # Quorum gathering, distribution & event dispatch
└── vault/                   # Envelope encryption & automated self-rekeying
    └── vault.h / .cpp       # DEK/KEK lifecycle & intrusion recovery orchestration
```

### Cryptographic Design
1. **Envelope Encryption (`vault/` & `crypto/aes_gcm`):**
   * **Data Encryption Key (DEK):** A random 256-bit key generated per write operation to encrypt the payload via AES-256-GCM (with a 96-bit random IV and 128-bit authentication tag).
   * **Key Encryption Key (KEK / Master Key):** A random 256-bit key used exclusively to encrypt (wrap) the DEK. The Master Key is never stored whole at rest.
2. **Shamir's Secret Sharing (`crypto/shamir`):**
   * Operates byte-by-byte over the finite field $GF(256)$ using Rijndael's irreducible polynomial ($x^8 + x^4 + x^3 + x + 1$, `0x11B`).
   * Splits the 32-byte Master Key into $N$ shards (one per active node), requiring a threshold of $K$ shards to reconstruct via Lagrange interpolation at $x = 0$.
   * Uses Fermat's Little Theorem ($a^{-1} = a^{254} \bmod 0x11B$) without lookup tables to avoid cache-timing side channels.
3. **Memory Hygiene:**
   * All transient keys, polynomial coefficients, shards, and recovered plaintext buffers are explicitly scrubbed from RAM immediately after use via `OPENSSL_cleanse()`.

---

## Automated Intrusion & Rekeying Lifecycle

When `mesh.report_intrusion(node_id)` is triggered, the system executes an atomic **Decrypt-First, Wipe-Second** recovery sequence:

1. **Quarantine:** The compromised node is marked untrusted, excluded from future quorums, and its local shard is wiped.
2. **Quorum Recovery:** The vault queries the remaining healthy nodes for $K$ valid shards and reconstructs the *old* Master Key in volatile memory.
3. **Payload Decryption:** The old Master Key unwraps the DEK, which decrypts the existing payload into a temporary buffer.
4. **Global Shard Purge:** Once the plaintext is safely recovered in memory, all remaining nodes wipe their old shards.
5. **Key Rotation & Re-Sharding:** A brand-new 256-bit Master Key is generated, split across the remaining $N - 1$ healthy nodes, and distributed.
6. **Full Re-Encryption:** A brand-new DEK encrypts the payload and is wrapped under the new Master Key. All sensitive buffers in RAM are cleansed.

> **Security Guarantee:** Any shard extracted by an attacker prior to or during the intrusion is permanently invalidated—even if the attacker later compromises additional nodes, old shards cannot be combined with new shards.

---

## Prerequisites & Building

### Dependencies
* **Compiler:** GCC 13+ or Clang 16+ with full **C++23** support (`-std=c++23`)
* **OpenSSL:** `libcrypto` development headers (`libssl-dev` on Debian/Ubuntu, `openssl` via Homebrew on macOS)
* **Build Tool:** GNU Make

### Build Instructions

```bash
# Install OpenSSL headers (Ubuntu/Debian)
sudo apt-get update && sudo apt-get install -y build-essential libssl-dev

# Build both debug and release binaries
make

# Or build individually:
make debug      # Outputs ./main_debug with -g -Wall -Wextra
make release    # Outputs ./main_release with -O2 -DNDEBUG

# Clean build artifacts
make clean
```

### Running the Simulation

```bash
./main_release
```

#### Expected Output
```text
[MESH] Distributed 5 key shards across healthy nodes (Quorum: 3).
[VAULT] Payload encrypted with fresh DEK and wrapped under sharded Master Key.
[APP] Read data: TOP SECRET: Zero-trust mesh consensus root key.

[MESH ALERT] Intrusion detected on node: Device_2
[MESH] Node Device_2 quarantined and local shard wiped.
[VAULT] Initiating automated self-rekeying sequence...
[MESH] Distributed 4 key shards across healthy nodes (Quorum: 3).
[VAULT] Payload encrypted with fresh DEK and wrapped under sharded Master Key.
[VAULT] Re-encryption and re-sharding complete. Compromised shards permanently invalidated.

[APP] Post-rekey read: TOP SECRET: Zero-trust mesh consensus root key.
```

---

## MVP Limitations & Production Roadmap

This repository is an **in-process architectural MVP** designed to validate the cryptographic state machine. Before deploying across physical hardware over an untrusted network, the following upgrades are required:

* **Authenticated Read Requests (ACLs):** Currently, any caller with access to the `DecentralizedVault` instance can invoke `read_data()`. Production nodes must verify Ed25519-signed read requests against an authorized public-key registry before releasing shards.
* **Encrypted Transport (mTLS):** Replace in-memory method calls in `mesh/` with asynchronous network sockets (e.g., Boost.Asio or gRPC) secured with Mutual TLS.
* **Threshold Decryption (MPC):** Replace central Master Key reconstruction with Threshold ECIES/ElGamal so nodes compute partial decryptions locally and shards never leave their host devices.
* **Two-Phase Commit (Shadow Shards):** Store rotated shards in a `pending_shard` slot and flush re-encrypted ciphertext to disk before wiping old shards to prevent data loss on power failure mid-rekey.
* **Hardware Key Sealing:** Seal local node shards inside a TPM 2.0 or Secure Enclave bound to Measured Boot state.