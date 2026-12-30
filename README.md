# BLE GATT & Matter-Style Secure Provisioning and Local Control (C99)

This is part 10 of a 12-project Modern IoT and embedded systems series.

A zero-heap, libc-only C99 implementation of BLE GATT transport, Matter-style device commissioning, and encrypted local control for a smart IoT endpoint such as a smart plug or dimmable light. Every cryptographic primitive (SHA-256, HMAC-SHA256, HKDF-SHA256, AES-128-CCM, and X25519) is written from scratch in portable C99 with constant-time secret comparisons and validated against official FIPS, NIST, and IETF RFC test vectors.

All benchmarks in this repository run deterministically with `seed=42`, and every metric reported below is read directly from `outputs/benchmark_summary.json`. This project implements a **Matter-style** commissioning flow for learning and portfolio demonstration; it is **not** certified Matter and does not claim Matter specification compliance.

## Demo Video

Watch the 15.0 s 720p live protocol and defense dashboard: [outputs/10_iot_ble_provisioning_demo.mp4](outputs/10_iot_ble_provisioning_demo.mp4)

The dashboard plays back a real C99 commissioning and attack-defense run: live device state transitions (`UNPROVISIONED` -> `COMMISSIONING` -> `OPERATIONAL` -> `UNPROVISIONED` -> `LOCKED OUT`), a step-by-step phone-to-device sequence diagram, a newest-first event log that never runs ahead of the on-screen clock, and monotonic attack counters alongside simulated flash wear.

## Security Concepts Explained (PEEL)

- **Device Attestation:** Attestation lets the phone verify that it is talking to a genuine device before trusting it. Each device holds a factory X25519 attestation keypair and a compact Device Attestation Certificate (DAC) authenticated by a Product Attestation Authority (PAA) root key. During step 1, the phone sends a fresh 16-byte nonce and ephemeral X25519 public key; the device proves live possession of its private key by computing a Diffie-Hellman shared secret and returning an HMAC proof over the nonce and DAC. That stops a cloned or rogue BLE peripheral from impersonating a real product during pairing.
- **PAKE (Password-Authenticated Key Exchange):** A PAKE binds the session key to an 8-digit setup code printed on the device so a nearby attacker cannot complete pairing without reading the code. Here, both sides run an ephemeral X25519 exchange and fold a PBKDF2-stretched verifier of the 8-digit code and the full handshake transcript into HKDF-Extract, followed by explicit key confirmation (`cP` from phone first, then `cD` from device). If an attacker swaps ephemeral keys or guesses the wrong code, `cP` fails constant-time verification and the device wipes its ephemeral state. This links physical possession of the setup code directly to the cryptographic session.
- **HKDF (HMAC-Based Key Derivation Function, RFC 5869):** Raw Diffie-Hellman outputs should not be used directly as AES keys or reused across directions. HKDF splits key derivation into Extract (compressing input keying material with a salt into a pseudorandom key) and Expand (stretching that key with domain-separated `info` strings into distinct directional keys). In this firmware, HKDF derives separate phone-to-device and device-to-phone AES-128 keys for commissioning, operational control, and session resumption. Separating keys by purpose and direction prevents reflection attacks and keeps a compromised sub-key from exposing other phases.
- **AES-128-CCM (Counter with CBC-MAC, NIST SP 800-38C / RFC 3610):** Encryption alone hides payload bytes but does not stop an attacker from flipping bits in transit. AES-128-CCM combines AES-CTR encryption with a 128-bit CBC-MAC authentication tag that covers both the plaintext and unencrypted header fields (Additional Authenticated Data, such as `session_id`, `msg_counter`, and `flags`). On decryption, the C99 implementation verifies the tag in constant time and zeroes the output buffer immediately if even one bit is modified. That guarantees confidentiality and integrity for Wi-Fi credentials, operational keys, and every local control command.
- **Sliding Replay Window:** Without replay tracking, an attacker could record a valid encrypted "turn plug ON" frame and send it again later. Each control frame carries a monotonic 32-bit counter bound into the AES-CCM nonce and AAD, and the device tracks accepted counters using a 64-bit bitmask window (`max_counter` plus the 63 preceding counters). Duplicate counters and frames older than `max_counter - 63` are rejected immediately, while legitimate out-of-order BLE packets within the 64-frame window are accepted once. Importantly, the device verifies the AES-CCM tag before advancing the window, so an unauthenticated attacker cannot force the window forward with a fake high counter.

## Commissioning Sequence

```mermaid
sequenceDiagram
    participant P as Phone (Commissioner)
    participant D as IoT Device (C99)
    Note over P,D: GATT Provisioning Service (0xFFF6), ATT MTU 23..247 B
    P->>D: 1. ATT_REQ (49 B: 16B nonce + ephem X25519 pub)
    D->>P: 2. ATT_RESP (109 B: DAC + X25519/HMAC live proof)
    Note over P: Verify DAC against PAA root & live proof
    P->>D: 3. PAKE_1 (33 B: phone ephem X25519 pub)
    D->>P: 4. PAKE_2 (49 B: dev ephem X25519 pub + 16B salt)
    Note over P,D: w = PBKDF2(8-digit code, salt, 1000) + HKDF(w, DH || transcript)
    P->>D: 5. PAKE_3 (33 B: cP phone key confirmation)
    Note over D: Constant-time check cP; on fail -> backoff / lockout in flash
    D->>P: 6. PAKE_4 (33 B: cD device key confirmation)
    P->>D: 7. WIFI_CRED (AES-128-CCM encrypted SSID + PSK + 16B tag)
    D->>P: 8. WIFI_ACK (AES-128-CCM)
    P->>D: 9. OP_CRED (AES-128-CCM Fabric ID, Node ID, op_master_key)
    D->>P: 10. OP_ACK -> State = OPERATIONAL
    Note over P,D: GATT Control Service (0xFFF7): AES-128-CCM + 64-bit replay window + Resumption
```

![Commissioning Flow and BLE Link Timing](outputs/fig1_commissioning_flow_and_timing.png)

## Benchmark Results

### 1. Official Cryptographic Test Vectors

Every primitive is validated in the native C test runner (`c_core/tests/test_c_core.c`) and cross-checked against Python's `hashlib` and `hmac` in `tests/test_ble_prov.py`.

| Primitive | Standard / Reference | Checks Passed | Status |
|---|---|---:|---|
| SHA-256 | FIPS 180-4 (incl. 1M `'a'` stream) | 4 / 4 | Pass |
| HMAC-SHA256 | RFC 4231 (Cases 1, 2, 3, 4, 6, 7) | 6 / 6 | Pass |
| HKDF-SHA256 | RFC 5869 (Cases 1, 2, 3) | 5 / 5 | Pass |
| AES-128 Block | FIPS 197 Appendix C.1 | 1 / 1 | Pass |
| AES-128-CCM | RFC 3610 (#1, #2, #4) & NIST SP 800-38C (Ex 1, 2) + tamper | 13 / 13 | Pass |
| X25519 | RFC 7748 Sec 5.2 (incl. 1,000 iters) & Sec 6.1 + zero-point reject | 11 / 11 | Pass |
| Python cross-check | `hashlib.sha256`, `hmac`, `pbkdf2_hmac` | Exact match | Pass |

### 2. Attack Evaluation vs Plaintext Hobby Baseline

The baseline models a typical hobby BLE smart plug: a plaintext JSON write of Wi-Fi credentials on a writable GATT characteristic and an unauthenticated 2-byte control characteristic with no MAC, no replay counter, and naive framing.

| Attack Category | Attempts | Ours (C99 Secure Stack) | Baseline (Plaintext Hobby BLE) |
|---|---:|---:|---:|
| Replay (re-sent control frames) | 100 | **100 / 100 (100%)** | 0 / 100 (0%) |
| Bit-flip / Tamper (CCM integrity) | 100 | **100 / 100 (100%)** | 0 / 100 (0%) |
| Wrong setup code / Brute force | 100 | **100 / 100 (100%)** | 0 / 100 (0%) |
| MITM ephemeral key substitution | 50 | **50 / 50 (100%)** | 0 / 50 (0%) |
| Downgrade / Unauthenticated control | 50 | **50 / 50 (100%)** | 0 / 50 (0%) |
| Truncated / Oversized GATT fragments | 100 | **100 / 100 (100%)** | 0 / 100 (0%) |
| **Total simulated attacks** | **500** | **500 / 500 (100%)** | **0 / 500 (0%)** |

In addition, the plaintext baseline leaked the Wi-Fi SSID and PSK in cleartext over BLE GATT, whereas our stack encrypts them under AES-128-CCM. Session resumption (epoch 1 -> epoch 2) and authenticated decommission / factory reset (erasing all secret slots in simulated flash) both passed.

![Attack Results and Brute-Force Lockout](outputs/fig2_attack_results.png)

### 3. Brute-Force Lockout Analysis (8-Digit Setup Code)

Failed PAKE attempts are persisted in simulated flash (`BLE_SLOT_LOCKOUT_STATE`) so power-cycling the device does not clear the counter. Backoff delays step through 0 s (attempts 1 to 3), 5 s (4), 15 s (5), 60 s (6), 300 s (7), and a hard 3,600 s (1-hour) lockout from attempt 8 onward.

| Configuration | Keyspace | Expected Guesses | Rate / Delay | Expected Time to Crack |
|---|---:|---:|---|---:|
| No lockout (unthrottled BLE) | 100,000,000 | 50,000,000 | 50 attempts/s | **11.57 days** |
| Exponential backoff + hard lockout (>=8) | 100,000,000 | 50,000,000 | 3,600 s/attempt | **5,703.9 years** |

### 4. BLE Commissioning Over Simulated Packet Loss (150 trials/point, 15 ms interval, max 3 retries/fragment)

| ATT MTU | Packet Loss | Success Rate | Median Time | p95 Time | Mean Frames | Mean Retries |
|---:|---:|---:|---:|---:|---:|---:|
| 23 B (BLE 4.0) | 0% | 100.00% | 450.0 ms | 450.0 ms | 30.0 | 0.00 |
| 23 B (BLE 4.0) | 5% | 100.00% | 495.0 ms | 570.0 ms | 31.6 | 1.59 |
| 23 B (BLE 4.0) | 10% | 99.33% | 540.0 ms | 630.0 ms | 33.1 | 3.05 |
| 23 B (BLE 4.0) | 20% | 94.67% | 660.0 ms | 838.5 ms | 37.3 | 7.32 |
| 64 B | 0% | 100.00% | 180.0 ms | 180.0 ms | 12.0 | 0.00 |
| 64 B | 10% | 100.00% | 210.0 ms | 300.0 ms | 13.3 | 1.31 |
| 64 B | 20% | 97.33% | 270.0 ms | 390.0 ms | 15.1 | 3.10 |
| 247 B (BLE 4.2+ DLE) | 0% | 100.00% | 150.0 ms | 150.0 ms | 10.0 | 0.00 |
| 247 B (BLE 4.2+ DLE) | 10% | 99.33% | 180.0 ms | 240.0 ms | 11.0 | 1.01 |
| 247 B (BLE 4.2+ DLE) | 20% | 98.67% | 240.0 ms | 319.5 ms | 12.6 | 2.64 |

### 5. GATT/ATT Parser Fuzzing

| Metric | Result |
|---|---:|
| Total fuzz frames (random, oversized, bad handles, truncated, orphan cont) | 60,000 |
| Strictly rejected malformed frames | 59,999 |
| Valid random frames accepted | 1 |
| Unsafe accepts | **0** |
| Crashes / ASan / UBSan findings | **0** |

### 6. Embedded Footprint and Host Crypto Latency

Code sizes are measured with `objdump -h` and `size` on the `gcc -std=c99 -O2 -fPIC` object files. Static RAM is the exact `sizeof` of each device context struct; `nm -u` confirms **0** heap symbols (`malloc`, `calloc`, `realloc`, `free`).

| Module | `.text` (B) | `.rodata` (B) | Static RAM (B) |
|---|---:|---:|---:|
| `ble_crypto.o` | 10,045 | 708 | 0 |
| `ble_storage.o` | 635 | 0 | 852 |
| `ble_gatt.o` | 2,325 | 8 | 980 |
| `ble_commissioning.o` | 7,937 | 116 | 664 |
| `ble_control.o` | 3,496 | 14 | 56 |
| **Total** | **24,438 (23.87 KiB)** | **846 (0.83 KiB)** | **2,552 (2.49 KiB)** |

Host x86_64 cryptographic latencies (measured via `ctypes` into `libble_prov.so` compiled with `-O2`, not MCU hardware):

| Operation | Host Latency (x86_64) |
|---|---:|
| HKDF-SHA256 (64 B OKM) | 4.91 us |
| AES-128-CCM (64 B frame, 16 B tag) | 5.85 us |
| Session Resumption (HMAC + HKDF + HMAC) | 11.00 us |
| X25519 Scalar Multiplication | 861.22 us |
| PAKE Step (PBKDF2 1,000 iters + X25519 + HKDF + HMAC) | 2,017.41 us (2.02 ms) |
| Full Commissioning Crypto (both sides end-to-end) | 9,266.21 us (9.27 ms) |

![Footprint and Host Crypto Latency](outputs/fig3_crypto_cost_footprint.png)

## Threat Model and Honest Limitations

- **Simulated BLE Link:** ATT framing, MTU fragmentation, packet loss, and connection intervals are simulated in software. No physical BLE radio stack (such as NimBLE or Zephyr) is driven here.
- **Matter-Style, Not Certified Matter:** The protocol mirrors Matter's architecture (attestation, setup-code PAKE, HKDF session keys, encrypted Wi-Fi delivery, operational fabric/node credentials, encrypted local control), but it uses compact custom binary PDUs rather than Matter TLV, X.509 DER certificates, or certified PASE/CASE state machines.
- **PASE-Like vs Full SPAKE2+:** Our PAKE folds a PBKDF2-stretched verifier of the 8-digit setup code and ephemeral X25519 DH into HKDF with phone-first confirmation. This stops online brute-force (via flash-persisted lockout) and stops active MITM key substitution, but an active attacker who impersonates the device to a legitimate phone and captures `cP` could mount an offline dictionary search against the 8-digit code. Full Matter PASE uses SPAKE2+ over P-256 to eliminate that offline search vector.
- **Host-Measured Latency:** All microsecond timings were measured on an x86_64 host CPU, not on a Cortex-M4 or ESP32-S3 microcontroller.
- **Side-Channel Scope:** Secret comparisons and key wiping use constant-time loops (`ble_ct_memcmp`, `ble_ct_zero`) and X25519 uses a constant-time Montgomery ladder, but the AES S-box uses a lookup table and the code is not hardened against power analysis or electromagnetic (EM) side-channel attacks.
- **Test-Only Keys:** All PAA root keys, setup codes, and RFC vectors in the test suite and benchmark scripts are hard-coded test-only values. Production deployments must inject unique per-device factory credentials and use a hardware TRNG.

## Build and Run

```bash
# 1. Build shared library, native C test runner, and ASan/UBSan runner
bash build.sh

# 2. Run native C test suite (118 checks incl. all official vectors + 60k fuzz)
./c_core/test_c_core
./c_core/test_c_core_asan

# 3. Verify zero heap symbols and inspect footprint
nm -u c_core/src/*.o
size c_core/src/*.o

# 4. Run Python benchmark, charts, video, and pytest suite
python -m python.run_benchmark
python -m python.generate_visuals
pytest -v
```

## Repository Layout

```
iot-ble-secure-provisioning-c/
├── LICENSE
├── Makefile
├── build.sh
├── pyproject.toml
├── requirements.txt
├── README.md
├── c_core/
│   ├── include/
│   │   ├── ble_crypto.h
│   │   ├── ble_storage.h
│   │   ├── ble_gatt.h
│   │   ├── ble_commissioning.h
│   │   └── ble_control.h
│   ├── src/
│   │   ├── ble_crypto.c
│   │   ├── ble_storage.c
│   │   ├── ble_gatt.c
│   │   ├── ble_commissioning.c
│   │   └── ble_control.c
│   └── tests/
│       └── test_c_core.c
├── python/
│   ├── c_bridge.py
│   ├── baselines.py
│   ├── run_benchmark.py
│   └── generate_visuals.py
├── tests/
│   └── test_ble_prov.py
└── outputs/
    ├── benchmark_summary.json
    ├── fig1_commissioning_flow_and_timing.png
    ├── fig2_attack_results.png
    ├── fig3_crypto_cost_footprint.png
    └── 10_iot_ble_provisioning_demo.mp4
```

## Licence

MIT License, Copyright (c) 2026 Aasutosh Verma. All cryptographic primitives and protocol modules in this repository were written from scratch in C99 with no third-party vendored code.
