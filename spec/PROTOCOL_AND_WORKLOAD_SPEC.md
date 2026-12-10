# Formal Protocol Specification, Pseudocode, and Verification Criteria

> Note: Production web-application source code (`zkstark-web` UI/server and `gbsr-wasm` production crate) remains private under institutional IP restriction. This specification provides the exact mathematical construction, algorithmic pseudocode, workload parameters, and Table VIII evaluation rubric needed for independent verification. All cryptographic, mathematical, statistical, and policy-ablation checks run in **100% Pure JDK 17 Java** under `verification/`.

## 1. Implemented vs. Proposed Scope

| Component | Status | Artifact |
|---|---|---|
| Blinded-AIR + Davies-Meyer MiMC-17 + DEEP + radix-2 FRI, bound to server challenge α, salted leaves, masking polynomial R (`F_{p^2}` PoC & `F_{p^4}` target) | **Implemented in the pure JDK 17 reference only** (`K=1024, N=4096/16384, r=10, q=36/43`) | `verification/MinimalBlindStarkRef.java` |
| Haböck (2022) soundness terms, CIs, Kish, Lagrange break, JSON statistics | Implemented in JDK 17 | `verification/MathCryptoVerifier.java` |
| Browser WebGL fingerprint + WASM timing + 120 ms workload burst | **Measured in the earlier degree-7 browser prototype** (12 client-side runs, no server verification) | `data/browser_12runs_anonymized.json` |
| Node workload search + degree-7 prover | Measured on one machine (250 runs) | `data/node_250_timings.json` |
| Strict hardware pinning, Eq. (4) check | **Proposed policy; unit-tested in Java only.** The prototype server overwrote the stored profile on GPU mismatch and did not reject timing drift. On real data the policy rejects 5/5 genuine re-logins (thresholds uncalibrated). | `verification/StrictPinningAblation.java` |
| Keyed HMAC-SHA256 heartbeat with HKDF Worker key | **Proposed design; not implemented.** The prototype heartbeat sent `SHA-256(gbsr_hash ‖ nonce)` with no key, and its GBSR comparison was disabled by a field-name mismatch. | design-level unit check in `StrictPinningAblation.java` |
| Blinded prover in browser WASM, ≥256-bit field scaling, longitudinal FAR/FRR study | **Future work** | — |

## 2. Algorithm Pseudocode

### A. Davies-Meyer MiMC-17 Enrollment (`p = 2^61 - 1`, `T = 32` Trace Steps)
```text
Input: username u, password w
1. Sample 128-bit CSPRNG salt_u
2. s <- SHA-256(salt_u || w) mod p
3. k_t <- SHA-256("MiMC17_RC_" || t) mod p   for t = 0..30
4. Set x_0 <- s, s_t <- s
5. For t = 0..30:
     y_t   <- (x_t + k_t)^4 mod p
     x_{t+1} <- y_t^4 * (x_t + k_t) mod p
6. y_pub <- (x_{31} + s_{31}) mod p           # Davies-Meyer feed-forward
7. Extract baseline GPU/WASM/platform DNA H_DNA and 120 ms GBSR vector v_base
8. Seal local state with PBKDF2-SHA256 (600,000 iters) + AES-256-GCM; send public tuple (u, salt_u, y_pub, H_DNA, v_base) over TLS
```

### B. Blinded-AIR + Radix-2 FRI Authentication
```text
1. Server samples 128-bit single-use challenge alpha (30 s TTL); alpha is absorbed into the Fiat-Shamir transcript so a proof is valid for one challenge only.
2. Prover interpolates W_x(X), W_y(X), W_s(X) on subgroup H (|H|=32, Z_H(X)=X^32-1).
3. Sample CSPRNG masking polynomials B_*(X) of degree b = 4q + 4 (so b + 1 = 4q + 5 > 4q + 2 opened points per column).
4. Set W_*^{blind}(X) = W_*(X) + Z_H(X) * B_*(X) over disjoint coset D = g_shift * Omega_N.
5. Batch constraints C_1..C_5 into quotient Q(X) of degree < K = 1,024.
6. Commit domain-separated SHA-256 Merkle trees (0x00 leaves, 0x01 nodes; trace, Q and R leaves carry a fresh 16-byte salt). Commit a uniformly random masking polynomial R(X), deg R < K, before batching. Draw OOD point z via Fiat-Shamir, form F_0(X) = sum of DEEP quotients + b7 * R(X), run r = log2(K) = 10 radix-2 FRI folds, open q query coset+shifted tuples. The verifier derives every opened FRI position from the query index and checks each fold at the exact position.
7. Server checks proof validity, alpha unconsumed, and (proposed policy) H'_DNA == H_DNA and ||v_live - v_base||_2 <= eps_th. Note: telemetry is client-reported, so a party who knows the victim's values can submit them.
```

### C. WASM 120 ms GBSR Compute Burst Loop
```text
1. Warm-up: execute 30 baseline probes, discard first 5 (JIT stabilization), take median latency.
2. Timed Burst (120 ms wall-clock budget inside Web Worker):
   Repeat 5-unit inner blocks until elapsed >= 120 ms:
     - 8 KB array strided sum (stride = 17, L1/L2 cache pressure)
     - 2,000-step 32-bit unsigned Fibonacci wraparound chain (ALU pressure)
     - 499 float64 sqrt(i).sin().cos() iterations (FPU pressure)
3. Quantize completed iterations n* to bucket_size = 100 (n* = round(n / 100) * 100).
   (Prototype note: the implemented artifact hash also includes raw float timings, so it is not stable across runs; Eq. (5) describes the idealised quantised design. Measured BWTS phases were 193-2,986 ms including warm-up and recovery polling.)
4. Recovery: up to 100 polls at 10 ms intervals until execution latency <= 1.05 * baseline.
```

## 3. Table VIII & Fig. 11 Classification Criteria

Ratings describe what was **demonstrated**, not what is designed. † = Java reference only.

- **Post-Quantum (`PQ`):** `Yes` = >=128-bit PQ security. Proposed = **No\*** (hash-based, but 61-bit elements give ~2^30.5 Grover preimage resistance).
- **Device Binding (`Bind`):** `Yes` = binding enforced and validated on genuine/impostor data. Proposed = **No** (prototype overwrote profiles; the specified strict rule rejects 5/5 genuine same-GPU re-logins; no FAR/FRR data).
- **Replay (`Replay`):** `Yes` = stolen session credentials alone are rejected. Proposed = **Part.†** (login proof bound to a single-use challenge in the Java reference; post-login session replay protection was not enforced in the prototype).
- **Per-Request / Continuous Audit (`Audit`):** `Yes` = proof on every request (DPoP). Proposed = **Part.\*** (30 s heartbeat; unkeyed in the prototype, keyed HMAC is design-only).
- **Zero-Knowledge (`ZK`):** Proposed = **Yes†** (masked trace, masking polynomial R and salted leaves in the Java reference; honest-verifier ZK in the ROM, proof sketch).
- **Session Non-Exportability (`Non-Exp`):** Proposed = **No** (prototype kept tokens in localStorage; the Worker/HKDF design is not implemented).
