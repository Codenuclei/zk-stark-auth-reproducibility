# Formal Protocol Specification, Pseudocode, and Verification Criteria

> Note: Production web-application source code (`zkstark-web` UI/server and `gbsr-wasm` production crate) remains private under institutional IP restriction. This specification provides the exact mathematical construction, algorithmic pseudocode, workload parameters, and Table VIII evaluation rubric needed for independent verification. All cryptographic, mathematical, statistical, and policy-ablation checks run in **100% Pure JDK 17 Java** under `verification/`.

## 1. Implemented vs. Proposed Scope

| Component | Repository / Prototype Status | Verification Artifact |
|---|---|---|
| Blinded-AIR + Davies-Meyer MiMC-17 + Radix-2 FRI (`F_{p^2}` PoC & `F_{p^4}` Target) | **Implemented & Executed End-to-End in Pure JDK 17 Java** (`K=1024, N=4096/16384, r=10, q=36/43`) | `verification/MinimalBlindStarkRef.java` |
| Habock (2022) Johnson-Bound Soundness (`2^-82.24` in `F_{p^4}`), CIs, Kish, Lagrange & JSON Stats | **Implemented & Executed in Pure JDK 17 Java** | `verification/MathCryptoVerifier.java` |
| Browser WebGL Shader + Timing Fingerprinting (`12` runs) | **Measured in Browser Prototype** | `data/browser_12runs_anonymized.json` |
| Rust/WASM 120 ms GBSR Compute Burst (`bucket_size = 100`) | **Measured in Browser (`12` runs) & Node (`250` runs)** | `data/node_250_timings.json` |
| Server Strict-Pinning Ablation (`N = 7,050`), Eq. (4) `L2` Check & `HMAC-SHA256` Heartbeat | **Executed in Pure JDK 17 Java** | `verification/StrictPinningAblation.java` |
| Production WASM Bundling of Blinded-FRI Prover & `>=256`-bit Field Scaling | **Future / Proposed Deployment Work** | Section VIII.B of Manuscript |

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
1. Server samples 128-bit single-use challenge alpha (30 s TTL).
2. Prover interpolates W_x(X), W_y(X), W_s(X) on subgroup H (|H|=32, Z_H(X)=X^32-1).
3. Sample CSPRNG masking polynomials B_*(X) of degree b = 4q + 4 (so b + 1 = 4q + 5 > 4q + 2 opened points per column).
4. Set W_*^{blind}(X) = W_*(X) + Z_H(X) * B_*(X) over disjoint coset D = g_shift * Omega_N.
5. Batch constraints C_1..C_5 into quotient Q(X) of degree < K = 1,024.
6. Commit domain-separated SHA-256 Merkle trees (0x00 leaves, 0x01 nodes), draw OOD point z via Fiat-Shamir, form DEEP polynomial F_0(X), run r = log2(K) = 10 radix-2 FRI folds, open q query coset+shifted tuples.
7. Server checks proof validity, alpha unconsumed, H'_DNA == H_DNA (strict pinning), and ||v_live - v_base||_2 <= eps_th.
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
4. Recovery: up to 100 polls at 10 ms intervals until execution latency <= 1.05 * baseline.
```

## 3. Table VIII & Fig. 11 Classification Criteria (`Yes* / Part.* / No*`)

- **Post-Quantum (`PQ`):** `Yes` = standard NIST/full-strength quantum resistance (`>=128`-bit PQ security); `No*` = uses hash-based primitives (`STARK/SHA-256/HMAC`) rather than Shor-vulnerable ECC/RSA, **but prototype `p = 2^61 - 1` provides only `2^30.5` Grover preimage resistance** (not 128-bit PQ security until scaled to `>=256`-bit digests); `No` = Shor-vulnerable (`ECDSA/RSA/mTLS/DPoP`) or password hash (`bcrypt`).
- **Device Binding (`Bind`):** `Yes*` = pinned WebGL shader + timing profile verified in short-window same-day tests (`5/5` WebGL pairs; multi-week persistence unvalidated); `Part.` = login key bound to host/store without continuous binding; `No` = pure bearer token or password verifier.
- **Cookie Replay Immunity (`Replay`):** `Yes*` = stolen bearer cookies alone are rejected without fresh per-request key possession (`DPoP/mTLS`) or strict cross-device hardware pinning (same-origin XSS/OS compromise excluded); `No` = post-login bearer cookies remain replayable across hosts.
- **Per-Request / Continuous Audit (`Audit`):** `Yes` = explicit cryptographic proof on every HTTP request (`DPoP`); `Part.*` = TLS connection-level `mTLS` or periodic `30 s` keyed `HMAC-SHA256` heartbeat (vulnerable to same-origin XSS DOM oracles and unlogged under concurrent HTTP server load); `No` = validated only at initial login.
- **Zero-Knowledge Privacy (`ZK`):** `Yes` = `k`-wise one-time-pad Blinded-AIR + radix-2 FRI in JDK 17 reference (`|S_open| <= 4q+2 < 4q+5 = deg(B)+1`); `No` = non-ZK signatures or symmetric hashes.
- **Session Non-Exportability (`Non-Exp`):** `Yes*` = hardened Worker-closure `HKDF` design (`no localStorage`, noting an earlier prototype bug kept tokens in page storage before hardening); `Part.` = hardware/TPM-backed or WebCrypto non-extractable keys; `No` = exportable bearer JWTs/cookies.
