import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure JDK 17 Full Cryptographic Reference for ZK-STARK Hardware-Bound Authentication.
 *
 * Implements (zero external dependencies, clean-room academic code):
 *   1. Exact Mersenne prime arithmetic p = 2^61 - 1, F_{p^2} = F_p[i]/(i^2 + 1),
 *      and F_{p^4} = F_{p^2}[j]/(j^2 - delta) verified by Euler's criterion.
 *   2. 32-round Davies-Meyer MiMC-17 password tag y_pub = E(s) + s mod p.
 *   3. Three-column Blinded-AIR trace (W_x, W_y, W_s) interpolated on subgroup H (|H| = 32),
 *      independently masked with Z_H(X) * B_*(X) of degree b = 4q + 4 (> 4q + 2 opened points),
 *      AIR constraints C1..C5 -> quotient Q(X), domain-separated SHA-256 Merkle trees (0x00 / 0x01),
 *      Fiat-Shamir Transcript bound to the server login challenge, salted Merkle leaves, DEEP OOD challenge z,
 *      7-term F_0(X) including a committed random masking polynomial R (deg R < K), and r = 10 radix-2 FRI folds.
 *   4. Executes BOTH:
 *      - PoC configuration: F_{p^2}, K = 1,024, N = 4,096 (rho = 1/4), r = 10, q = 36 (2^-29.88 Johnson)
 *      - Target configuration: F_{p^4}, K = 1,024, N = 16,384 (rho = 1/16), r = 10, q = 43 (2^-82.24 Johnson)
 *   5. Multi-run JIT-warmed Mean +/- SD benchmark, completeness, multi-login zero-knowledge
 *      unlinkability, wrong-password rejection, OOD tamper rejection, and FRI final tamper rejection.
 */
public final class MinimalBlindStarkRef {

    public static final long P = (1L << 61) - 1L; // 2305843009213693951, p mod 4 == 3
    public static final BigInteger BIG_P = BigInteger.valueOf(P);

    public static final int T_STEPS = 32;
    public static final int K_DEGREE = 1024;
    public static final int FRI_ROUNDS = 10; // log2(1024)

    private static final SecureRandom RNG = new SecureRandom();
    private static final double LOG2 = Math.log(2.0);

    // -------------------------------------------------------------------------
    // 1. Exact F_p Arithmetic (p = 2^61 - 1) using Java 17 Math.multiplyHigh
    // -------------------------------------------------------------------------
    static long fpNorm(long a) {
        long r = a % P;
        return r < 0 ? r + P : r;
    }

    static long fpAdd(long a, long b) {
        long s = a + b;
        return s >= P ? s - P : s;
    }

    static long fpSub(long a, long b) {
        long d = a - b;
        return d < 0 ? d + P : d;
    }

    static long fpNeg(long a) {
        return a == 0 ? 0 : P - a;
    }

    static long fpMul(long a, long b) {
        // Both a and b in [0, P - 1] < 2^61 => a*b < 2^122 (positive signed inputs).
        long lo = a * b;
        long hi = Math.multiplyHigh(a, b);
        long res = (lo & P) + ((hi << 3) | (lo >>> 61));
        res = (res & P) + (res >>> 61);
        return res >= P ? res - P : res;
    }

    static long fpPow(long base, long exp) {
        long r = 1L;
        long cur = base;
        long e = exp;
        while (e > 0) {
            if ((e & 1L) != 0L) r = fpMul(r, cur);
            cur = fpMul(cur, cur);
            e >>>= 1;
        }
        return r;
    }

    static long fpInv(long a) {
        if (a == 0L) throw new ArithmeticException("Zero inverse in F_p");
        return fpPow(a, P - 2L);
    }

    static long uniformFp() {
        // Rejection sampling in [0, 2^61 - 1] discarding == P so output is uniform in [0, P - 1].
        while (true) {
            long cand = RNG.nextLong() & P;
            if (cand < P) return cand;
        }
    }

    // -------------------------------------------------------------------------
    // 2. Quadratic Extension F_{p^2} = F_p[i] / (i^2 + 1)
    // -------------------------------------------------------------------------
    public static final class Fp2 {
        public final long a, b;

        public Fp2(long a, long b) {
            this.a = fpNorm(a);
            this.b = fpNorm(b);
        }

        public static Fp2 raw(long a, long b) {
            return new Fp2(a, b, true);
        }

        private Fp2(long a, long b, boolean rawMarker) {
            this.a = a;
            this.b = b;
        }

        public static final Fp2 ZERO = Fp2.raw(0L, 0L);
        public static final Fp2 ONE = Fp2.raw(1L, 0L);
        public static final Fp2 TWO_INV = Fp2.raw((P + 1L) >>> 1, 0L);

        public Fp2 add(Fp2 o) { return Fp2.raw(fpAdd(a, o.a), fpAdd(b, o.b)); }
        public Fp2 sub(Fp2 o) { return Fp2.raw(fpSub(a, o.a), fpSub(b, o.b)); }
        public Fp2 neg()      { return Fp2.raw(fpNeg(a), fpNeg(b)); }

        public Fp2 mul(Fp2 o) {
            long ac = fpMul(a, o.a);
            long bd = fpMul(b, o.b);
            long ad = fpMul(a, o.b);
            long bc = fpMul(b, o.a);
            return Fp2.raw(fpSub(ac, bd), fpAdd(ad, bc));
        }

        public Fp2 sq() {
            long aa = fpMul(a, a);
            long bb = fpMul(b, b);
            long ab = fpMul(a, b);
            return Fp2.raw(fpSub(aa, bb), fpAdd(ab, ab));
        }

        public Fp2 inv() {
            long norm = fpAdd(fpMul(a, a), fpMul(b, b));
            long nInv = fpInv(norm);
            return Fp2.raw(fpMul(a, nInv), fpMul(fpNeg(b), nInv));
        }

        public Fp2 div(Fp2 o) { return mul(o.inv()); }

        public Fp2 pow(long e) {
            Fp2 res = ONE, cur = this;
            while (e > 0) {
                if ((e & 1L) != 0L) res = res.mul(cur);
                cur = cur.sq();
                e >>>= 1;
            }
            return res;
        }

        public Fp2 powBig(BigInteger e) {
            Fp2 res = ONE, cur = this;
            for (int bit = 0; bit < e.bitLength(); bit++) {
                if (e.testBit(bit)) res = res.mul(cur);
                cur = cur.sq();
            }
            return res;
        }

        public byte[] toBytes() {
            ByteBuffer buf = ByteBuffer.allocate(16);
            buf.putLong(a).putLong(b);
            return buf.array();
        }

        @Override
        public boolean equals(Object obj) {
            if (this == obj) return true;
            if (!(obj instanceof Fp2 o)) return false;
            return a == o.a && b == o.b;
        }

        @Override
        public int hashCode() {
            return Long.hashCode(a * 31L + b);
        }

        @Override
        public String toString() {
            return "Fp2(" + a + ", " + b + ")";
        }
    }

    // -------------------------------------------------------------------------
    // 3. Quartic Extension F_{p^4} = F_{p^2}[j] / (j^2 - DELTA)
    // -------------------------------------------------------------------------
    public static final class Fp4 {
        public final Fp2 c0, c1;

        // Verified quadratic non-residue DELTA in F_{p^2}:
        // Since norm(DELTA) = u^2 + v^2 must satisfy norm^{(p-1)/2} == p - 1 in F_p,
        // find smallest integer u >= 1 such that u^2 + 1 is quadratic non-residue mod p.
        public static final Fp2 DELTA = findNonResidueInFp2();
        public static final Fp4 ZERO = new Fp4(Fp2.ZERO, Fp2.ZERO);
        public static final Fp4 ONE = new Fp4(Fp2.ONE, Fp2.ZERO);
        public static final Fp4 TWO_INV = new Fp4(Fp2.TWO_INV, Fp2.ZERO);

        private static Fp2 findNonResidueInFp2() {
            for (long u = 1; u < 1000; u++) {
                long norm = fpAdd(fpMul(u, u), 1L);
                if (fpPow(norm, (P - 1L) >>> 1) == P - 1L) {
                    return Fp2.raw(u, 1L);
                }
            }
            throw new IllegalStateException("Failed to find QNR in F_{p^2}");
        }

        public Fp4(Fp2 c0, Fp2 c1) {
            this.c0 = c0;
            this.c1 = c1;
        }

        public static Fp4 fromFp(long a) {
            return new Fp4(new Fp2(a, 0L), Fp2.ZERO);
        }

        public Fp4 add(Fp4 o) { return new Fp4(c0.add(o.c0), c1.add(o.c1)); }
        public Fp4 sub(Fp4 o) { return new Fp4(c0.sub(o.c0), c1.sub(o.c1)); }
        public Fp4 neg()      { return new Fp4(c0.neg(), c1.neg()); }

        public Fp4 mul(Fp4 o) {
            // (c0 + c1*j)(d0 + d1*j) = (c0*d0 + c1*d1*DELTA) + (c0*d1 + c1*d0)*j
            Fp2 c0d0 = c0.mul(o.c0);
            Fp2 c1d1 = c1.mul(o.c1);
            Fp2 cross = c0.add(c1).mul(o.c0.add(o.c1)).sub(c0d0).sub(c1d1);
            return new Fp4(c0d0.add(c1d1.mul(DELTA)), cross);
        }

        public Fp4 sq() {
            Fp2 a2 = c0.sq();
            Fp2 b2 = c1.sq();
            Fp2 ab = c0.mul(c1);
            return new Fp4(a2.add(b2.mul(DELTA)), ab.add(ab));
        }

        public Fp4 inv() {
            // 1/(c0 + c1*j) = (c0 - c1*j) / (c0^2 - c1^2 * DELTA)
            Fp2 denom = c0.sq().sub(c1.sq().mul(DELTA));
            Fp2 dInv = denom.inv();
            return new Fp4(c0.mul(dInv), c1.neg().mul(dInv));
        }

        public Fp4 div(Fp4 o) { return mul(o.inv()); }

        public Fp4 pow(long e) {
            Fp4 res = ONE, cur = this;
            while (e > 0) {
                if ((e & 1L) != 0L) res = res.mul(cur);
                cur = cur.sq();
                e >>>= 1;
            }
            return res;
        }

        public byte[] toBytes() {
            ByteBuffer buf = ByteBuffer.allocate(32);
            buf.putLong(c0.a).putLong(c0.b).putLong(c1.a).putLong(c1.b);
            return buf.array();
        }

        @Override
        public boolean equals(Object obj) {
            if (this == obj) return true;
            if (!(obj instanceof Fp4 o)) return false;
            return c0.equals(o.c0) && c1.equals(o.c1);
        }

        @Override
        public int hashCode() {
            return c0.hashCode() * 31 + c1.hashCode();
        }

        @Override
        public String toString() {
            return "Fp4(" + c0 + ", " + c1 + ")";
        }
    }

    // Generic Field Abstraction so ONE shared AIR + DEEP + Radix-2 FRI engine executes both F_{p^2} and F_{p^4}
    public interface ExtField<F> {
        F zero();
        F one();
        F twoInv();
        F fromFp(long a);
        F add(F x, F y);
        F sub(F x, F y);
        F neg(F x);
        F mul(F x, F y);
        F inv(F x);
        default F div(F x, F y) { return mul(x, inv(y)); }
        F pow(F x, long e);
        F pow4(F x);
        byte[] toBytes(F x);
        F randomElem();
        F challengeElem(byte[] d1, byte[] d2, byte[] d3, byte[] d4);
        F find2AdicGen(int order);
        F findCosetShift(int order);
        F[] newArray(int len);
        String label();
        int extDegree();
    }

    public static final ExtField<Fp2> FIELD_FP2 = new ExtField<>() {
        @Override public Fp2 zero() { return Fp2.ZERO; }
        @Override public Fp2 one() { return Fp2.ONE; }
        @Override public Fp2 twoInv() { return Fp2.TWO_INV; }
        @Override public Fp2 fromFp(long a) { return new Fp2(a, 0L); }
        @Override public Fp2 add(Fp2 x, Fp2 y) { return x.add(y); }
        @Override public Fp2 sub(Fp2 x, Fp2 y) { return x.sub(y); }
        @Override public Fp2 neg(Fp2 x) { return x.neg(); }
        @Override public Fp2 mul(Fp2 x, Fp2 y) { return x.mul(y); }
        @Override public Fp2 inv(Fp2 x) { return x.inv(); }
        @Override public Fp2 pow(Fp2 x, long e) { return x.pow(e); }
        @Override public Fp2 pow4(Fp2 x) { Fp2 s = x.sq(); return s.sq(); }
        @Override public byte[] toBytes(Fp2 x) { return x.toBytes(); }
        @Override public Fp2 randomElem() { return Fp2.raw(uniformFp(), uniformFp()); }
        @Override public Fp2 challengeElem(byte[] d1, byte[] d2, byte[] d3, byte[] d4) {
            return new Fp2(bytesToLongModP(d1), bytesToLongModP(d2));
        }
        @Override public Fp2 find2AdicGen(int order) {
            BigInteger pm1Div = BIG_P.multiply(BIG_P).subtract(BigInteger.ONE).divide(BigInteger.valueOf(order));
            for (long x = 2; x < 100_000; x++) {
                Fp2 cand = new Fp2(x, 1L).powBig(pm1Div);
                if (!cand.pow(order / 2).equals(Fp2.ONE) && cand.pow(order).equals(Fp2.ONE)) return cand;
            }
            throw new IllegalStateException("No 2-adic gen");
        }
        @Override public Fp2 findCosetShift(int order) {
            for (long x = 3; x < 100_000; x++) {
                Fp2 g = new Fp2(x, 5L);
                if (!g.pow(order).equals(Fp2.ONE)) return g;
            }
            throw new IllegalStateException("No coset shift");
        }
        @Override public Fp2[] newArray(int len) { return new Fp2[len]; }
        @Override public String label() { return "F_{p^2}"; }
        @Override public int extDegree() { return 2; }
    };

    public static final ExtField<Fp4> FIELD_FP4 = new ExtField<>() {
        @Override public Fp4 zero() { return Fp4.ZERO; }
        @Override public Fp4 one() { return Fp4.ONE; }
        @Override public Fp4 twoInv() { return Fp4.TWO_INV; }
        @Override public Fp4 fromFp(long a) { return Fp4.fromFp(a); }
        @Override public Fp4 add(Fp4 x, Fp4 y) { return x.add(y); }
        @Override public Fp4 sub(Fp4 x, Fp4 y) { return x.sub(y); }
        @Override public Fp4 neg(Fp4 x) { return x.neg(); }
        @Override public Fp4 mul(Fp4 x, Fp4 y) { return x.mul(y); }
        @Override public Fp4 inv(Fp4 x) { return x.inv(); }
        @Override public Fp4 pow(Fp4 x, long e) { return x.pow(e); }
        @Override public Fp4 pow4(Fp4 x) { Fp4 s = x.sq(); return s.sq(); }
        @Override public byte[] toBytes(Fp4 x) { return x.toBytes(); }
        @Override public Fp4 randomElem() {
            return new Fp4(Fp2.raw(uniformFp(), uniformFp()), Fp2.raw(uniformFp(), uniformFp()));
        }
        @Override public Fp4 challengeElem(byte[] d1, byte[] d2, byte[] d3, byte[] d4) {
            return new Fp4(
                new Fp2(bytesToLongModP(d1), bytesToLongModP(d2)),
                new Fp2(bytesToLongModP(d3), bytesToLongModP(d4))
            );
        }
        @Override public Fp4 find2AdicGen(int order) {
            // Omega_N is a subgroup of F_{p^2}^* <= F_{p^4}^* since 2^{62} | (p^2 - 1).
            Fp2 g2 = FIELD_FP2.find2AdicGen(order);
            return new Fp4(g2, Fp2.ZERO);
        }
        @Override public Fp4 findCosetShift(int order) {
            for (long x = 3; x < 100_000; x++) {
                Fp4 g = new Fp4(new Fp2(x, 5L), new Fp2(1L, x));
                if (!g.pow(order).equals(Fp4.ONE)) return g;
            }
            throw new IllegalStateException("No coset shift");
        }
        @Override public Fp4[] newArray(int len) { return new Fp4[len]; }
        @Override public String label() { return "F_{p^4}"; }
        @Override public int extDegree() { return 4; }
    };

    // -------------------------------------------------------------------------
    // 4. Domain-Separated SHA-256 Merkle Tree & Fiat-Shamir Transcript
    // -------------------------------------------------------------------------
    static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) md.update(p);
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static long bytesToLongModP(byte[] digest) {
        return new BigInteger(1, digest).mod(BIG_P).longValue();
    }

    static byte[] hashLeaf(byte[] data) {
        return sha256(new byte[]{0x00}, data);
    }

    static byte[] hashNode(byte[] left, byte[] right) {
        return sha256(new byte[]{0x01}, left, right);
    }

    static final class MerkleTree {
        final byte[] root;
        final List<byte[][]> levels;

        MerkleTree(byte[][] items) {
            int n = items.length;
            levels = new ArrayList<>();
            byte[][] cur = new byte[n][];
            for (int i = 0; i < n; i++) cur[i] = hashLeaf(items[i]);
            levels.add(cur);
            while (cur.length > 1) {
                byte[][] nxt = new byte[cur.length / 2][];
                for (int i = 0; i < cur.length; i += 2) {
                    nxt[i >>> 1] = hashNode(cur[i], cur[i + 1]);
                }
                levels.add(nxt);
                cur = nxt;
            }
            this.root = cur[0];
        }

        List<byte[]> open(int idx) {
            List<byte[]> path = new ArrayList<>(levels.size() - 1);
            int cur = idx;
            for (int l = 0; l < levels.size() - 1; l++) {
                path.add(levels.get(l)[cur ^ 1]);
                cur >>>= 1;
            }
            return path;
        }

        static boolean verify(byte[] root, int idx, byte[] item, List<byte[]> path) {
            byte[] cur = hashLeaf(item);
            int curIdx = idx;
            for (byte[] sib : path) {
                cur = ((curIdx & 1) == 0) ? hashNode(cur, sib) : hashNode(sib, cur);
                curIdx >>>= 1;
            }
            return Arrays.equals(cur, root);
        }
    }

    static final class Transcript {
        private byte[] state;

        Transcript(String domainSep) {
            this.state = sha256(domainSep.getBytes(StandardCharsets.UTF_8));
        }

        void absorb(String label, byte[] data) {
            this.state = sha256(this.state, label.getBytes(StandardCharsets.UTF_8), data);
        }

        <F> F challengeField(ExtField<F> ff, String label) {
            byte[] lbl = label.getBytes(StandardCharsets.UTF_8);
            byte[] d1 = sha256(this.state, lbl, new byte[]{0x01});
            byte[] d2 = sha256(this.state, lbl, new byte[]{0x02});
            byte[] d3 = sha256(this.state, lbl, new byte[]{0x03});
            byte[] d4 = sha256(this.state, lbl, new byte[]{0x04});
            this.state = sha256(this.state, lbl, new byte[]{(byte) 0xFF});
            return ff.challengeElem(d1, d2, d3, d4);
        }

        int[] challengeIndices(String label, int count, int modN) {
            byte[] lbl = label.getBytes(StandardCharsets.UTF_8);
            int[] out = new int[count];
            for (int ctr = 0; ctr < count; ctr++) {
                byte[] cBytes = ByteBuffer.allocate(4).putInt(ctr).array();
                byte[] d = sha256(this.state, lbl, cBytes);
                long v = ByteBuffer.wrap(d, 0, 8).getLong() & Long.MAX_VALUE;
                out[ctr] = (int) (v % modN);
            }
            this.state = sha256(this.state, lbl, new byte[]{(byte) 0xFE});
            return out;
        }
    }

    // -------------------------------------------------------------------------
    // 5. Polynomial Helpers & Davies-Meyer MiMC-17 Trace
    // -------------------------------------------------------------------------
    static final long[] ROUND_CONSTANTS_FP = new long[T_STEPS];
    static {
        for (int t = 0; t < T_STEPS; t++) {
            byte[] h = sha256(("MiMC17_RC_" + t).getBytes(StandardCharsets.UTF_8));
            ROUND_CONSTANTS_FP[t] = bytesToLongModP(h);
        }
    }

    public static long deriveSecretS(byte[] salt, String password) {
        byte[] h = sha256(salt, password.getBytes(StandardCharsets.UTF_8));
        return bytesToLongModP(h);
    }

    public static long mimc17DaviesMeyerScalar(long sFp) {
        long x = sFp;
        for (int t = 0; t < T_STEPS - 1; t++) {
            long u = fpAdd(x, ROUND_CONSTANTS_FP[t]);
            long y = fpPow(u, 4L);
            long y4 = fpPow(y, 4L);
            x = fpMul(y4, u);
        }
        return fpAdd(x, sFp);
    }

    static <F> F polyEval(ExtField<F> ff, F[] coeffs, F x) {
        F acc = ff.zero();
        for (int i = coeffs.length - 1; i >= 0; i--) {
            acc = ff.add(ff.mul(acc, x), coeffs[i]);
        }
        return acc;
    }

    static <F> F[] polyAdd(ExtField<F> ff, F[] p1, F[] p2) {
        int n = Math.max(p1.length, p2.length);
        F[] out = ff.newArray(n);
        for (int i = 0; i < n; i++) {
            F a = i < p1.length ? p1[i] : ff.zero();
            F b = i < p2.length ? p2[i] : ff.zero();
            out[i] = ff.add(a, b);
        }
        return out;
    }

    static <F> F[] polyMul(ExtField<F> ff, F[] p1, F[] p2) {
        F[] out = ff.newArray(p1.length + p2.length - 1);
        Arrays.fill(out, ff.zero());
        for (int i = 0; i < p1.length; i++) {
            for (int j = 0; j < p2.length; j++) {
                out[i + j] = ff.add(out[i + j], ff.mul(p1[i], p2[j]));
            }
        }
        return out;
    }

    static <F> F[] interpolateLagrange(ExtField<F> ff, F[] xs, F[] ys) {
        int n = xs.length;
        F[] coeffs = ff.newArray(n);
        Arrays.fill(coeffs, ff.zero());
        F[] oneArr = ff.newArray(1);
        oneArr[0] = ff.one();
        for (int i = 0; i < n; i++) {
            F[] basis = oneArr;
            F denom = ff.one();
            for (int j = 0; j < n; j++) {
                if (i == j) continue;
                F[] lin = ff.newArray(2);
                lin[0] = ff.neg(xs[j]);
                lin[1] = ff.one();
                basis = polyMul(ff, basis, lin);
                denom = ff.mul(denom, ff.sub(xs[i], xs[j]));
            }
            F scale = ff.div(ys[i], denom);
            for (int k = 0; k < n; k++) {
                coeffs[k] = ff.add(coeffs[k], ff.mul(basis[k], scale));
            }
        }
        return coeffs;
    }

    // -------------------------------------------------------------------------
    // 6. Blinded-AIR + DEEP + Radix-2 FRI Engine (Generic over F_{p^2} / F_{p^4})
    // -------------------------------------------------------------------------
    /** Honest prover (NONE) or deliberately cheating provers used to exercise the verifier's algebraic checks. */
    enum Tamper { NONE, OOD_WX, FINAL_CONST }

    static final int LEAF_SALT_BYTES = 16; // salted (hiding) Merkle leaves for trace, Q and R trees

    static byte[] cat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    static byte[] freshSalt() {
        byte[] s = new byte[LEAF_SALT_BYTES];
        RNG.nextBytes(s);
        return s;
    }

    static final class Proof<F> {
        final byte[] traceRoot;
        final byte[] qRoot;
        final byte[] rRoot; // commitment to the random ZK masking polynomial R(X), deg R < K
        final F wxZ, wxGz, wyZ, wsZ, wsGz;
        final List<byte[]> friRoots;
        final F finalConstant;
        final List<QueryOpening<F>> queryOpenings;

        Proof(byte[] traceRoot, byte[] qRoot, byte[] rRoot, F wxZ, F wxGz, F wyZ, F wsZ, F wsGz,
              List<byte[]> friRoots, F finalConstant, List<QueryOpening<F>> queryOpenings) {
            this.traceRoot = traceRoot;
            this.qRoot = qRoot;
            this.rRoot = rRoot;
            this.wxZ = wxZ;
            this.wxGz = wxGz;
            this.wyZ = wyZ;
            this.wsZ = wsZ;
            this.wsGz = wsGz;
            this.friRoots = friRoots;
            this.finalConstant = finalConstant;
            this.queryOpenings = queryOpenings;
        }
    }

    static final class TraceOpening<F> {
        final F wx, wy, ws;
        final byte[] salt;
        final List<byte[]> path;
        TraceOpening(F wx, F wy, F ws, byte[] salt, List<byte[]> path) {
            this.wx = wx; this.wy = wy; this.ws = ws; this.salt = salt; this.path = path;
        }
    }

    /** Single-value opening (used for Q and for the masking polynomial R). */
    static final class QOpening<F> {
        final F q;
        final byte[] salt;
        final List<byte[]> path;
        QOpening(F q, byte[] salt, List<byte[]> path) { this.q = q; this.salt = salt; this.path = path; }
    }

    static final class FriLayerOpening<F> {
        final int posIdx;
        final F fPos;
        final List<byte[]> posPath;
        final F fNeg;
        final List<byte[]> negPath;
        FriLayerOpening(int posIdx, F fPos, List<byte[]> posPath, F fNeg, List<byte[]> negPath) {
            this.posIdx = posIdx; this.fPos = fPos; this.posPath = posPath;
            this.fNeg = fNeg; this.negPath = negPath;
        }
    }

    static final class QueryOpening<F> {
        final int baseIdx;
        final Map<Integer, TraceOpening<F>> traceOpen;
        final Map<Integer, QOpening<F>> qOpen;
        final Map<Integer, QOpening<F>> rOpen;
        final List<FriLayerOpening<F>> friOpen;
        QueryOpening(int baseIdx, Map<Integer, TraceOpening<F>> traceOpen,
                     Map<Integer, QOpening<F>> qOpen, Map<Integer, QOpening<F>> rOpen,
                     List<FriLayerOpening<F>> friOpen) {
            this.baseIdx = baseIdx; this.traceOpen = traceOpen;
            this.qOpen = qOpen; this.rOpen = rOpen; this.friOpen = friOpen;
        }
    }

    static final class StarkEngine<F> {
        final ExtField<F> ff;
        final int nDomain;
        final int numQueries;
        final int blindDeg;
        final F gN, gH, gShift, gShiftN;
        final F[] hPoints, dPoints, kPoly;

        StarkEngine(ExtField<F> ff, int nDomain, int numQueries) {
            this.ff = ff;
            this.nDomain = nDomain;
            this.numQueries = numQueries;
            this.blindDeg = 4 * numQueries + 4; // deg(B) + 1 = 4q + 5 > 4q + 2 opened trace points
            this.gN = ff.find2AdicGen(nDomain);
            int shiftStep = nDomain / T_STEPS;
            this.gH = ff.pow(gN, shiftStep);
            this.hPoints = ff.newArray(T_STEPS);
            F cur = ff.one();
            for (int t = 0; t < T_STEPS; t++) {
                hPoints[t] = cur;
                cur = ff.mul(cur, gH);
            }
            this.gShift = ff.findCosetShift(nDomain);
            this.gShiftN = ff.pow(gShift, nDomain);
            this.dPoints = ff.newArray(nDomain);
            F curN = ff.one();
            for (int i = 0; i < nDomain; i++) {
                dPoints[i] = ff.mul(gShift, curN);
                curN = ff.mul(curN, gN);
            }
            // Verify H disjoint from D
            Set<F> hSet = new HashSet<>(Arrays.asList(hPoints));
            for (F d : dPoints) {
                if (hSet.contains(d)) throw new IllegalStateException("Coset D overlaps subgroup H!");
            }
            F[] rcField = ff.newArray(T_STEPS);
            for (int t = 0; t < T_STEPS; t++) rcField[t] = ff.fromFp(ROUND_CONSTANTS_FP[t]);
            this.kPoly = interpolateLagrange(ff, hPoints, rcField);
        }

        F evalZH(F x) {
            return ff.sub(ff.pow(x, T_STEPS), ff.one());
        }

        private F[] blindWithZH(F[] w) {
            F[] b = ff.newArray(blindDeg + 1);
            for (int i = 0; i <= blindDeg; i++) b[i] = ff.randomElem();
            // Z_H(X) * B(X) = X^T * B(X) - B(X)
            F[] out = ff.newArray(T_STEPS + b.length);
            Arrays.fill(out, ff.zero());
            for (int i = 0; i < w.length; i++) out[i] = w[i];
            for (int i = 0; i < b.length; i++) {
                out[i] = ff.sub(out[i], b[i]);
                out[i + T_STEPS] = ff.add(out[i + T_STEPS], b[i]);
            }
            return out;
        }

        /** Random polynomial R(X) of degree < K evaluated on D (zero-knowledge mask for the FRI batch). */
        private F[] randomMaskEvals() {
            F[] coeffs = ff.newArray(K_DEGREE);
            for (int i = 0; i < K_DEGREE; i++) coeffs[i] = ff.randomElem();
            F[] ev = ff.newArray(nDomain);
            for (int i = 0; i < nDomain; i++) ev[i] = polyEval(ff, coeffs, dPoints[i]);
            return ev;
        }

        Proof<F> prove(String username, byte[] serverChallenge, byte[] salt, String password, F yPub) {
            return prove(username, serverChallenge, salt, password, yPub, Tamper.NONE);
        }

        Proof<F> prove(String username, byte[] serverChallenge, byte[] salt, String password, F yPub, Tamper tamper) {
            long sInt = deriveSecretS(salt, password);
            F[] xsT = ff.newArray(T_STEPS);
            F[] ysT = ff.newArray(T_STEPS);
            F[] ssT = ff.newArray(T_STEPS);
            F sElem = ff.fromFp(sInt);
            F x = sElem;
            for (int t = 0; t < T_STEPS - 1; t++) {
                F u = ff.add(x, ff.fromFp(ROUND_CONSTANTS_FP[t]));
                F y = ff.pow4(u);
                xsT[t] = x;
                ysT[t] = y;
                ssT[t] = sElem;
                x = ff.mul(ff.pow4(y), u);
            }
            xsT[T_STEPS - 1] = x;
            ysT[T_STEPS - 1] = ff.zero();
            ssT[T_STEPS - 1] = sElem;

            F[] wxBlind = blindWithZH(interpolateLagrange(ff, hPoints, xsT));
            F[] wyBlind = blindWithZH(interpolateLagrange(ff, hPoints, ysT));
            F[] wsBlind = blindWithZH(interpolateLagrange(ff, hPoints, ssT));

            F[] evalWx = ff.newArray(nDomain);
            F[] evalWy = ff.newArray(nDomain);
            F[] evalWs = ff.newArray(nDomain);
            byte[][] traceLeaves = new byte[nDomain][];
            byte[][] traceSalts = new byte[nDomain][];
            int elemLen = ff.toBytes(ff.zero()).length;
            for (int i = 0; i < nDomain; i++) {
                F d = dPoints[i];
                evalWx[i] = polyEval(ff, wxBlind, d);
                evalWy[i] = polyEval(ff, wyBlind, d);
                evalWs[i] = polyEval(ff, wsBlind, d);
                byte[] leaf = new byte[3 * elemLen];
                System.arraycopy(ff.toBytes(evalWx[i]), 0, leaf, 0, elemLen);
                System.arraycopy(ff.toBytes(evalWy[i]), 0, leaf, elemLen, elemLen);
                System.arraycopy(ff.toBytes(evalWs[i]), 0, leaf, 2 * elemLen, elemLen);
                traceSalts[i] = freshSalt();
                traceLeaves[i] = cat(traceSalts[i], leaf);
            }
            MerkleTree traceTree = new MerkleTree(traceLeaves);

            Transcript tr = new Transcript("ZK-STARK-AUTH-V3");
            tr.absorb("user", username.getBytes(StandardCharsets.UTF_8));
            tr.absorb("ypub", ff.toBytes(yPub));
            tr.absorb("server_challenge", serverChallenge); // binds the proof to the single-use login challenge
            tr.absorb("trace_root", traceTree.root);

            F a1 = tr.challengeField(ff, "alpha1");
            F a2 = tr.challengeField(ff, "alpha2");
            F a3 = tr.challengeField(ff, "alpha3");
            F a4 = tr.challengeField(ff, "alpha4");
            F a5 = tr.challengeField(ff, "alpha5");

            F hFirst = hPoints[0];
            F hLast = hPoints[T_STEPS - 1];
            int shiftStep = nDomain / T_STEPS;

            F[] evalQ = ff.newArray(nDomain);
            byte[][] qLeaves = new byte[nDomain][];
            byte[][] qSalts = new byte[nDomain][];
            F[] evalK = ff.newArray(nDomain);
            for (int i = 0; i < nDomain; i++) {
                F d = dPoints[i];
                F kd = polyEval(ff, kPoly, d);
                evalK[i] = kd;
                F wxd = evalWx[i];
                F wyd = evalWy[i];
                F wsd = evalWs[i];
                int nextIdx = (i + shiftStep) % nDomain;
                F wxNext = evalWx[nextIdx];
                F wsNext = evalWs[nextIdx];
                F ud = ff.add(wxd, kd);
                F c1 = ff.sub(ff.pow4(ud), wyd);
                F c2 = ff.sub(wxNext, ff.mul(ff.pow4(wyd), ud));
                F c3 = ff.sub(wsNext, wsd);
                F c4 = ff.sub(wxd, wsd);
                F c5 = ff.sub(ff.add(wxd, wsd), yPub);
                F sum123 = ff.add(ff.add(ff.mul(a1, c1), ff.mul(a2, c2)), ff.mul(a3, c3));
                F t123 = ff.div(ff.mul(sum123, ff.sub(d, hLast)), evalZH(d));
                F t4 = ff.div(ff.mul(a4, c4), ff.sub(d, hFirst));
                F t5 = ff.div(ff.mul(a5, c5), ff.sub(d, hLast));
                evalQ[i] = ff.add(ff.add(t123, t4), t5);
                qSalts[i] = freshSalt();
                qLeaves[i] = cat(qSalts[i], ff.toBytes(evalQ[i]));
            }
            MerkleTree qTree = new MerkleTree(qLeaves);
            tr.absorb("q_root", qTree.root);

            // Zero-knowledge mask: commit a fresh uniformly random R(X), deg R < K, before the batching
            // coefficients are drawn; F_0 = (DEEP terms) + b7 * R is then a uniformly random polynomial of
            // degree < K, independent of the witness, so FRI layer openings carry no witness information.
            F[] evalR = randomMaskEvals();
            byte[][] rLeaves = new byte[nDomain][];
            byte[][] rSalts = new byte[nDomain][];
            for (int i = 0; i < nDomain; i++) {
                rSalts[i] = freshSalt();
                rLeaves[i] = cat(rSalts[i], ff.toBytes(evalR[i]));
            }
            MerkleTree rTree = new MerkleTree(rLeaves);
            tr.absorb("r_root", rTree.root);

            F z = tr.challengeField(ff, "deep_z");
            while (ff.pow(z, nDomain).equals(ff.one()) || ff.pow(z, nDomain).equals(gShiftN)) {
                z = tr.challengeField(ff, "deep_z_retry");
            }
            F gz = ff.mul(gH, z);
            F wxZ = polyEval(ff, wxBlind, z);
            F wxGz = polyEval(ff, wxBlind, gz);
            F wyZ = polyEval(ff, wyBlind, z);
            F wsZ = polyEval(ff, wsBlind, z);
            F wsGz = polyEval(ff, wsBlind, gz);
            if (tamper == Tamper.OOD_WX) wxZ = ff.add(wxZ, ff.one()); // cheating prover: false OOD claim

            tr.absorb("ood_wx_z", ff.toBytes(wxZ));
            tr.absorb("ood_wx_gz", ff.toBytes(wxGz));
            tr.absorb("ood_wy_z", ff.toBytes(wyZ));
            tr.absorb("ood_ws_z", ff.toBytes(wsZ));
            tr.absorb("ood_ws_gz", ff.toBytes(wsGz));

            F b1 = tr.challengeField(ff, "b1");
            F b2 = tr.challengeField(ff, "b2");
            F b3 = tr.challengeField(ff, "b3");
            F b4 = tr.challengeField(ff, "b4");
            F b5 = tr.challengeField(ff, "b5");
            F b6 = tr.challengeField(ff, "b6");
            F b7 = tr.challengeField(ff, "b7");

            F qZ = evalQuotientPoint(z, wxZ, wxGz, wyZ, wsZ, wsGz, polyEval(ff, kPoly, z), yPub, a1, a2, a3, a4, a5, hFirst, hLast);

            F[] f0 = ff.newArray(nDomain);
            for (int i = 0; i < nDomain; i++) {
                F d = dPoints[i];
                F dzInv = ff.inv(ff.sub(d, z));
                F dgzInv = ff.inv(ff.sub(d, gz));
                F acc = ff.mul(ff.mul(b1, ff.sub(evalWx[i], wxZ)), dzInv);
                acc = ff.add(acc, ff.mul(ff.mul(b2, ff.sub(evalWx[i], wxGz)), dgzInv));
                acc = ff.add(acc, ff.mul(ff.mul(b3, ff.sub(evalWy[i], wyZ)), dzInv));
                acc = ff.add(acc, ff.mul(ff.mul(b4, ff.sub(evalWs[i], wsZ)), dzInv));
                acc = ff.add(acc, ff.mul(ff.mul(b5, ff.sub(evalWs[i], wsGz)), dgzInv));
                acc = ff.add(acc, ff.mul(ff.mul(b6, ff.sub(evalQ[i], qZ)), dzInv));
                acc = ff.add(acc, ff.mul(b7, evalR[i]));
                f0[i] = acc;
            }

            List<F[]> friEvals = new ArrayList<>(FRI_ROUNDS + 1);
            List<byte[]> friRoots = new ArrayList<>(FRI_ROUNDS);
            List<MerkleTree> friTrees = new ArrayList<>(FRI_ROUNDS);
            friEvals.add(f0);

            F[] curDom = dPoints;
            F[] curEvals = f0;
            for (int r = 0; r < FRI_ROUNDS; r++) {
                byte[][] layerItems = new byte[curEvals.length][];
                for (int i = 0; i < curEvals.length; i++) layerItems[i] = ff.toBytes(curEvals[i]);
                MerkleTree treeR = new MerkleTree(layerItems);
                friTrees.add(treeR);
                friRoots.add(treeR.root);
                tr.absorb("fri_root_" + r, treeR.root);
                F betaR = tr.challengeField(ff, "fri_beta_" + r);

                int half = curEvals.length / 2;
                F[] nxtEvals = ff.newArray(half);
                F[] nxtDom = ff.newArray(half);
                for (int j = 0; j < half; j++) {
                    F xj = curDom[j];
                    F fp = curEvals[j];
                    F fn = curEvals[j + half];
                    F fEven = ff.mul(ff.add(fp, fn), ff.twoInv());
                    F fOdd = ff.div(ff.sub(fp, fn), ff.add(xj, xj));
                    nxtEvals[j] = ff.add(fEven, ff.mul(betaR, fOdd));
                    nxtDom[j] = ff.mul(xj, xj);
                }
                curDom = nxtDom;
                curEvals = nxtEvals;
                friEvals.add(curEvals);
            }
            F finalConst = curEvals[0];
            if (tamper == Tamper.FINAL_CONST) finalConst = ff.add(finalConst, ff.one()); // cheating prover
            tr.absorb("fri_final", ff.toBytes(finalConst));

            int[] qIndices = tr.challengeIndices("fri_queries", numQueries, nDomain / 2);
            List<QueryOpening<F>> openings = new ArrayList<>(numQueries);
            for (int baseIdx : qIndices) {
                int idxPos = baseIdx;
                int idxNeg = baseIdx + (nDomain / 2);
                int idxPosS = (idxPos + shiftStep) % nDomain;
                int idxNegS = (idxNeg + shiftStep) % nDomain;

                Map<Integer, TraceOpening<F>> tOpen = new HashMap<>();
                for (int idx : new int[]{idxPos, idxNeg, idxPosS, idxNegS}) {
                    tOpen.put(idx, new TraceOpening<>(evalWx[idx], evalWy[idx], evalWs[idx], traceSalts[idx], traceTree.open(idx)));
                }
                Map<Integer, QOpening<F>> qOpen = new HashMap<>();
                Map<Integer, QOpening<F>> rOpen = new HashMap<>();
                for (int idx : new int[]{idxPos, idxNeg}) {
                    qOpen.put(idx, new QOpening<>(evalQ[idx], qSalts[idx], qTree.open(idx)));
                    rOpen.put(idx, new QOpening<>(evalR[idx], rSalts[idx], rTree.open(idx)));
                }
                List<FriLayerOpening<F>> fOpen = new ArrayList<>(FRI_ROUNDS);
                int idxR = baseIdx;
                int nR = nDomain;
                for (int r = 0; r < FRI_ROUNDS; r++) {
                    int halfR = nR / 2;
                    int pIdx = idxR % halfR;
                    int nIdx = pIdx + halfR;
                    fOpen.add(new FriLayerOpening<>(
                        pIdx,
                        friEvals.get(r)[pIdx], friTrees.get(r).open(pIdx),
                        friEvals.get(r)[nIdx], friTrees.get(r).open(nIdx)
                    ));
                    idxR = pIdx;
                    nR = halfR;
                }
                openings.add(new QueryOpening<>(baseIdx, tOpen, qOpen, rOpen, fOpen));
            }
            return new Proof<>(traceTree.root, qTree.root, rTree.root, wxZ, wxGz, wyZ, wsZ, wsGz, friRoots, finalConst, openings);
        }

        private F evalQuotientPoint(F pt, F wxP, F wxGp, F wyP, F wsP, F wsGp, F kP, F yPub,
                                    F a1, F a2, F a3, F a4, F a5, F hFirst, F hLast) {
            F uP = ff.add(wxP, kP);
            F c1 = ff.sub(ff.pow4(uP), wyP);
            F c2 = ff.sub(wxGp, ff.mul(ff.pow4(wydOrVal(wyP)), uP));
            F c3 = ff.sub(wsGp, wsP);
            F c4 = ff.sub(wxP, wsP);
            F c5 = ff.sub(ff.add(wxP, wsP), yPub);
            F sum123 = ff.add(ff.add(ff.mul(a1, c1), ff.mul(a2, c2)), ff.mul(a3, c3));
            F t123 = ff.div(ff.mul(sum123, ff.sub(pt, hLast)), evalZH(pt));
            F t4 = ff.div(ff.mul(a4, c4), ff.sub(pt, hFirst));
            F t5 = ff.div(ff.mul(a5, c5), ff.sub(pt, hLast));
            return ff.add(ff.add(t123, t4), t5);
        }

        private F wydOrVal(F val) { return val; }

        String verify(String username, byte[] serverChallenge, F yPub, Proof<F> proof) {
            Transcript tr = new Transcript("ZK-STARK-AUTH-V3");
            tr.absorb("user", username.getBytes(StandardCharsets.UTF_8));
            tr.absorb("ypub", ff.toBytes(yPub));
            tr.absorb("server_challenge", serverChallenge);
            tr.absorb("trace_root", proof.traceRoot);

            F a1 = tr.challengeField(ff, "alpha1");
            F a2 = tr.challengeField(ff, "alpha2");
            F a3 = tr.challengeField(ff, "alpha3");
            F a4 = tr.challengeField(ff, "alpha4");
            F a5 = tr.challengeField(ff, "alpha5");
            tr.absorb("q_root", proof.qRoot);
            tr.absorb("r_root", proof.rRoot);

            F z = tr.challengeField(ff, "deep_z");
            while (ff.pow(z, nDomain).equals(ff.one()) || ff.pow(z, nDomain).equals(gShiftN)) {
                z = tr.challengeField(ff, "deep_z_retry");
            }
            tr.absorb("ood_wx_z", ff.toBytes(proof.wxZ));
            tr.absorb("ood_wx_gz", ff.toBytes(proof.wxGz));
            tr.absorb("ood_wy_z", ff.toBytes(proof.wyZ));
            tr.absorb("ood_ws_z", ff.toBytes(proof.wsZ));
            tr.absorb("ood_ws_gz", ff.toBytes(proof.wsGz));

            F b1 = tr.challengeField(ff, "b1");
            F b2 = tr.challengeField(ff, "b2");
            F b3 = tr.challengeField(ff, "b3");
            F b4 = tr.challengeField(ff, "b4");
            F b5 = tr.challengeField(ff, "b5");
            F b6 = tr.challengeField(ff, "b6");
            F b7 = tr.challengeField(ff, "b7");

            F hFirst = hPoints[0];
            F hLast = hPoints[T_STEPS - 1];
            F gz = ff.mul(gH, z);
            F qZ = evalQuotientPoint(z, proof.wxZ, proof.wxGz, proof.wyZ, proof.wsZ, proof.wsGz,
                                     polyEval(ff, kPoly, z), yPub, a1, a2, a3, a4, a5, hFirst, hLast);

            if (proof.friRoots.size() != FRI_ROUNDS) return "wrong FRI round count";
            List<F> friBetas = new ArrayList<>(FRI_ROUNDS);
            for (int r = 0; r < FRI_ROUNDS; r++) {
                tr.absorb("fri_root_" + r, proof.friRoots.get(r));
                friBetas.add(tr.challengeField(ff, "fri_beta_" + r));
            }
            tr.absorb("fri_final", ff.toBytes(proof.finalConstant));

            int[] expectedIdx = tr.challengeIndices("fri_queries", numQueries, nDomain / 2);
            if (proof.queryOpenings.size() != numQueries) return "wrong query count";

            int shiftStep = nDomain / T_STEPS;
            int elemLen = ff.toBytes(ff.zero()).length;
            for (int qi = 0; qi < numQueries; qi++) {
                QueryOpening<F> qo = proof.queryOpenings.get(qi);
                if (qo.baseIdx != expectedIdx[qi]) return "query index mismatch";

                int idxPos = qo.baseIdx;
                int idxNeg = qo.baseIdx + (nDomain / 2);
                int idxPosS = (idxPos + shiftStep) % nDomain;
                int idxNegS = (idxNeg + shiftStep) % nDomain;

                for (int idx : new int[]{idxPos, idxNeg, idxPosS, idxNegS}) {
                    TraceOpening<F> to = qo.traceOpen.get(idx);
                    if (to == null) return "missing trace open";
                    byte[] leaf = new byte[3 * elemLen];
                    System.arraycopy(ff.toBytes(to.wx), 0, leaf, 0, elemLen);
                    System.arraycopy(ff.toBytes(to.wy), 0, leaf, elemLen, elemLen);
                    System.arraycopy(ff.toBytes(to.ws), 0, leaf, 2 * elemLen, elemLen);
                    if (to.salt == null || to.salt.length != LEAF_SALT_BYTES) return "bad trace salt";
                    if (!MerkleTree.verify(proof.traceRoot, idx, cat(to.salt, leaf), to.path)) return "trace merkle fail";
                }
                for (int idx : new int[]{idxPos, idxNeg}) {
                    QOpening<F> qop = qo.qOpen.get(idx);
                    if (qop == null) return "missing Q open";
                    if (qop.salt == null || qop.salt.length != LEAF_SALT_BYTES) return "bad Q salt";
                    if (!MerkleTree.verify(proof.qRoot, idx, cat(qop.salt, ff.toBytes(qop.q)), qop.path)) return "Q merkle fail";
                    QOpening<F> rop = qo.rOpen == null ? null : qo.rOpen.get(idx);
                    if (rop == null) return "missing R open";
                    if (rop.salt == null || rop.salt.length != LEAF_SALT_BYTES) return "bad R salt";
                    if (!MerkleTree.verify(proof.rRoot, idx, cat(rop.salt, ff.toBytes(rop.q)), rop.path)) return "R merkle fail";
                }

                Map<Integer, F> f0Pair = new HashMap<>();
                for (int idx : new int[]{idxPos, idxNeg}) {
                    F d = dPoints[idx];
                    TraceOpening<F> curT = qo.traceOpen.get(idx);
                    TraceOpening<F> nxtT = qo.traceOpen.get((idx + shiftStep) % nDomain);
                    QOpening<F> qop = qo.qOpen.get(idx);

                    F expectedQ = evalQuotientPoint(d, curT.wx, nxtT.wx, curT.wy, curT.ws, nxtT.ws,
                                                    polyEval(ff, kPoly, d), yPub, a1, a2, a3, a4, a5, hFirst, hLast);
                    if (!qop.q.equals(expectedQ)) return "AIR quotient mismatch";

                    F dzInv = ff.inv(ff.sub(d, z));
                    F dgzInv = ff.inv(ff.sub(d, gz));
                    F acc = ff.mul(ff.mul(b1, ff.sub(curT.wx, proof.wxZ)), dzInv);
                    acc = ff.add(acc, ff.mul(ff.mul(b2, ff.sub(curT.wx, proof.wxGz)), dgzInv));
                    acc = ff.add(acc, ff.mul(ff.mul(b3, ff.sub(curT.wy, proof.wyZ)), dzInv));
                    acc = ff.add(acc, ff.mul(ff.mul(b4, ff.sub(curT.ws, proof.wsZ)), dzInv));
                    acc = ff.add(acc, ff.mul(ff.mul(b5, ff.sub(curT.ws, proof.wsGz)), dgzInv));
                    acc = ff.add(acc, ff.mul(ff.mul(b6, ff.sub(qop.q, qZ)), dzInv));
                    acc = ff.add(acc, ff.mul(b7, qo.rOpen.get(idx).q));
                    f0Pair.put(idx, acc);
                }

                if (qo.friOpen.size() != FRI_ROUNDS) return "wrong FRI layer count";
                F xCurBase = dPoints[idxPos];
                F prevFolded = null;
                int expectedPos = idxPos;      // position of this query's point in the current layer
                for (int r = 0; r < FRI_ROUNDS; r++) {
                    FriLayerOpening<F> fo = qo.friOpen.get(r);
                    byte[] rRoot = proof.friRoots.get(r);
                    int halfR = nDomain >> (r + 1);
                    // The opened position is derived from the query index, never chosen by the prover.
                    if (fo.posIdx != expectedPos % halfR) return "FRI position mismatch at round " + r;
                    if (!MerkleTree.verify(rRoot, fo.posIdx, ff.toBytes(fo.fPos), fo.posPath)) return "FRI pos merkle fail";
                    if (!MerkleTree.verify(rRoot, fo.posIdx + (nDomain >> (r + 1)), ff.toBytes(fo.fNeg), fo.negPath)) return "FRI neg merkle fail";

                    if (r == 0) {
                        if (!fo.fPos.equals(f0Pair.get(idxPos)) || !fo.fNeg.equals(f0Pair.get(idxNeg))) {
                            return "FRI round 0 mismatch with DEEP";
                        }
                    } else {
                        // The previous fold must equal the value at THIS query's exact position (not either one).
                        F atQuery = (expectedPos >= halfR) ? fo.fNeg : fo.fPos;
                        if (!prevFolded.equals(atQuery)) {
                            return "FRI fold mismatch at round " + r;
                        }
                    }
                    expectedPos = fo.posIdx; // folded value lands at index posIdx of the next layer
                    F fEven = ff.mul(ff.add(fo.fPos, fo.fNeg), ff.twoInv());
                    F fOdd = ff.div(ff.sub(fo.fPos, fo.fNeg), ff.add(xCurBase, xCurBase));
                    prevFolded = ff.add(fEven, ff.mul(friBetas.get(r), fOdd));
                    xCurBase = ff.mul(xCurBase, xCurBase);
                    if (r + 1 < FRI_ROUNDS) {
                        int halfNext = nDomain >> (r + 2);
                        if (fo.posIdx >= halfNext) xCurBase = ff.neg(xCurBase);
                    }
                }
                if (!prevFolded.equals(proof.finalConstant)) return "FRI final constant mismatch";
            }
            return "OK";
        }
    }

    // -------------------------------------------------------------------------
    // 7. Strict Execution Helper & Habock (2022) Soundness Runner
    // -------------------------------------------------------------------------
    static <F> void runSuiteAndBenchmark(String tag, StarkEngine<F> engine, byte[] salt, String pw, int warmupRuns, int benchRuns) {
        long sTrue = deriveSecretS(salt, pw);
        long yPubScalar = mimc17DaviesMeyerScalar(sTrue);
        F yPub = engine.ff.fromFp(yPubScalar);

        System.out.println("\n[" + tag + "] Config: field=" + engine.ff.label() + ", K=" + K_DEGREE
                + ", N=" + engine.nDomain + ", rho=1/" + (engine.nDomain / K_DEGREE)
                + ", deg(B)=" + engine.blindDeg + ", r=" + FRI_ROUNDS + ", q=" + engine.numQueries);

        // 1. Completeness + Multi-login ZK Unlinkability + Soundness Rejections
        byte[] alpha1 = freshSalt(); // server-issued single-use 128-bit login challenge
        byte[] alpha2 = freshSalt(); // a later login's challenge
        Proof<F> p1 = engine.prove("alice", alpha1, salt, pw, yPub);
        String v1 = engine.verify("alice", alpha1, yPub, p1);
        assertTrue("OK".equals(v1), tag + " completeness failed: " + v1);

        Proof<F> p2 = engine.prove("alice", alpha2, salt, pw, yPub);
        String v2 = engine.verify("alice", alpha2, yPub, p2);
        assertTrue("OK".equals(v2), tag + " second login failed: " + v2);
        boolean rootsDiffer = !Arrays.equals(p1.traceRoot, p2.traceRoot);
        boolean oodDiffer = !p1.wxZ.equals(p2.wxZ) && !p1.wsZ.equals(p2.wsZ);
        assertTrue(rootsDiffer && oodDiffer, tag + " fresh-randomness check failed!");

        // Replay: a captured proof presented against a NEW challenge must fail (the server separately
        // rejects re-use of a consumed challenge; that check lives in the server, not in this verifier).
        String vReplay = engine.verify("alice", alpha2, yPub, p1);
        assertTrue(!"OK".equals(vReplay), tag + " replayed proof accepted under a new challenge!");

        Proof<F> badPw = engine.prove("alice", alpha1, salt, "WrongPassword!", yPub);
        String vBadPw = engine.verify("alice", alpha1, yPub, badPw);
        assertTrue(!"OK".equals(vBadPw), tag + " wrong password accepted!");

        // Cheating provers that keep the Fiat-Shamir transcript consistent, so the rejection must come
        // from the algebraic DEEP/FRI checks rather than from query-index re-derivation.
        Proof<F> cheatOod = engine.prove("alice", alpha1, salt, pw, yPub, Tamper.OOD_WX);
        String vBadOod = engine.verify("alice", alpha1, yPub, cheatOod);
        assertTrue(!"OK".equals(vBadOod), tag + " false OOD claim accepted!");
        assertTrue(!vBadOod.startsWith("query index"), tag + " OOD cheat rejected only by index re-derivation");

        Proof<F> cheatFinal = engine.prove("alice", alpha1, salt, pw, yPub, Tamper.FINAL_CONST);
        String vBadFinal = engine.verify("alice", alpha1, yPub, cheatFinal);
        assertTrue(!"OK".equals(vBadFinal), tag + " false FRI final constant accepted!");
        assertTrue(!vBadFinal.startsWith("query index"), tag + " final-constant cheat rejected only by index re-derivation");

        System.out.println("  Completeness=OK | fresh per-login commitments (trace_roots_differ=" + rootsDiffer + ", ood_differ=" + oodDiffer + ")");
        System.out.println("  Rejections: replay_new_challenge=[" + vReplay + "], wrongPw=[" + vBadPw
                + "], cheatOOD=[" + vBadOod + "], cheatFinal=[" + vBadFinal + "]");

        // 2. Warmed JIT Latency Benchmark (Mean +/- SD)
        for (int w = 0; w < warmupRuns; w++) {
            Proof<F> wp = engine.prove("alice", alpha1, salt, pw, yPub);
            engine.verify("alice", alpha1, yPub, wp);
        }
        double[] proveMs = new double[benchRuns];
        double[] verifyMs = new double[benchRuns];
        for (int b = 0; b < benchRuns; b++) {
            long t0 = System.nanoTime();
            Proof<F> bp = engine.prove("alice", alpha1, salt, pw, yPub);
            long t1 = System.nanoTime();
            String ok = engine.verify("alice", alpha1, yPub, bp);
            long t2 = System.nanoTime();
            assertTrue("OK".equals(ok), "Bench verification failed");
            proveMs[b] = (t1 - t0) / 1_000_000.0;
            verifyMs[b] = (t2 - t1) / 1_000_000.0;
        }
        printMeanSd("  JDK 17 JIT Prove  (N=" + benchRuns + ")", proveMs);
        printMeanSd("  JDK 17 JIT Verify (N=" + benchRuns + ")", verifyMs);
    }

    static void printMeanSd(String label, double[] xs) {
        double sum = 0.0;
        for (double x : xs) sum += x;
        double mean = sum / xs.length;
        double var = 0.0;
        for (double x : xs) var += (x - mean) * (x - mean);
        double sd = xs.length > 1 ? Math.sqrt(var / (xs.length - 1)) : 0.0;
        System.out.printf(Locale.US, "%s: %.2f +/- %.2f ms%n", label, mean, sd);
    }

    static void printHabockBreakdown(String label, int K, int beta, int q, int powBits, int m, int extPow) {
        long N = (long) K * beta;
        double rho = 1.0 / beta;
        int r = (int) Math.round(Math.log(K) / LOG2);
        double qF = Math.pow((double) P, extPow);
        double thetaM = 1.0 - Math.sqrt(rho) * (1.0 + 1.0 / (2.0 * m));
        double sumDSq = 0.0;
        for (int i = 0; i < r; i++) {
            double di = (double) (N >> i);
            sumDSq += di * di;
        }
        double epsCommit = (Math.pow(m + 0.5, 7) * sumDSq) / (2.0 * Math.pow(rho, 1.5) * qF);
        double epsOod = (K + 4.0) / qF;
        double epsQueryJohnson = Math.pow(1.0 - thetaM, q) * Math.pow(2.0, -powBits);
        double epsQueryCap = Math.pow(rho, q) * Math.pow(2.0, -powBits);
        double totJohnson = epsCommit + epsOod + epsQueryJohnson;
        System.out.printf(Locale.US,
                "  %s: N=%d, K=%d, rho=1/%d, r=%d, q=%d, PoW=%db, |F|=p^%d (~2^%.0f) => eps_commit=%.2fb, eps_query_J=%.2fb, TOTAL_PROVEN=%.2fb, query_cap=%.2fb%n",
                label, N, K, beta, r, q, powBits, extPow, extPow * 61.0,
                -Math.log(epsCommit) / LOG2, -Math.log(epsQueryJohnson) / LOG2,
                -Math.log(totJohnson) / LOG2, -Math.log(epsQueryCap) / LOG2);
    }

    static void assertTrue(boolean cond, String msg) {
        if (!cond) throw new IllegalStateException("ASSERTION FAILED: " + msg);
    }

    public static void main(String[] args) {
        System.out.println("=== Pure JDK 17 Hardened Blinded-AIR + DEEP + Radix-2 FRI Verification ===");
        System.out.println("Host: " + System.getProperty("os.name") + " " + System.getProperty("os.arch")
                + ", cores=" + Runtime.getRuntime().availableProcessors() + ", java=" + System.getProperty("java.version")
                + " (timings are hardware-dependent; report CPU model alongside them)");
        System.out.println("Base Prime p = 2^61 - 1 = " + P + " | Trace T = " + T_STEPS + " | F_{p^4} delta = " + Fp4.DELTA);

        // Quick exact BigInteger cross-check of fast Math.multiplyHigh Mersenne fpMul
        for (int i = 0; i < 10_000; i++) {
            long a = (i == 0) ? (P - 1L) : uniformFp();
            long b = (i == 0) ? (P - 1L) : uniformFp();
            long got = fpMul(a, b);
            long exp = BigInteger.valueOf(a).multiply(BigInteger.valueOf(b)).mod(BIG_P).longValue();
            assertTrue(got == exp, "fpMul mismatch vs BigInteger");
        }
        System.out.println("Mersenne Math.multiplyHigh cross-check vs BigInteger (10,000 samples): EXACT MATCH");

        byte[] salt = "user_salt_16byte".getBytes(StandardCharsets.UTF_8);
        String pw = "CorrectHorseBatteryStaple!";
        long sTrue = deriveSecretS(salt, pw);
        long yPub = mimc17DaviesMeyerScalar(sTrue);
        System.out.println("Davies-Meyer MiMC-17 public tag y_pub = " + yPub);

        // Execute BOTH PoC (F_{p^2}) and Target (F_{p^4}) end-to-end with warmed Mean +/- SD benchmarks!
        StarkEngine<Fp2> pocEngine = new StarkEngine<>(FIELD_FP2, 4096, 36);
        runSuiteAndBenchmark("PoC-Fp2", pocEngine, salt, pw, 3, 10);

        StarkEngine<Fp4> targetEngine = new StarkEngine<>(FIELD_FP4, 16384, 43);
        runSuiteAndBenchmark("Target-Fp4", targetEngine, salt, pw, 2, 10);

        System.out.println("\nHabock (2022) Johnson Soundness Breakdown:");
        printHabockBreakdown("PoC (F_{p^2}, K=1024, rho=1/4, q=36)", 1024, 4, 36, 0, 4, 2);
        printHabockBreakdown("Target-A (F_{p^2}, K=1024, rho=1/16, q=43, PoW=16b)", 1024, 16, 43, 16, 8, 2);
        printHabockBreakdown("Target-B (F_{p^4}, K=1024, rho=1/16, q=43, PoW=0b)", 1024, 16, 43, 0, 8, 4);
    }
}
