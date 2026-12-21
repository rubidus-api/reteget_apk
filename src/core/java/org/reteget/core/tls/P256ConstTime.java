package org.reteget.core.tls;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * Constant-time scalar multiplication on secp256r1 (P-256) for secret scalars (TLS 1.3 HRR ECDH,
 * SSH ECDH, and ECDSA signing).
 *
 * <p>Field elements of GF(p) are 16 unsigned 16-bit limbs in Montgomery form (R = 2^256), using
 * CIOS Montgomery multiplication (-p^-1 mod 2^16 = 1). Point arithmetic uses the complete
 * projective addition law for a = -3 (Renes-Costello-Batina 2015, Algorithm 4). Scalar
 * multiplication is a fixed 256-step Montgomery ladder with branchless masked swaps. Java gives
 * no stronger timing guarantee than avoiding secret-dependent branches and table lookups.
 */
final class P256ConstTime {

    private static final int LIMBS = 16;
    private static final long[] P;
    private static final long[] R_MOD_P;
    private static final long[] R2_MOD_P;
    private static final long[] B_MONT;

    static {
        BigInteger p = EcCurve.P256.p;
        BigInteger r = BigInteger.ONE.shiftLeft(256);
        P = fromBigInteger(p);
        R_MOD_P = fromBigInteger(r.mod(p));
        R2_MOD_P = fromBigInteger(r.multiply(r).mod(p));
        B_MONT = toMont(fromBigInteger(EcCurve.P256.b));
    }

    private P256ConstTime() {}

    /** Returns k * q using a fixed 256-step ladder, or null for the point at infinity. */
    static EcCurve.Point multiply(BigInteger k, EcCurve.Point q) {
        if (q == null) return null;
        BigInteger kr = k.mod(EcCurve.P256.n);
        byte[] kBytes = new byte[32];
        EcCurve.fixed(kr, kBytes, 0, 32);

        long[][] r0 = { new long[LIMBS], R_MOD_P.clone(), new long[LIMBS] }; // (0, 1, 0)
        long[][] r1 = { toMont(fromBigInteger(q.x)), toMont(fromBigInteger(q.y)), R_MOD_P.clone() };
        try {
            for (int i = 255; i >= 0; i--) {
                int bit = (kBytes[31 - (i >>> 3)] >>> (i & 7)) & 1;
                cswap(r0, r1, bit);
                pointAdd(r1, r0, r1);
                pointAdd(r0, r0, r0);
                cswap(r0, r1, bit);
            }
            if (feIsZero(r0[2]) != 0) {
                return null;
            }
            long[] zInv = new long[LIMBS];
            long[] x = new long[LIMBS];
            long[] y = new long[LIMBS];
            feInv(zInv, r0[2]);
            feMul(x, r0[0], zInv);
            feMul(y, r0[1], zInv);
            return new EcCurve.Point(toBigInteger(fromMont(x)), toBigInteger(fromMont(y)));
        } finally {
            Arrays.fill(kBytes, (byte) 0);
        }
    }

    // --- complete projective addition for a = -3 (Renes-Costello-Batina Algorithm 4) ---

    private static void pointAdd(long[][] out, long[][] p1, long[][] p2) {
        long[] x1 = p1[0], y1 = p1[1], z1 = p1[2];
        long[] x2 = p2[0], y2 = p2[1], z2 = p2[2];
        long[] t0 = new long[LIMBS], t1 = new long[LIMBS], t2 = new long[LIMBS];
        long[] t3 = new long[LIMBS], t4 = new long[LIMBS], t5 = new long[LIMBS];
        long[] x3 = new long[LIMBS], y3 = new long[LIMBS], z3 = new long[LIMBS];

        feMul(t0, x1, x2);
        feMul(t1, y1, y2);
        feMul(t2, z1, z2);
        feAdd(t3, x1, y1);
        feAdd(t4, x2, y2);
        feMul(t3, t3, t4);
        feAdd(t4, t0, t1);
        feSub(t3, t3, t4);
        feAdd(t4, y1, z1);
        feAdd(t5, y2, z2);
        feMul(t4, t4, t5);
        feAdd(t5, t1, t2);
        feSub(t4, t4, t5);
        feAdd(x3, x1, z1);
        feAdd(y3, x2, z2);
        feMul(x3, x3, y3);
        feAdd(y3, t0, t2);
        feSub(y3, x3, y3);
        feMul(z3, B_MONT, t2);
        feSub(x3, y3, z3);
        feAdd(z3, x3, x3);
        feAdd(x3, x3, z3);
        feSub(z3, t1, x3);
        feAdd(x3, t1, x3);
        feMul(y3, B_MONT, y3);
        feAdd(t1, t2, t2);
        feAdd(t2, t1, t2);
        feSub(y3, y3, t2);
        feSub(y3, y3, t0);
        feAdd(t1, y3, y3);
        feAdd(y3, t1, y3);
        feAdd(t1, t0, t0);
        feAdd(t0, t1, t0);
        feSub(t0, t0, t2);
        feMul(t1, t4, y3);
        feMul(t2, t0, y3);
        feMul(y3, x3, z3);
        feAdd(y3, y3, t2);
        feMul(x3, t3, x3);
        feSub(x3, x3, t1);
        feMul(z3, t4, z3);
        feMul(t1, t3, t0);
        feAdd(z3, z3, t1);

        System.arraycopy(x3, 0, out[0], 0, LIMBS);
        System.arraycopy(y3, 0, out[1], 0, LIMBS);
        System.arraycopy(z3, 0, out[2], 0, LIMBS);
    }

    private static void cswap(long[][] a, long[][] b, int bit) {
        long mask = -(long) bit;
        for (int c = 0; c < 3; c++) {
            long[] x = a[c], y = b[c];
            for (int i = 0; i < LIMBS; i++) {
                long t = mask & (x[i] ^ y[i]);
                x[i] ^= t;
                y[i] ^= t;
            }
        }
    }

    // --- field arithmetic mod p (Montgomery form) ---

    private static void feAdd(long[] out, long[] a, long[] b) {
        long[] t = new long[LIMBS + 1];
        long carry = 0;
        for (int i = 0; i < LIMBS; i++) {
            long s = a[i] + b[i] + carry;
            t[i] = s & 0xffffL;
            carry = s >>> 16;
        }
        t[LIMBS] = carry;
        reduceOnce(out, t);
    }

    private static void feSub(long[] out, long[] a, long[] b) {
        long[] t = new long[LIMBS];
        long borrow = 0;
        for (int i = 0; i < LIMBS; i++) {
            long d = a[i] - b[i] - borrow;
            t[i] = d & 0xffffL;
            borrow = d >>> 63;
        }
        long mask = -borrow;
        long carry = 0;
        for (int i = 0; i < LIMBS; i++) {
            long s = t[i] + (P[i] & mask) + carry;
            out[i] = s & 0xffffL;
            carry = s >>> 16;
        }
    }

    /** CIOS Montgomery multiplication: out = a * b * R^-1 mod p. Aliasing-safe. */
    private static void feMul(long[] out, long[] a, long[] b) {
        long[] t = new long[LIMBS + 2];
        for (int i = 0; i < LIMBS; i++) {
            long ai = a[i];
            long c = 0;
            for (int j = 0; j < LIMBS; j++) {
                long sum = t[j] + ai * b[j] + c;
                t[j] = sum & 0xffffL;
                c = sum >>> 16;
            }
            long top = t[LIMBS] + c;
            t[LIMBS] = top & 0xffffL;
            t[LIMBS + 1] = top >>> 16;

            long m = t[0] & 0xffffL;
            c = (t[0] + m * P[0]) >>> 16;
            for (int j = 1; j < LIMBS; j++) {
                long sum = t[j] + m * P[j] + c;
                t[j - 1] = sum & 0xffffL;
                c = sum >>> 16;
            }
            long hi = t[LIMBS] + c;
            t[LIMBS - 1] = hi & 0xffffL;
            t[LIMBS] = t[LIMBS + 1] + (hi >>> 16);
            t[LIMBS + 1] = 0;
        }
        reduceOnce(out, t);
    }

    private static void feSqr(long[] out, long[] a) {
        feMul(out, a, a);
    }

    /** Subtracts P if t >= P (for 0 <= t < 2P) without branching. */
    private static void reduceOnce(long[] out, long[] t) {
        long[] u = new long[LIMBS];
        long borrow = 0;
        for (int i = 0; i < LIMBS; i++) {
            long d = t[i] - P[i] - borrow;
            u[i] = d & 0xffffL;
            borrow = d >>> 63;
        }
        long top = t[LIMBS] - borrow;
        long keepOriginal = -(top >>> 63);
        for (int i = 0; i < LIMBS; i++) {
            out[i] = (u[i] & ~keepOriginal) | (t[i] & keepOriginal);
        }
    }

    /** Multiplicative inverse in Montgomery form: a^(p-2) mod p. */
    private static void feInv(long[] out, long[] a) {
        BigInteger exp = EcCurve.P256.p.subtract(BigInteger.valueOf(2));
        long[] r = R_MOD_P.clone();
        for (int i = exp.bitLength() - 1; i >= 0; i--) {
            feSqr(r, r);
            if (exp.testBit(i)) {
                feMul(r, r, a);
            }
        }
        System.arraycopy(r, 0, out, 0, LIMBS);
    }

    private static int feIsZero(long[] a) {
        long acc = 0;
        for (int i = 0; i < LIMBS; i++) {
            acc |= a[i];
        }
        return (int) (((acc | -acc) >>> 63) ^ 1L);
    }

    private static long[] toMont(long[] a) {
        long[] out = new long[LIMBS];
        feMul(out, a, R2_MOD_P);
        return out;
    }

    private static long[] fromMont(long[] a) {
        long[] one = new long[LIMBS];
        one[0] = 1;
        long[] out = new long[LIMBS];
        feMul(out, a, one);
        return out;
    }

    private static long[] fromBigInteger(BigInteger v) {
        byte[] be = new byte[32];
        EcCurve.fixed(v, be, 0, 32);
        long[] out = new long[LIMBS];
        for (int i = 0; i < LIMBS; i++) {
            int hi = be[30 - 2 * i] & 0xff;
            int lo = be[31 - 2 * i] & 0xff;
            out[i] = (hi << 8) | lo;
        }
        return out;
    }

    private static BigInteger toBigInteger(long[] a) {
        byte[] be = new byte[32];
        for (int i = 0; i < LIMBS; i++) {
            be[30 - 2 * i] = (byte) (a[i] >>> 8);
            be[31 - 2 * i] = (byte) a[i];
        }
        return new BigInteger(1, be);
    }
}
