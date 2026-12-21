package org.reteget.core.ssh;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * OpenSSH's {@code chacha20-poly1305@openssh.com} AEAD cipher (PROTOCOL.chacha20poly1305).
 *
 * <p>Uses a 64-byte key: bytes 0..31 ({@code k2}) protect the packet payload and derive the
 * Poly1305 one-time key; bytes 32..63 ({@code k1}) encrypt the 4-byte packet length. The
 * 64-bit nonce is the big-endian SSH packet sequence number. Poly1305 uses 5x26-bit limbs
 * with constant-time final reduction and tag comparison via {@link MessageDigest#isEqual}.
 */
final class ChaCha20Poly1305 {

    static final int KEY_LEN = 64;
    static final int TAG_LEN = 16;

    private final int[] k2; // payload + poly1305 key (key[0..31])
    private final int[] k1; // 4-byte packet length (key[32..63])

    ChaCha20Poly1305(byte[] key) {
        if (key == null || key.length != KEY_LEN) {
            throw new IllegalArgumentException("chacha20-poly1305@openssh.com requires a 64-byte key");
        }
        k2 = new int[8];
        k1 = new int[8];
        for (int i = 0; i < 8; i++) {
            k2[i] = le32Int(key, i * 4);
            k1[i] = le32Int(key, 32 + i * 4);
        }
    }

    /**
     * Encrypts a packet: {@code plain} holds {@code [4-byte packet_length][packetLen bytes]}.
     * Returns {@code [4-byte encLen][packetLen bytes encPayload][16-byte tag]}.
     */
    byte[] encrypt(long seq, byte[] plain) {
        int payloadLen = plain.length - 4;
        int n1 = Integer.reverseBytes((int) (seq >>> 32));
        int n2 = Integer.reverseBytes((int) seq);
        byte[] block0 = new byte[64];
        byte[] out = new byte[plain.length + TAG_LEN];

        // Encrypt the 4-byte packet length with k1, counter = 0.
        chacha20Block(k1, 0, 0, n1, n2, block0);
        for (int i = 0; i < 4; i++) {
            out[i] = (byte) (plain[i] ^ block0[i]);
        }

        // Derive Poly1305 one-time key with k2, counter = 0.
        chacha20Block(k2, 0, 0, n1, n2, block0);
        byte[] polyKey = Arrays.copyOf(block0, 32);

        // Encrypt payload with k2, counter = 1.
        chacha20Xor(k2, 1, 0, n1, n2, plain, 4, out, 4, payloadLen);

        // Authenticate encLen || encPayload directly (no padding).
        byte[] tag = poly1305(polyKey, out, 0, plain.length);
        System.arraycopy(tag, 0, out, plain.length, TAG_LEN);
        Arrays.fill(block0, (byte) 0);
        Arrays.fill(polyKey, (byte) 0);
        return out;
    }

    /** Decrypts the 4-byte packet length field using {@code k1} and counter 0. */
    long decryptLength(long seq, byte[] encLen) {
        int n1 = Integer.reverseBytes((int) (seq >>> 32));
        int n2 = Integer.reverseBytes((int) seq);
        byte[] block0 = new byte[64];
        chacha20Block(k1, 0, 0, n1, n2, block0);
        int b0 = (encLen[0] ^ block0[0]) & 0xff;
        int b1 = (encLen[1] ^ block0[1]) & 0xff;
        int b2 = (encLen[2] ^ block0[2]) & 0xff;
        int b3 = (encLen[3] ^ block0[3]) & 0xff;
        Arrays.fill(block0, (byte) 0);
        return ((long) b0 << 24) | ((long) b1 << 16) | ((long) b2 << 8) | b3;
    }

    /**
     * Authenticates {@code encLen || encPayload} and decrypts {@code encPayload}.
     * Throws {@link SecurityException} if the Poly1305 tag does not match.
     */
    byte[] decryptPayload(long seq, byte[] encLen, byte[] encPayload, byte[] tag) {
        int n1 = Integer.reverseBytes((int) (seq >>> 32));
        int n2 = Integer.reverseBytes((int) seq);
        byte[] block0 = new byte[64];
        chacha20Block(k2, 0, 0, n1, n2, block0);
        byte[] polyKey = Arrays.copyOf(block0, 32);

        byte[] aadAndCt = new byte[4 + encPayload.length];
        System.arraycopy(encLen, 0, aadAndCt, 0, 4);
        System.arraycopy(encPayload, 0, aadAndCt, 4, encPayload.length);
        byte[] expected = poly1305(polyKey, aadAndCt, 0, aadAndCt.length);
        Arrays.fill(block0, (byte) 0);
        Arrays.fill(polyKey, (byte) 0);

        if (!MessageDigest.isEqual(expected, tag)) {
            throw new SecurityException("Poly1305 tag mismatch");
        }
        byte[] plain = new byte[encPayload.length];
        chacha20Xor(k2, 1, 0, n1, n2, encPayload, 0, plain, 0, encPayload.length);
        return plain;
    }

    // --- ChaCha20 (RFC 8439 section 2.3) ---

    static void chacha20Block(int[] key, int counter, int n0, int n1, int n2, byte[] out) {
        int s0 = 0x61707865, s1 = 0x3320646e, s2 = 0x79622d32, s3 = 0x6b206574;
        int s4 = key[0], s5 = key[1], s6 = key[2], s7 = key[3];
        int s8 = key[4], s9 = key[5], s10 = key[6], s11 = key[7];
        int s12 = counter, s13 = n0, s14 = n1, s15 = n2;

        int x0 = s0, x1 = s1, x2 = s2, x3 = s3;
        int x4 = s4, x5 = s5, x6 = s6, x7 = s7;
        int x8 = s8, x9 = s9, x10 = s10, x11 = s11;
        int x12 = s12, x13 = s13, x14 = s14, x15 = s15;

        for (int i = 0; i < 10; i++) {
            // column rounds
            x0 += x4; x12 = Integer.rotateLeft(x12 ^ x0, 16);
            x8 += x12; x4 = Integer.rotateLeft(x4 ^ x8, 12);
            x0 += x4; x12 = Integer.rotateLeft(x12 ^ x0, 8);
            x8 += x12; x4 = Integer.rotateLeft(x4 ^ x8, 7);

            x1 += x5; x13 = Integer.rotateLeft(x13 ^ x1, 16);
            x9 += x13; x5 = Integer.rotateLeft(x5 ^ x9, 12);
            x1 += x5; x13 = Integer.rotateLeft(x13 ^ x1, 8);
            x9 += x13; x5 = Integer.rotateLeft(x5 ^ x9, 7);

            x2 += x6; x14 = Integer.rotateLeft(x14 ^ x2, 16);
            x10 += x14; x6 = Integer.rotateLeft(x6 ^ x10, 12);
            x2 += x6; x14 = Integer.rotateLeft(x14 ^ x2, 8);
            x10 += x14; x6 = Integer.rotateLeft(x6 ^ x10, 7);

            x3 += x7; x15 = Integer.rotateLeft(x15 ^ x3, 16);
            x11 += x15; x7 = Integer.rotateLeft(x7 ^ x11, 12);
            x3 += x7; x15 = Integer.rotateLeft(x15 ^ x3, 8);
            x11 += x15; x7 = Integer.rotateLeft(x7 ^ x11, 7);

            // diagonal rounds
            x0 += x5; x15 = Integer.rotateLeft(x15 ^ x0, 16);
            x10 += x15; x5 = Integer.rotateLeft(x5 ^ x10, 12);
            x0 += x5; x15 = Integer.rotateLeft(x15 ^ x0, 8);
            x10 += x15; x5 = Integer.rotateLeft(x5 ^ x10, 7);

            x1 += x6; x12 = Integer.rotateLeft(x12 ^ x1, 16);
            x11 += x12; x6 = Integer.rotateLeft(x6 ^ x11, 12);
            x1 += x6; x12 = Integer.rotateLeft(x12 ^ x1, 8);
            x11 += x12; x6 = Integer.rotateLeft(x6 ^ x11, 7);

            x2 += x7; x13 = Integer.rotateLeft(x13 ^ x2, 16);
            x8 += x13; x7 = Integer.rotateLeft(x7 ^ x8, 12);
            x2 += x7; x13 = Integer.rotateLeft(x13 ^ x2, 8);
            x8 += x13; x7 = Integer.rotateLeft(x7 ^ x8, 7);

            x3 += x4; x14 = Integer.rotateLeft(x14 ^ x3, 16);
            x9 += x14; x4 = Integer.rotateLeft(x4 ^ x9, 12);
            x3 += x4; x14 = Integer.rotateLeft(x14 ^ x3, 8);
            x9 += x14; x4 = Integer.rotateLeft(x4 ^ x9, 7);
        }

        putLe32(out, 0, x0 + s0);   putLe32(out, 4, x1 + s1);
        putLe32(out, 8, x2 + s2);   putLe32(out, 12, x3 + s3);
        putLe32(out, 16, x4 + s4);  putLe32(out, 20, x5 + s5);
        putLe32(out, 24, x6 + s6);  putLe32(out, 28, x7 + s7);
        putLe32(out, 32, x8 + s8);  putLe32(out, 36, x9 + s9);
        putLe32(out, 40, x10 + s10); putLe32(out, 44, x11 + s11);
        putLe32(out, 48, x12 + s12); putLe32(out, 52, x13 + s13);
        putLe32(out, 56, x14 + s14); putLe32(out, 60, x15 + s15);
    }

    static void chacha20Xor(int[] key, int counter, int n0, int n1, int n2,
                            byte[] in, int inOff, byte[] out, int outOff, int len) {
        byte[] ks = new byte[64];
        int pos = 0;
        while (pos < len) {
            chacha20Block(key, counter++, n0, n1, n2, ks);
            int n = Math.min(64, len - pos);
            for (int i = 0; i < n; i++) {
                out[outOff + pos + i] = (byte) (in[inOff + pos + i] ^ ks[i]);
            }
            pos += n;
        }
        Arrays.fill(ks, (byte) 0);
    }

    // --- Poly1305 (RFC 8439 section 2.5, 5x26-bit limbs, constant-time) ---

    static byte[] poly1305(byte[] key, byte[] msg, int off, int len) {
        long r0 = le32(key, 0) & 0x3ffffffL;
        long r1 = (le32(key, 3) >>> 2) & 0x3ffff03L;
        long r2 = (le32(key, 6) >>> 4) & 0x3ffc0ffL;
        long r3 = (le32(key, 9) >>> 6) & 0x3f03fffL;
        long r4 = (le32(key, 12) >>> 8) & 0x00fffffL;

        long s1 = r1 * 5;
        long s2 = r2 * 5;
        long s3 = r3 * 5;
        long s4 = r4 * 5;

        long h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
        byte[] pad = new byte[16];
        int pos = off;
        int end = off + len;

        while (pos < end) {
            int n = Math.min(16, end - pos);
            byte[] b;
            int boff;
            long hibit;
            if (n == 16) {
                b = msg;
                boff = pos;
                hibit = 1L << 24;
            } else {
                Arrays.fill(pad, (byte) 0);
                System.arraycopy(msg, pos, pad, 0, n);
                pad[n] = 1;
                b = pad;
                boff = 0;
                hibit = 0;
            }
            pos += n;

            h0 += le32(b, boff) & 0x3ffffffL;
            h1 += (le32(b, boff + 3) >>> 2) & 0x3ffffffL;
            h2 += (le32(b, boff + 6) >>> 4) & 0x3ffffffL;
            h3 += (le32(b, boff + 9) >>> 6) & 0x3ffffffL;
            h4 += (le32(b, boff + 12) >>> 8) | hibit;

            long d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
            long d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
            long d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
            long d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
            long d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

            long c;
            c = d0 >>> 26; h0 = d0 & 0x3ffffffL; d1 += c;
            c = d1 >>> 26; h1 = d1 & 0x3ffffffL; d2 += c;
            c = d2 >>> 26; h2 = d2 & 0x3ffffffL; d3 += c;
            c = d3 >>> 26; h3 = d3 & 0x3ffffffL; d4 += c;
            c = d4 >>> 26; h4 = d4 & 0x3ffffffL; h0 += c * 5;
            c = h0 >>> 26; h0 &= 0x3ffffffL; h1 += c;
        }

        // Full carry propagation.
        long c;
        c = h1 >>> 26; h1 &= 0x3ffffffL; h2 += c;
        c = h2 >>> 26; h2 &= 0x3ffffffL; h3 += c;
        c = h3 >>> 26; h3 &= 0x3ffffffL; h4 += c;
        c = h4 >>> 26; h4 &= 0x3ffffffL; h0 += c * 5;
        c = h0 >>> 26; h0 &= 0x3ffffffL; h1 += c;

        // Compute h + 5 - 2^130.
        long g0 = h0 + 5; c = g0 >>> 26; g0 &= 0x3ffffffL;
        long g1 = h1 + c; c = g1 >>> 26; g1 &= 0x3ffffffL;
        long g2 = h2 + c; c = g2 >>> 26; g2 &= 0x3ffffffL;
        long g3 = h3 + c; c = g3 >>> 26; g3 &= 0x3ffffffL;
        long g4 = h4 + c - (1L << 26);

        // Select h if h < p (g4 negative), else g.
        long mask = (g4 >>> 63) - 1L;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;

        // Pack into 4x32-bit words and add s = key[16..31] mod 2^128.
        long f0 = (h0 | (h1 << 26)) & 0xffffffffL;
        long f1 = ((h1 >>> 6) | (h2 << 20)) & 0xffffffffL;
        long f2 = ((h2 >>> 12) | (h3 << 14)) & 0xffffffffL;
        long f3 = ((h3 >>> 18) | (h4 << 8)) & 0xffffffffL;

        long acc;
        acc = f0 + le32(key, 16); f0 = acc & 0xffffffffL;
        acc = f1 + le32(key, 20) + (acc >>> 32); f1 = acc & 0xffffffffL;
        acc = f2 + le32(key, 24) + (acc >>> 32); f2 = acc & 0xffffffffL;
        acc = f3 + le32(key, 28) + (acc >>> 32); f3 = acc & 0xffffffffL;

        byte[] tag = new byte[TAG_LEN];
        putLe32(tag, 0, (int) f0);
        putLe32(tag, 4, (int) f1);
        putLe32(tag, 8, (int) f2);
        putLe32(tag, 12, (int) f3);
        return tag;
    }

    static int le32Int(byte[] b, int off) {
        return (b[off] & 0xff)
                | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16)
                | ((b[off + 3] & 0xff) << 24);
    }

    private static long le32(byte[] b, int off) {
        return le32Int(b, off) & 0xffffffffL;
    }

    private static void putLe32(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }
}
