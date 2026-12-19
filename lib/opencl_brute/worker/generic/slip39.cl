/*
    SLIP-39 passphrase-recovery kernel: one work item per candidate
    passphrase. The (passphrase-independent) Shamir interpolation has
    already been done on the host, so the encrypted master secret (EMS)
    is a constant supplied through the salt buffer; each work item runs
    the 4 Feistel rounds of the SLIP-39 cipher -- each round being
    PBKDF2-HMAC-SHA256 with password = [round]||passphrase,
    salt = customization||identifier||r_half, iters = (10000 << e) / 4
    and dkLen = half the EMS -- then validates the recovered master
    secret's 2-byte checksum and writes a single flag word.

    Requires:
      - sha256.cl compiled before this file (provides k_sha256),
      - wordSize == 4 buffer structs from specifySHA2(256, ...),
      - non-extendable shares (the checksum filter is the whole point of
        the kernel), EMS half-length <= 32 bytes (master secret <= 58),
        passphrase <= 128 bytes, and a customization string of at most
        16 bytes (the SLIP-39 "SLIP-39" + 2-byte identifier is 9).
      - the host only reads back the flag word; survivors are fully
        re-derived on the CPU (roughly 1 in 65536 candidates).

    Originally created for BTCRecover by Stephen Rothery, available at
    https://github.com/3rdIteration/btcrecover
       MIT License
*/

// ---- SHA-256 (k_sha256 comes from sha256.cl) ----
// sha256.cl #undefs its helper macros at the end of the combined source,
// so define our own copies here.

#define f_ch(x,y,z)   (bitselect(z,y,x))
#define f_maj(x,y,z)  (bitselect(x, y, ((x) ^ (z))))
#define f_R(x,n)      (rotate((x), (32u-(n))))
#define f_S0(x) (f_R(x, 2u) ^ f_R(x,13u) ^ f_R(x,22u))
#define f_S1(x) (f_R(x, 6u) ^ f_R(x,11u) ^ f_R(x,25u))
#define f_s0(x) (f_R(x, 7u) ^ f_R(x,18u) ^ ((x) >>  3u))
#define f_s1(x) (f_R(x,17u) ^ f_R(x,19u) ^ ((x) >> 10u))

#define f_STEP(a,b,c,d,e,f,g,h,x,K)   \
{                                     \
    (h) += f_S1(e) + f_ch(e,f,g) + (K) + (x); \
    (d) += (h);                       \
    (h) += f_S0(a) + f_maj(a,b,c);    \
}

#define f_ROUND_STEP(i)                                          \
{                                                                \
    f_STEP(a, b, c, d, e, f, g, h, W[i +  0], k_sha256[i +  0]); \
    f_STEP(h, a, b, c, d, e, f, g, W[i +  1], k_sha256[i +  1]); \
    f_STEP(g, h, a, b, c, d, e, f, W[i +  2], k_sha256[i +  2]); \
    f_STEP(f, g, h, a, b, c, d, e, W[i +  3], k_sha256[i +  3]); \
    f_STEP(e, f, g, h, a, b, c, d, W[i +  4], k_sha256[i +  4]); \
    f_STEP(d, e, f, g, h, a, b, c, W[i +  5], k_sha256[i +  5]); \
    f_STEP(c, d, e, f, g, h, a, b, W[i +  6], k_sha256[i +  6]); \
    f_STEP(b, c, d, e, f, g, h, a, W[i +  7], k_sha256[i +  7]); \
    f_STEP(a, b, c, d, e, f, g, h, W[i +  8], k_sha256[i +  8]); \
    f_STEP(h, a, b, c, d, e, f, g, W[i +  9], k_sha256[i +  9]); \
    f_STEP(g, h, a, b, c, d, e, f, W[i + 10], k_sha256[i + 10]); \
    f_STEP(f, g, h, a, b, c, d, e, W[i + 11], k_sha256[i + 11]); \
    f_STEP(e, f, g, h, a, b, c, d, W[i + 12], k_sha256[i + 12]); \
    f_STEP(d, e, f, g, h, a, b, c, W[i + 13], k_sha256[i + 13]); \
    f_STEP(c, d, e, f, g, h, a, b, W[i + 14], k_sha256[i + 14]); \
    f_STEP(b, c, d, e, f, g, h, a, W[i + 15], k_sha256[i + 15]); \
}

// One SHA-256 block compression where msg[0..15] already holds the
// message words in SHA-256 (big-endian) order; folds into state[0..7].
static void sha256_compress_be(word *state, const word *msg)
{
    word W[64];
    word a,b,c,d,e,f,g,h;

    for (int i = 0; i < 16; i++)
        W[i] = msg[i];
    for (int i = 16; i < 64; i++)
        W[i] = W[i-16] + f_s0(W[i-15]) + W[i-7] + f_s1(W[i-2]);

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    for (int i = 0; i < 64; i += 16)
        f_ROUND_STEP(i)

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

// Same, but block[] holds raw little-endian-stored message bytes (the
// buffer-struct convention), byte-swapped into SHA-256 word order here.
static void sha256_compress(word *state, const word *block)
{
    word msg[16];
    for (int i = 0; i < 16; i++)
        msg[i] = SWAP(block[i]);
    sha256_compress_be(state, msg);
}

// Pack 16 little-endian message words from a byte buffer.
static void pack_le(const uchar *data, word *blk)
{
    for (int j = 0; j < 16; j++)
        blk[j] = ( (word)data[4*j      ]       ) |
                 ( (word)data[4*j + 1] <<  8 ) |
                 ( (word)data[4*j + 2] << 16 ) |
                 ( (word)data[4*j + 3] << 24 );
}

// MD-pad a private byte buffer and hash it starting from the given state
// (consumed); writes the digest words (SHA-256 order) to out[0..7].
// bitlen is the TOTAL hashed length in bits (it must include the 64-byte
// HMAC key block when continuing from a pre-computed key state).
static void sha256_pad_hash(word *state, const uchar *data,
                            const unsigned int len, const unsigned long bitlen,
                            word *out)
{
    uchar pad[64];
    word blk[16];
    unsigned int i = 0, j = 0;

    for (; i + 64 <= len; i += 64) {
        pack_le(data + i, blk);
        sha256_compress(state, blk);
    }

    j = 0;
    for (; i < len; i++)
        pad[j++] = data[i];
    pad[j++] = 0x80;
    if (j > 56) {
        while (j < 64) pad[j++] = 0;
        pack_le(pad, blk);
        sha256_compress(state, blk);
        j = 0;
    }
    while (j < 56) pad[j++] = 0;
    // 64-bit big-endian bit length; all lengths here fit in 32 bits.
    pad[56] = 0; pad[57] = 0; pad[58] = 0; pad[59] = 0;
    pad[60] = (uchar)(bitlen >> 24);
    pad[61] = (uchar)(bitlen >> 16);
    pad[62] = (uchar)(bitlen >>  8);
    pad[63] = (uchar)(bitlen);
    pack_le(pad, blk);
    sha256_compress(state, blk);

    for (j = 0; j < 8; j++)
        out[j] = state[j];
}

// Extract byte j (big-endian) from an array of digest words.
static uchar be_byte(const word *w, const unsigned int j)
{
    return (uchar)(w[j >> 2] >> (8 * (3 - (j & 3))));
}

// Extract byte j (little-endian storage) from a word buffer at byte
// offset off.
static uchar le_byte_at(const __global word *buf, const unsigned int off)
{
    return (uchar)(buf[off >> 2] >> (8 * (off & 3)));
}

#define MAX_PWD_BYTES 128

__kernel void slip39_decrypt(__global inbuf *inbuffer, __global const saltbuf *saltbuffer, __global outbuf *outbuffer,
    __private unsigned int iters, __private unsigned int half_len)
{
    unsigned int idx = get_global_id(0);
    const unsigned int pwdLen = (unsigned int)inbuffer[idx].length;
    __global const word *pwdBuffer = inbuffer[idx].buffer;
    __global const word *saltBuffer = saltbuffer[0].buffer;
    const unsigned int saltLen = (unsigned int)saltbuffer[0].length;
    const unsigned int s0len = saltLen - 2 * half_len;

    // ---- Load the candidate passphrase (bytes) ----
    uchar pwd[MAX_PWD_BYTES];
    for (unsigned int j = 0; j < pwdLen; j++)
        pwd[j] = le_byte_at(pwdBuffer, j);

    // ---- Split the constant salt buffer: customization || EMS -> l, r ----
    uchar l[32], r[32];
    for (unsigned int j = 0; j < half_len; j++)
        l[j] = le_byte_at(saltBuffer, s0len + j);
    for (unsigned int j = 0; j < half_len; j++)
        r[j] = le_byte_at(saltBuffer, s0len + half_len + j);

    // Customization string (salt0), needed for each round's U1 message.
    uchar salt0[16];
    for (unsigned int j = 0; j < s0len; j++)
        salt0[j] = le_byte_at(saltBuffer, j);

    word iv[8];
    iv[0] = 0x6a09e667u; iv[1] = 0xbb67ae85u; iv[2] = 0x3c6ef372u; iv[3] = 0xa54ff53au;
    iv[4] = 0x510e527fu; iv[5] = 0x9b05688cu; iv[6] = 0x1f83d9abu; iv[7] = 0x5be0cd19u;

    uchar keybuf[MAX_PWD_BYTES + 1];
    uchar msg[64];
    word st[8], u[8], acc[8], blk[16];

    // ---- Feistel decryption rounds, i = 3..0 (l, r = r, l ^ F(i)) ----
    for (int round = 3; round >= 0; round--) {
        // Key = [round] || passphrase; key block K' = key (<= 64 bytes)
        // or SHA-256(key) when the key is too long.
        keybuf[0] = (uchar)round;
        for (unsigned int j = 0; j < pwdLen; j++)
            keybuf[1 + j] = pwd[j];

        word kb[16];  // key block, LE-stored bytes
        if (pwdLen + 1 <= 64) {
            for (unsigned int j = 0; j < 16; j++)
                kb[j] = 0;
            for (unsigned int j = 0; j < pwdLen + 1; j++)
                kb[j >> 2] |= (word)keybuf[j] << (8 * (j & 3));
        } else {
            word kh[8];
            for (unsigned int j = 0; j < 8; j++)
                st[j] = iv[j];
            sha256_pad_hash(st, keybuf, pwdLen + 1,
                            (unsigned long)(pwdLen + 1) * 8ul, kh);
            // K' bytes (big-endian digest) stored LE in the key block
            for (unsigned int j = 0; j < 8; j++)
                kb[j] = SWAP(kh[j]);
            for (unsigned int j = 8; j < 16; j++)
                kb[j] = 0;
        }

        // Pre-compute the HMAC inner/outer states for this round's key.
        word inner[8], outer[8];
        for (unsigned int j = 0; j < 8; j++) {
            inner[j] = iv[j];
            outer[j] = iv[j];
        }
        for (unsigned int j = 0; j < 16; j++)
            blk[j] = kb[j] ^ 0x36363636u;
        sha256_compress(inner, blk);
        for (unsigned int j = 0; j < 16; j++)
            blk[j] = kb[j] ^ 0x5c5c5c5cu;
        sha256_compress(outer, blk);

        // U1 = PRF(K, salt0 || r || INT(1)); the hashed message includes
        // the 64-byte key block, so the bit length must too.
        {
            unsigned int m = 0;
            for (unsigned int j = 0; j < s0len; j++)
                msg[m++] = salt0[j];
            for (unsigned int j = 0; j < half_len; j++)
                msg[m++] = r[j];
            msg[m++] = 0; msg[m++] = 0; msg[m++] = 0; msg[m++] = 1;
            for (unsigned int j = 0; j < 8; j++)
                st[j] = inner[j];
            sha256_pad_hash(st, msg, m, (64ul + m) * 8ul, u);
        }
        // outer: message = the 32-byte U1 digest, one padded block
        // (64-byte key block + 32 bytes = 768 bits).
        for (unsigned int j = 0; j < 8; j++)
            blk[j] = u[j];
        blk[8]  = 0x80000000u;
        blk[9]  = 0; blk[10] = 0; blk[11] = 0;
        blk[12] = 0; blk[13] = 0; blk[14] = 0;
        blk[15] = 768u;
        for (unsigned int j = 0; j < 8; j++)
            st[j] = outer[j];
        sha256_compress_be(st, blk);
        for (unsigned int j = 0; j < 8; j++) {
            u[j] = st[j];
            acc[j] = u[j];
        }

        // U_i = PRF(K, U_{i-1}); acc ^= U_i. Both HMAC messages are a
        // single padded block: the 32-byte input digest || 0x80 || 768.
        for (unsigned int it = 1; it < iters; it++) {
            for (unsigned int j = 0; j < 8; j++)
                blk[j] = u[j];
            blk[8]  = 0x80000000u;
            blk[9]  = 0; blk[10] = 0; blk[11] = 0;
            blk[12] = 0; blk[13] = 0; blk[14] = 0;
            blk[15] = 768u;
            for (unsigned int j = 0; j < 8; j++)
                st[j] = inner[j];
            sha256_compress_be(st, blk);
            for (unsigned int j = 0; j < 8; j++)
                blk[j] = st[j];
            for (unsigned int j = 0; j < 8; j++)
                st[j] = outer[j];
            sha256_compress_be(st, blk);
            for (unsigned int j = 0; j < 8; j++) {
                u[j] = st[j];
                acc[j] ^= u[j];
            }
        }

        // Feistel update: new r = l ^ dk (first half_len bytes of acc)
        {
            uchar nr[32];
            for (unsigned int j = 0; j < half_len; j++) {
                nr[j] = l[j] ^ be_byte(acc, j);
                l[j] = r[j];
            }
            for (unsigned int j = 0; j < half_len; j++)
                r[j] = nr[j];
        }
    }

    // ---- master_secret = r || l; validate its 2-byte checksum ----
    uchar ms[64];
    for (unsigned int j = 0; j < half_len; j++)
        ms[j] = r[j];
    for (unsigned int j = 0; j < half_len; j++)
        ms[half_len + j] = l[j];
    const unsigned int secret_len = 2 * half_len - 6;

    word dig[8];
    for (unsigned int j = 0; j < 8; j++)
        dig[j] = iv[j];
    sha256_pad_hash(dig, ms, secret_len, (unsigned long)secret_len * 8ul, dig);

    word flag = 0;
    if (be_byte(dig, 0) == ms[secret_len] &&
        be_byte(dig, 1) == ms[secret_len + 1])
        flag = 1;
    outbuffer[idx].buffer[0] = flag;
}
