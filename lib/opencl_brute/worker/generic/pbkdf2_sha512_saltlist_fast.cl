/*
    Optimised PBKDF2-HMAC-SHA512 kernels for the two buffer patterns used
    by BTCRecover:

      - pbkdf2_saltlist: one fixed password (the HMAC key) and one salt per
        work item -- the "brute-force the salt" pattern used by BIP39
        passphrase recovery (the mnemonic is the key; each work item tests
        one candidate passphrase).

      - pbkdf2: one password per work item and one fixed salt -- the classic
        "brute-force the password" pattern used by Electrum 2.8+, Yoroi,
        Metamask mobile and BIP39/Electrum seed recovery.

    Unlike the generic pbkdf2.cl kernel -- which rebuilds the HMAC ipad/opad
    key blocks and re-hashes them inside every PRF call -- these kernels
    pre-compute the inner and outer SHA-512 states that already contain the
    key block exactly once per work item. Each PBKDF2 iteration then costs
    exactly two SHA-512 block compressions, the theoretical minimum for
    HMAC-SHA512, instead of four compressions plus the per-call array setup
    the generic kernel pays.

    Requires:
      - sha512.cl compiled before this file (provides the k_sha256 round
        constants table),
      - the wordSize == 8 buffer structs produced by specifySHA2(512, ...),
      - dkLen <= 64 (a single PBKDF2 block); the Python side only selects
        these kernels under that condition.

    Both kernels are drop-in replacements for the generic pbkdf2.cl kernels
    of the same name (same argument list, same output byte layout).

    Originally created for BTCRecover by Stephen Rothery, available at
    https://github.com/3rdIteration/btcrecover
       MIT License
*/

// sha512.cl #undefs its helper macros at the end of the combined source,
// so define our own copies here (same portable workarounds as sha512.cl:
// Apple Silicon GPUs have known bugs with 64-bit bitselect()).
#ifdef APPLE_GPU
    #define f_choose(x,y,z)   (((x) & (y)) ^ (~(x) & (z)))
    #define f_maj(x,y,z)      (((x) & (y)) | ((z) & ((x) | (y))))
#else
    #define f_choose(x,y,z)   (bitselect(z,y,x))
    #define f_maj(x,y,z)      (bitselect(x, y, ((x) ^ (z))))
#endif

#define f_S0(x) (rotr64(x,28ul) ^ rotr64(x,34ul) ^ rotr64(x,39ul))
#define f_S1(x) (rotr64(x,14ul) ^ rotr64(x,18ul) ^ rotr64(x,41ul))
#define f_s0(x) (rotr64(x,1ul) ^ rotr64(x,8ul) ^ ((x) >> 7ul))
#define f_s1(x) (rotr64(x,19ul) ^ rotr64(x,61ul) ^ ((x) >> 6ul))

#define f_STEP(a,b,c,d,e,f,g,h,x,K)  \
{                                    \
    (h) += (K) + f_S1(e) + f_choose(e,f,g) + (x); \
    (d) += (h);                      \
    (h) += f_S0(a) + f_maj(a,b,c);   \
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

// One SHA-512 block compression: folds block[0..15] (little-endian stored
// bytes, i.e. raw message bytes) into state[0..7] (native word state).
static void sha512_compress(unsigned long *state, const unsigned long *block)
{
    unsigned long W[80];
    unsigned long a,b,c,d,e,f,g,h;

    for (int i = 0; i < 16; i++)
        W[i] = SWAP(block[i]);
    for (int i = 16; i < 80; i++)
        W[i] = W[i-16] + f_s0(W[i-15]) + W[i-7] + f_s1(W[i-2]);

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    for (int i = 0; i < 80; i += 16)
        f_ROUND_STEP(i)

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}


// MD-pad a private message buffer and hash it starting from the given
// state; writes the digest (byte-ordered words) to out[0..7]. The state is
// consumed (modified in place). The caller must provide enough room in msg
// for the padding: up to (len words + 18) words. bitlen is the value for
// the MD length field: the TOTAL hashed message length in bits, i.e. it
// must include the 1024-bit HMAC key block when continuing from a
// pre-computed key state.
static int sha512_pad_and_hash(unsigned long *state, unsigned long *msg,
                               const unsigned long len_bytes, const unsigned long bitlen,
                               unsigned long *out)
{
    // Append the 0x80 bit and zero-pad to the block boundary, leaving room
    // for the 128-bit bit-length (same scheme as sha512.cl's md_pad, which
    // always reserves two words after the padding word so the length never
    // overwrites message data).
    const unsigned int padWord = (unsigned int)(len_bytes / 8ul);
    const unsigned int overhang = (unsigned int)(len_bytes - padWord * 8ul);
    // Keep the low `overhang` message bytes of the padding word (when
    // overhang == 0 the whole word is padding already) and append the 1 bit.
    const unsigned long mask = overhang ? ((0x1UL << (8 * overhang)) - 1) : 0;
    msg[padWord] = (msg[padWord] & mask) | (0x1UL << (8 * overhang + 7));
    msg[padWord + 1] = 0;
    msg[padWord + 2] = 0;
    unsigned int i = 0;
    for (i = padWord + 3; i % 16 != 0; i++)
        msg[i] = 0;
    const int nBlocks = i / 16;
    msg[i - 2] = 0;
    msg[i - 1] = SWAP(bitlen);

    for (int b = 0; b < nBlocks; b++)
        sha512_compress(state, msg + b * 16);

    for (int j = 0; j < 8; j++)
        out[j] = SWAP(state[j]);
    return nBlocks;
}

// Pad a 64-byte digest (byte-ordered words) into a single block: the full
// hashed message is the 128-byte outer key block plus this 64-byte block,
// so the MD length field is (128+64)*8 = 1536 bits.
static void pad64_block(const unsigned long *digest, unsigned long *blk)
{
    for (int j = 0; j < 8; j++)
        blk[j] = digest[j];
    // Words are stored little-endian, so the 0x80 bit at byte 64 (the first
    // byte of word 8) is the plain value 0x80 (same convention as md_pad).
    blk[8]  = 0x80UL;
    blk[9]  = 0; blk[10] = 0; blk[11] = 0;
    blk[12] = 0; blk[13] = 0; blk[14] = 0;
    blk[15] = SWAP(1536ul);
}

// Build the inner/outer SHA-512 key states for password K exactly once per
// work item: K' = K zero-padded to a block (or SHA-512(K) when K is longer
// than a block), state_in = IV compressed with (K' ^ ipad), state_out = IV
// compressed with (K' ^ opad). kcopy is scratch space that must provide at
// least ceilDiv(pwdLen_bytes, 8) + 18 words (only used for long keys).
static void build_key_states(__global const word *pwdBuffer,
                             const word pwdLen_bytes,
                             unsigned long *kcopy,
                             unsigned long *state_in,
                             unsigned long *state_out)
{
    unsigned long kbuf[16];
    for (int j = 0; j < 16; j++)
        kbuf[j] = 0;
    if ((unsigned int)pwdLen_bytes <= hashBlockSize_bytes)
    {
        const int pwdWords = ceilDiv((unsigned int)pwdLen_bytes, 8u);
        for (int j = 0; j < pwdWords; j++)
            kbuf[j] = pwdBuffer[j];
    }
    else
    {
        // Long key: hash it. The password buffer is zero-padded by the
        // host, so we only need extra room for the MD padding.
        const int pwdWords = ceilDiv((unsigned int)pwdLen_bytes, 8u);
        for (int j = 0; j < pwdWords; j++)
            kcopy[j] = pwdBuffer[j];
        unsigned long state_iv[8];
        state_iv[0] = 0x6a09e667f3bcc908UL; state_iv[1] = 0xbb67ae8584caa73bUL;
        state_iv[2] = 0x3c6ef372fe94f82bUL; state_iv[3] = 0xa54ff53a5f1d36f1UL;
        state_iv[4] = 0x510e527fade682d1UL; state_iv[5] = 0x9b05688c2b3e6c1fUL;
        state_iv[6] = 0x1f83d9abfb41bd6bUL; state_iv[7] = 0x5be0cd19137e2179UL;
        sha512_pad_and_hash(state_iv, kcopy, (unsigned long)pwdLen_bytes,
                            (unsigned long)pwdLen_bytes * 8ul, kbuf);
        for (int j = 8; j < 16; j++)
            kbuf[j] = 0;
    }

    state_in[0] = 0x6a09e667f3bcc908UL; state_in[1] = 0xbb67ae8584caa73bUL;
    state_in[2] = 0x3c6ef372fe94f82bUL; state_in[3] = 0xa54ff53a5f1d36f1UL;
    state_in[4] = 0x510e527fade682d1UL; state_in[5] = 0x9b05688c2b3e6c1fUL;
    state_in[6] = 0x1f83d9abfb41bd6bUL; state_in[7] = 0x5be0cd19137e2179UL;
    for (int j = 0; j < 8; j++)
        state_out[j] = state_in[j];
    unsigned long blk[16];
    for (int j = 0; j < 16; j++)
        blk[j] = kbuf[j] ^ 0x3636363636363636UL;
    sha512_compress(state_in, blk);
    for (int j = 0; j < 16; j++)
        blk[j] = kbuf[j] ^ 0x5c5c5c5c5c5c5c5cUL;
    sha512_compress(state_out, blk);
}

// Run a full single-block PBKDF2 from pre-computed key states. mbuf holds
// the salt (saltLen_bytes long) and must provide at least
// ceilDiv(saltLen_bytes, 8) + 18 words; the block counter is appended in
// place. Writes the 64-byte derived key to currOutBuffer.
static void pbkdf2_from_states(const unsigned long *state_in,
                               const unsigned long *state_out,
                               unsigned long *mbuf,
                               const word saltLen_bytes,
                               const unsigned int iters,
                               __global word *currOutBuffer)
{
    // ---- U1 = PRF(K, salt || INT(1)) ----
    // Append the big-endian block counter (same byte-level trick as the
    // generic F()), then hash from state_in.
    {
        word overhang = saltLen_bytes % 8;
        overhang *= 8; // convert to bits
        word saltLastI = saltLen_bytes / 8;
        // BE INT(1), positioned within the word like the generic kernel
        word be_callI = SWAP((word)1) >> (8 * (8 - 4));
        if (overhang > 0)
        {
            word saltMask = ((word)1 << overhang) - 1;
            mbuf[saltLastI] = (mbuf[saltLastI] & saltMask) | (be_callI << overhang);
            mbuf[saltLastI + 1] = be_callI >> ((8 * 8) - overhang);
        }
        else
        {
            mbuf[saltLastI] = be_callI;
        }
    }

    unsigned long U[8], V[8], acc[8];
    {
        unsigned long state_copy[8];
        for (int j = 0; j < 8; j++)
            state_copy[j] = state_in[j];
        sha512_pad_and_hash(state_copy, mbuf, (unsigned long)saltLen_bytes + 4ul,
                            (128ul + (unsigned long)saltLen_bytes + 4ul) * 8ul, U);
    }

    // outer: U1 = HMAC-from-states(U) -- one block in, one block out
    unsigned long blk[16];
    pad64_block(U, blk);
    for (int j = 0; j < 8; j++)
        V[j] = state_out[j];
    sha512_compress(V, blk);
    for (int j = 0; j < 8; j++)
    {
        U[j] = SWAP(V[j]);
        acc[j] = U[j];
    }

    // ---- U_i = PRF(K, U_{i-1}); acc ^= U_i ----
    // Each iteration: inner compression (from state_in) then outer
    // compression (from state_out); both messages are exactly one block.
    for (unsigned int it = 1; it < iters; it++)
    {
        pad64_block(U, blk);
        for (int j = 0; j < 8; j++)
            V[j] = state_in[j];
        sha512_compress(V, blk);
        for (int j = 0; j < 8; j++)
            U[j] = SWAP(V[j]);

        pad64_block(U, blk);
        for (int j = 0; j < 8; j++)
            V[j] = state_out[j];
        sha512_compress(V, blk);
        for (int j = 0; j < 8; j++)
        {
            U[j] = SWAP(V[j]);
            acc[j] ^= U[j];
        }
    }

    for (int j = 0; j < 8; j++)
        currOutBuffer[j] = acc[j];
}

__kernel void pbkdf2_saltlist(__global const pwdbuf *pwdbuffer_arg, __global inbuf *inbuffer, __global outbuf *outbuffer,
    __private unsigned int iters, __private unsigned int dkLen_bytes)
{
    unsigned int idx = get_global_id(0);
    word pwdLen_bytes = pwdbuffer_arg[0].length;
    __global const word *pwdBuffer = pwdbuffer_arg[0].buffer;

    unsigned long kcopy[pwdBufferSize + 18];
    unsigned long state_in[8], state_out[8];
    build_key_states(pwdBuffer, pwdLen_bytes, kcopy, state_in, state_out);

    // The salts are in inbuffer here, so they can be longer than saltBufferSize
    word saltLen_bytes = inbuffer[idx].length;
    unsigned long mbuf[inBufferSize + 18];
    const int saltWords = ceilDiv((unsigned int)saltLen_bytes, 8u);
    for (int j = 0; j < saltWords; j++)
        mbuf[j] = inbuffer[idx].buffer[j];

    pbkdf2_from_states(state_in, state_out, mbuf, saltLen_bytes, iters,
                       outbuffer[idx].buffer);
}

__kernel void pbkdf2(__global const inbuf *inbuffer, __global const saltbuf *saltbuffer, __global outbuf *outbuffer,
    __private unsigned int iters, __private unsigned int dkLen_bytes)
{
    unsigned int idx = get_global_id(0);
    word pwdLen_bytes = inbuffer[idx].length;
    __global const word *pwdBuffer = inbuffer[idx].buffer;

    unsigned long kcopy[inBufferSize + 18];
    unsigned long state_in[8], state_out[8];
    build_key_states(pwdBuffer, pwdLen_bytes, kcopy, state_in, state_out);

    // Copy the fixed salt so the counter can be appended in place
    word saltLen_bytes = saltbuffer[0].length;
    unsigned long mbuf[saltBufferSize + 18];
    const int saltWords = ceilDiv((unsigned int)saltLen_bytes, 8u);
    for (int j = 0; j < saltWords; j++)
        mbuf[j] = saltbuffer[0].buffer[j];

    pbkdf2_from_states(state_in, state_out, mbuf, saltLen_bytes, iters,
                       outbuffer[idx].buffer);
}
