/* pkcs12_bf — fuerza bruta de MAC PKCS#12 en GPU (ROCm/HIP).
 *
 * Verifica SOLO el MAC (RFC 7292 B.2 KDF + HMAC), igual que el atajo CPU
 * PKCS12_verify_mac: no descifra los safes, así que sirve también para
 * ficheros legacy RC2/RC4 sin provider legacy. MAC SHA-1 y SHA-256; PBMAC1
 * y otros digests se derivan honestamente a la ruta CPU (codigo 2).
 *
 * Enumera candidatos EXACTAMENTE en el mismo orden que el generador de
 * fuerza bruta del auditor (longitudes 1..N, producto cartesiano con el
 * ultimo caracter variando primero), de modo que el numero de candidato
 * reportado coincide con el que daria la tanda CPU.
 *
 * El camino caliente es 100% a base de palabras de 32 bits en registros:
 * el estado del hash tras D||S' (constante por fichero) se precalcula en
 * el host, y cada candidato solo construye P' (BMPString cíclico, RFC
 * 7292 B.2) y encadena iters + HMAC. Nada de arrays de bytes en memoria
 * local por hilo (eso costaba ~370 B de scratch por lane).
 *
 * Salida (contrato del kit): password por stdout; mensajes por stderr;
 * exit 0 hallada / 1 agotada / 2 error (formato, GPU no disponible).
 *
 * Compilar: hipcc -O2 [--offload-arch=gfxNNNN] -o pkcs12_bf pkcs12_bf.hip
 */
#include <hip/hip_runtime.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char DNILET[23] = {
    'T','R','W','A','G','M','Y','F','P','D','X','B','N','J',
    'Z','S','Q','V','H','L','C','K','E'};

static volatile sig_atomic_t g_senal = 0;
static void on_senal(int s) { g_senal = s; }

#define MAXPW 24
#define MAXSALT 64
#define THREADS 256
#define BLOCKS 512
#define BATCH 262144ULL

/* ------------------------------------------------------------------ */
/* u192: indice global sin signo de 192 bits (3 limbs little-endian). */
/* Suficiente para el peor espacio del kit: 94^24 ≈ 1.7e47 < 2^192.   */
/* ------------------------------------------------------------------ */
typedef struct { uint64_t v[3]; } u192;

__host__ __device__ static inline int u192_is_zero(u192 a) {
    return !(a.v[0] | a.v[1] | a.v[2]);
}
__host__ __device__ static inline int u192_lt(u192 a, u192 b) {
    for (int i = 2; i >= 0; i--)
        if (a.v[i] != b.v[i]) return a.v[i] < b.v[i];
    return 0;
}
__host__ __device__ static inline u192 u192_sub(u192 a, u192 b) {
    u192 r; uint64_t borrow = 0;
    for (int i = 0; i < 3; i++) {
        uint64_t x = a.v[i] - b.v[i];
        uint64_t b1 = a.v[i] < b.v[i];
        uint64_t y = x - borrow;
        uint64_t b2 = x < borrow;
        r.v[i] = y; borrow = b1 | b2;
    }
    return r;
}
__host__ __device__ static inline u192 u192_add(u192 a, u192 b) {
    u192 r; uint64_t carry = 0;
    for (int i = 0; i < 3; i++) {
        uint64_t s = a.v[i] + carry;
        carry = (s < a.v[i]) ? 1 : 0;
        uint64_t t = s + b.v[i];
        carry += (t < s) ? 1 : 0;
        r.v[i] = t;
    }
    return r;
}
__host__ __device__ static inline u192 u192_sub_u64(u192 a, uint64_t b) {
    u192 r;
    r.v[0] = a.v[0] - b;
    uint64_t borrow = (a.v[0] < b) ? 1ull : 0ull;
    r.v[1] = a.v[1] - borrow;
    r.v[2] = a.v[2] - ((a.v[1] < borrow) ? 1ull : 0ull);
    return r;
}

__host__ __device__ static inline u192 u192_add_u64(u192 a, uint64_t b) {
    u192 r = a; uint64_t carry = b;
    for (int i = 0; i < 3; i++) {
        uint64_t s = r.v[i] + carry;
        carry = (s < r.v[i]) ? 1 : 0;
        r.v[i] = s;
        if (!carry) break;
    }
    return r;
}
/* division por divisor pequeno (<= 2^16): cociente in-place, devuelve resto.
 * via limbs u32 para no depender de __udivti3 en device (rem < d siempre). */
__host__ __device__ static inline uint32_t u192_div_small(u192 *a, uint32_t d) {
    const uint32_t *w = (const uint32_t *)a;
    uint32_t q[6]; uint64_t rem = 0;
    for (int i = 5; i >= 0; i--) {
        uint64_t cur = (rem << 32) | w[i];
        q[i] = (uint32_t)(cur / d);
        rem = cur % d;
    }
    uint64_t *o = (uint64_t *)a;
    for (int i = 0; i < 3; i++) o[i] = ((uint64_t)q[2 * i + 1] << 32) | q[2 * i];
    return (uint32_t)rem;
}

/* solo host */
static int u192_mul_small_ovf(u192 *a, uint32_t m) { /* 1 = desborda */
    uint32_t *w = (uint32_t *)a; uint64_t carry = 0;
    for (int i = 0; i < 6; i++) {
        uint64_t cur = (uint64_t)w[i] * m + carry;
        w[i] = (uint32_t)cur; carry = cur >> 32;
    }
    return carry != 0;
}
static int parse_u192(const char *s, u192 *out) { /* decimal -> u192; 0 ok */
    u192 r; r.v[0] = r.v[1] = r.v[2] = 0;
    if (!*s) return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return -1;
        if (u192_mul_small_ovf(&r, 10)) return -1;
        uint64_t d = (uint64_t)(*s - '0');
        uint64_t s0 = r.v[0] + d;
        uint64_t carry = (s0 < r.v[0]) ? 1 : 0;
        r.v[0] = s0;
        if (carry) { r.v[1]++; if (!r.v[1]) { r.v[2]++; if (!r.v[2]) return -1; } }
    }
    *out = r; return 0;
}
static void u192_dec(u192 a, char *buf) { /* u192 -> decimal */
    char tmp[64]; int n = 0;
    if (u192_is_zero(a)) { buf[0] = '0'; buf[1] = 0; return; }
    while (!u192_is_zero(a)) tmp[n++] = (char)('0' + u192_div_small(&a, 10));
    for (int i = 0; i < n; i++) buf[i] = tmp[n - 1 - i];
    buf[n] = 0;
}
static double u192_to_double(u192 a) {
    return (double)a.v[0] + (double)a.v[1] * 1.8446744073709552e19
                       + (double)a.v[2] * 3.402823669209385e38;
}

/* ---------- SHA-256 / SHA-1 a nivel de dispositivo ---------- */

/* static const: legible desde host (cv0) y desde device */
static const uint32_t K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,
    0x923f82a4u,0xab1c5ed5u,0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,
    0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,0xe49b69c1u,0xefbe4786u,
    0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,
    0x06ca6351u,0x14292967u,0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,
    0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,0xa2bfe8a1u,0xa81a664bu,
    0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,
    0x5b9cca4fu,0x682e6ff3u,0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,
    0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u};

static const uint32_t IV256[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                                  0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
static const uint32_t IV1[8]   = {0x67452301u,0xefcdab89u,0x98badcfeu,0x10325476u,
                                  0xc3d2e1f0u,0,0,0};

__host__ __device__ __forceinline__ uint32_t rotr(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}
__host__ __device__ __forceinline__ uint32_t rotl(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}
__host__ __device__ __forceinline__ uint32_t be32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}
__host__ __device__ __forceinline__ void load_be16(const uint8_t* p, uint32_t* w) {
    for (int i = 0; i < 16; i++) w[i] = be32(p + 4 * i);
}

/* Ventana circular de 16 palabras: evita w[64] en memoria local por hilo */
__host__ __device__ void sha256_compress_w(uint32_t* h, const uint32_t* win) {
    uint32_t w[16];
    for (int i = 0; i < 16; i++) w[i] = win[i];
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],k=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t wi;
        if (i < 16) wi = w[i];
        else {
            uint32_t w15 = w[(i-15) & 15], w2 = w[(i-2) & 15];
            uint32_t s0 = rotr(w15,7) ^ rotr(w15,18) ^ (w15 >> 3);
            uint32_t s1 = rotr(w2,17) ^ rotr(w2,19) ^ (w2 >> 10);
            wi = w[(i-16) & 15] + s0 + w[(i-7) & 15] + s1;
            w[i & 15] = wi;
        }
        uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = k + S1 + ch + K256[i] + wi;
        uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        k=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=k;
}

__host__ __device__ void sha1_compress_w(uint32_t* h, const uint32_t* win) {
    uint32_t w[16];
    for (int i = 0; i < 16; i++) w[i] = win[i];
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t wi;
        if (i < 16) wi = w[i];
        else {
            wi = rotl(w[(i-3)&15]^w[(i-8)&15]^w[(i-14)&15]^w[(i-16)&15], 1);
            w[i & 15] = wi;
        }
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | ((~b) & d); k = 0x5a827999u; }
        else if (i < 40) { f = b ^ c ^ d;            k = 0x6ed9eba1u; }
        else if (i < 60) { f = (b&c)|(b&d)|(c&d);    k = 0x8f1bbcdcu; }
        else             { f = b ^ c ^ d;            k = 0xca62c1d6u; }
        uint32_t t = rotl(a,5) + f + e + k + wi;
        e=d; d=c; c=rotl(b,30); b=a; a=t;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e;
}

__device__ __forceinline__ void compress_w(int is256, uint32_t* cv,
                                           const uint32_t* w) {
    if (is256) sha256_compress_w(cv, w);
    else       sha1_compress_w(cv, w);
}

/* Version por bytes (solo la usa el host para precalcular cv0). */
__host__ __device__ void sha256_compress(uint32_t* h, const uint8_t* p) {
    uint32_t w[16]; load_be16(p, w); sha256_compress_w(h, w);
}
__host__ __device__ void sha1_compress(uint32_t* h, const uint8_t* p) {
    uint32_t w[16]; load_be16(p, w); sha1_compress_w(h, w);
}

/* KDF RFC 7292 B.2 con ID=3, sabiendo que D y S' son constantes por
 * fichero: cv0 = estado tras comprimir D||S'. P' son las 16 palabras del
 * BMPString repetido ciclicamente hasta un bloque de 64 bytes (password
 * <= 24 chars => BMP <= 50 bytes => siempre un bloque).
 * A (clave del MAC) sale como u/4 palabras. */
__device__ void kdf_mac(const uint32_t* cv0, const uint32_t* P,
                        uint32_t iters, int is256, uint32_t* A) {
    int u = is256 ? 32 : 20, uw = u / 4;
    const uint32_t* iv = is256 ? IV256 : IV1;
    uint32_t cv[8], blk[16];
    for (int j = 0; j < 8; j++) cv[j] = cv0[j];
    compress_w(is256, cv, P);
    /* cola: mensaje total D(64)||S'(64)||P'(64) = 192 bytes */
    for (int j = 0; j < 16; j++) blk[j] = 0;
    blk[0] = 0x80000000u;
    blk[15] = 192u * 8u;
    compress_w(is256, cv, blk);
    for (int j = 0; j < uw; j++) A[j] = cv[j];
    /* iters-1 hashes de A: bloque A||0x80||ceros||bits(u*8) */
    for (int j = 0; j < uw; j++) blk[j] = A[j];
    blk[uw] = 0x80000000u;
    for (int j = uw + 1; j < 14; j++) blk[j] = 0;
    blk[14] = 0;
    blk[15] = (uint32_t)u * 8u;
    for (uint32_t it = 1; it < iters; it++) {
        for (int j = 0; j < 8; j++) cv[j] = iv[j];
        compress_w(is256, cv, blk);
        for (int j = 0; j < uw; j++) blk[j] = A[j] = cv[j];
    }
}

/* HMAC(H, key=A(palabras), msg=macdata) == expected(palabras)? */
__device__ int hmac_mac(const uint32_t* A, const uint8_t* msg, uint32_t mLen,
                        int is256, const uint32_t* expected) {
    int u = is256 ? 32 : 20, uw = u / 4;
    const uint32_t* iv = is256 ? IV256 : IV1;
    uint32_t cv[8], blk[16], w[16];
    for (int j = 0; j < 8; j++) cv[j] = iv[j];
    for (int j = 0; j < 16; j++) blk[j] = (j < uw ? A[j] : 0u) ^ 0x36363636u;
    compress_w(is256, cv, blk);
    uint32_t rem = mLen % 64;
    for (uint32_t off = 0; off + 64 <= mLen; off += 64) {
        load_be16(msg + off, w);
        compress_w(is256, cv, w);
    }
    /* tramo final + relleno (longitud total 64 + mLen) */
    for (int j = 0; j < 16; j++) w[j] = 0;
    const uint8_t* last = msg + (mLen - rem);
    for (uint32_t j = 0; j < rem; j++)
        w[j >> 2] |= (uint32_t)last[j] << (24 - 8 * (int)(j & 3));
    w[rem >> 2] |= 0x80u << (24 - 8 * (int)(rem & 3));
    uint64_t bits = (64ull + mLen) * 8ull;
    if (rem <= 55) {
        w[14] = (uint32_t)(bits >> 32); w[15] = (uint32_t)bits;
        compress_w(is256, cv, w);
    } else {
        compress_w(is256, cv, w);
        for (int j = 0; j < 16; j++) w[j] = 0;
        w[14] = (uint32_t)(bits >> 32); w[15] = (uint32_t)bits;
        compress_w(is256, cv, w);
    }
    uint32_t inner[8];
    for (int j = 0; j < uw; j++) inner[j] = cv[j];
    for (int j = 0; j < 8; j++) cv[j] = iv[j];
    for (int j = 0; j < 16; j++) blk[j] = (j < uw ? A[j] : 0u) ^ 0x5c5c5c5cu;
    compress_w(is256, cv, blk);
    for (int j = 0; j < 16; j++) blk[j] = 0;
    for (int j = 0; j < uw; j++) blk[j] = inner[j];
    blk[uw] = 0x80000000u;
    blk[14] = 0;
    blk[15] = (uint32_t)(64 + u) * 8u;  /* msg = opad(64) || inner(u) */
    compress_w(is256, cv, blk);
    for (int j = 0; j < uw; j++) if (cv[j] != expected[j]) return 0;
    return 1;
}

/* ---------- kernel ---------- */

/* verificación MAC-only de un candidato ya empaquetado en 3 uint64 */
__device__ static int verify_packed(const uint32_t* cv0, uint32_t iters,
                                    int is256, const uint8_t* macdata,
                                    uint32_t mdLen, const uint32_t* expected,
                                    uint64_t d0, uint64_t d1, uint64_t d2,
                                    int len) {
    /* P' = BMPString(candidato) repetido ciclicamente, 16 palabras */
    int plen = 2 * len + 2;
    uint32_t P[16];
    for (int j = 0; j < 16; j++) {
        uint32_t v = 0;
        for (int q = 0; q < 4; q++) {
            int b = 4 * j + q, m = b % plen;
            uint8_t byte = 0;
            if (m < 2 * len && (m & 1)) {
                int ci = m >> 1;
                byte = (uint8_t)(ci < 8 ? (d0 >> (8 * ci))
                        : ci < 16 ? (d1 >> (8 * (ci - 8)))
                                  : (d2 >> (8 * (ci - 16))));
            }
            v = (v << 8) | byte;
        }
        P[j] = v;
    }
    uint32_t A[8];
    kdf_mac(cv0, P, iters, is256, A);
    return hmac_mac(A, macdata, mdLen, is256, expected);
}

extern "C" __global__ void __launch_bounds__(THREADS) bf_kernel(
    const uint32_t* cv0, uint32_t iters, int is256,
    const uint8_t* macdata, uint32_t mdLen, const uint32_t* expected,
    const char* cs, int csLen, const uint64_t* cnt3, int maxLen,
    int dni_fmt,
    uint64_t s0, uint64_t s1, uint64_t s2, unsigned long long batch,
    int* found, uint64_t* found_idx)
{
    u192 base; base.v[0] = s0; base.v[1] = s1; base.v[2] = s2;
    unsigned long long stride = (unsigned long long)gridDim.x * blockDim.x;
    for (unsigned long long t = (unsigned long long)blockIdx.x * blockDim.x
                                + threadIdx.x; t < batch; t += stride) {
        if (*found) return;
        u192 g = u192_add_u64(base, t);
        /* digitos empaquetados en 3 uint64 (hasta 24 chars), caracter j */
        uint64_t d0 = 0, d1 = 0, d2 = 0;
        int len;
        if (dni_fmt) {
            /* DNI: 8 digitos + letra oficial (n%23). fmt 1/2 sin guion,
             * 3/4 con guion; 2/4 letra en minuscula. El indice global es
             * el propio numero: candidato n = %08d(n) + guion? + letra. */
            if (g.v[1] | g.v[2]) return;
            unsigned long long n = g.v[0];
            if (n >= 100000000ull) return;
            unsigned long long xx = n;
            for (int j = 7; j >= 0; j--) {
                d0 |= (uint64_t)(uint8_t)('0' + (xx % 10)) << (8 * j);
                xx /= 10;
            }
            char L = DNILET[n % 23];
            if (dni_fmt == 2 || dni_fmt == 4) L = (char)(L + 32);
            int pos = 8;
            if (dni_fmt >= 3) {
                d1 |= (uint64_t)(uint8_t)'-' << (8 * (pos - 8));
                pos++;
            }
            d1 |= (uint64_t)(uint8_t)L << (8 * (pos - 8));
            len = pos + 1;
        } else {
        /* idx -> (longitud, digitos): mismo orden que itertools.product */
        u192 x = g;
        len = 0;
        for (;;) {
            if (len >= maxLen) return;
            u192 c; c.v[0] = cnt3[3 * len]; c.v[1] = cnt3[3 * len + 1];
            c.v[2] = cnt3[3 * len + 2];
            if (u192_lt(x, c)) break;
            x = u192_sub(x, c); len++;
        }
        len++;
        if (!(x.v[1] | x.v[2])) {
            /* ruta rapida: indice de longitud cabe en 64 bits (lo normal) */
            uint64_t xx = x.v[0];
            for (int j = len - 1; j >= 0; j--) {
                uint8_t c = (uint8_t)cs[xx % (unsigned)csLen];
                xx /= (unsigned)csLen;
                if (j < 8)       d0 |= (uint64_t)c << (8 * j);
                else if (j < 16) d1 |= (uint64_t)c << (8 * (j - 8));
                else             d2 |= (uint64_t)c << (8 * (j - 16));
            }
        } else {
            for (int j = len - 1; j >= 0; j--) {
                uint32_t r = u192_div_small(&x, (uint32_t)csLen);
                uint8_t c = (uint8_t)cs[r];
                if (j < 8)       d0 |= (uint64_t)c << (8 * j);
                else if (j < 16) d1 |= (uint64_t)c << (8 * (j - 8));
                else             d2 |= (uint64_t)c << (8 * (j - 16));
            }
        }
        }
        if (verify_packed(cv0, iters, is256, macdata, mdLen, expected,
                          d0, d1, d2, len)) {
            if (atomicExch(found, 1) == 0) {
                found_idx[0] = g.v[0]; found_idx[1] = g.v[1];
                found_idx[2] = g.v[2];
            }
            return;
        }
    }
}

/* diccionario: cada candidato llega ya empaquetado por el host; lineidx[t]
 * es el desplazamiento de LINEA (cuenta las >MAXPW omitidas) para que el
 * indice global coincida con el del diccionario en CPU */
extern "C" __global__ void __launch_bounds__(THREADS) bf_wl_kernel(
    const uint32_t* cv0, uint32_t iters, int is256,
    const uint8_t* macdata, uint32_t mdLen, const uint32_t* expected,
    const uint64_t* words, const uint8_t* lens, const uint64_t* lineidx,
    unsigned long long batch, int* found, uint64_t* found_idx)
{
    unsigned long long stride = (unsigned long long)gridDim.x * blockDim.x;
    for (unsigned long long t = (unsigned long long)blockIdx.x * blockDim.x
                                + threadIdx.x; t < batch; t += stride) {
        if (*found) return;
        if (verify_packed(cv0, iters, is256, macdata, mdLen, expected,
                          words[3 * t], words[3 * t + 1], words[3 * t + 2],
                          (int)lens[t])) {
            if (atomicExch(found, 1) == 0) found_idx[0] = t;
            return;
        }
    }
}

/* ---------- host: DER minimo + lanzamientos ---------- */

static int der_tlv(const uint8_t* b, size_t n, size_t* pos, uint8_t* tag,
                   size_t* len) {
    if (*pos + 2 > n) return 0;
    *tag = b[*pos];
    size_t p = *pos + 1;
    size_t l = b[p++];
    if (l & 0x80) {
        int nb = (int)(l & 0x7f);
        if (nb == 0 || nb > 4 || p + (size_t)nb > n) return 0;
        l = 0;
        for (int i = 0; i < nb; i++) l = (l << 8) | b[p++];
    }
    if (p + l > n) return 0;
    *len = l;
    *pos = p;
    return 1;
}

/* OID SHA-1 1.3.14.3.2.26 y SHA-256 2.16.840.1.101.3.4.2.1 */
static const uint8_t OID_SHA1[] = {0x2b,0x0e,0x03,0x02,0x1a};
static const uint8_t OID_SHA256[] = {0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01};

struct P12Info {
    const uint8_t* macdata; size_t mdLen;
    const uint8_t* mac; size_t macLen;
    const uint8_t* salt; size_t saltLen;
    unsigned long long iters; int is256;
};

/* TLV con soporte BER de longitud indefinida (0x80), el que escriben los
 * exportadores por streaming (NSS/Firefox, openssl antiguo): el contenido
 * acaba en el EOC (00 00) que cierra el nivel. Para longitud definida se
 * comporta igual que der_tlv. */
static int der_tlv2(const uint8_t* b, size_t n, size_t* pos, uint8_t* tag,
                    size_t* clen, int* inf) {
    if (*pos + 2 > n) return 0;
    *tag = b[*pos];
    size_t p = *pos + 1;
    size_t l = b[p++];
    *inf = 0;
    if (l == 0x80) {
        int depth = 1;
        size_t q = p;
        while (q + 1 < n) {
            if (b[q] == 0 && b[q + 1] == 0) { if (--depth == 0) break; q += 2; continue; }
            size_t l2 = b[q + 1]; size_t r = q + 2;
            if (l2 == 0x80) { depth++; q = r; continue; }
            if (l2 & 0x80) {
                int nb = (int)(l2 & 0x7f);
                if (nb == 0 || nb > 4 || r + (size_t)nb > n) return 0;
                l2 = 0;
                for (int i = 0; i < nb; i++) l2 = (l2 << 8) | b[r++];
            }
            if (r + l2 > n) return 0;
            q = r + l2;
        }
        if (depth != 0) return 0;
        *clen = q - p;
        *pos = p;
        *inf = 1;
        return 1;
    }
    if (l & 0x80) {
        int nb = (int)(l & 0x7f);
        if (nb == 0 || nb > 4 || p + (size_t)nb > n) return 0;
        l = 0;
        for (int i = 0; i < nb; i++) l = (l << 8) | b[p++];
    }
    if (p + l > n) return 0;
    *clen = l;
    *pos = p;
    return 1;
}

/* OCTET STRING construido BER (longitud indefinida troceada): los octetos de
 * contenido son la concatenación de los hijos 0x04 primitivos. Se copian a un
 * buffer contiguo (una sola vez por ejecución, no por candidato). */
static uint8_t* ber_join_chunks(const uint8_t* der, size_t cstart, size_t clen,
                                size_t* out_len) {
    size_t q = cstart, end = cstart + clen, total = 0;
    int nch = 0;
    while (q + 1 < end) {
        if (der[q] == 0 && der[q + 1] == 0) break;
        uint8_t tg; size_t l;
        if (!der_tlv(der, end, &q, &tg, &l) || tg != 0x04) return NULL;
        total += l; nch++;
        q += l;
    }
    if (nch == 0 || total == 0 || total > 64u * 1024u * 1024u) return NULL;
    uint8_t* buf = (uint8_t*)malloc(total);
    if (!buf) return NULL;
    size_t off = 0;
    q = cstart;
    while (q + 1 < end) {
        if (der[q] == 0 && der[q + 1] == 0) break;
        uint8_t tg; size_t l;
        if (!der_tlv(der, end, &q, &tg, &l) || tg != 0x04) { free(buf); return NULL; }
        memcpy(buf + off, der + q, l);
        off += l;
        q += l;
    }
    *out_len = total;
    return buf;
}

/* Reconocemos el contenedor que escribe openssl:
 * MacData ::= SEQUENCE { AlgorithmIdentifier, mac, macSalt, [iterations] } */
static int parse_p12(uint8_t* der, size_t fsz, struct P12Info* o) {
    size_t pos = 0, len; uint8_t tag; int inf;
    if (!der_tlv2(der, fsz, &pos, &tag, &len, &inf) || tag != 0x30) return 0;
    size_t end = pos + len, p = pos;
    { uint8_t tg; size_t l;
      if (!der_tlv(der, end, &p, &tg, &l) || tg != 0x02) return 0;
      p += l; }
    /* authSafe ContentInfo */
    { uint8_t tg; size_t l;
      if (!der_tlv2(der, end, &p, &tg, &l, &inf) || tg != 0x30) return 0;
      size_t q = p, l1; uint8_t t1g;
      if (!der_tlv(der, p + l, &q, &t1g, &l1) || t1g != 0x06) return 0;
      q += l1;
      if (!der_tlv2(der, p + l, &q, &t1g, &l1, &inf) || t1g != 0xa0) return 0;
      size_t p2 = q;
      /* 0x04 = OCTET STRING primitivo; 0x24 = construido (BER de los
       * exportadores por streaming: trozos 0x04 hijos hasta el EOC) */
      if (!der_tlv2(der, q + l1, &p2, &t1g, &l1, &inf) || (t1g != 0x04 && t1g != 0x24)) return 0;
      if (t1g == 0x24 || inf) {
          uint8_t* buf = ber_join_chunks(der, p2, l1, &l1);
          if (!buf) return 0;
          o->macdata = buf; o->mdLen = l1;
      } else { o->macdata = der + p2; o->mdLen = l1; }
      p += l;
      /* tras un elemento BER de longitud indefinida queda su EOC (00 00):
       * hay que saltarlo para que macData empiece donde debe */
      if (p + 1 < end && der[p] == 0 && der[p + 1] == 0) p += 2; }
    /* macData: openssl lo escribe como SEQUENCE pelado (0x30); RFC 7292
     * dice [0] EXPLICIT (0xa0). Aceptamos ambos. */
    { uint8_t tg; size_t l;
      if (!der_tlv(der, end, &p, &tg, &l)) return 0;
      size_t q = p; uint8_t tg1; size_t l1;
      if (tg == 0xa0) { /* [0] EXPLICIT: desenvolver */
        if (!der_tlv(der, p + l, &q, &tg1, &l1) || tg1 != 0x30) return 0;
      } else if (tg == 0x30) { l1 = l; }
      else return 0;
      size_t mend = q + l1;
      uint8_t tg2; size_t l2;
      if (!der_tlv(der, mend, &q, &tg2, &l2)) return 0;
      if (tg2 == 0x30) {
        /* openssl 3.4+: SEQUENCE { AlgorithmIdentifier, mac } */
        size_t r = q; uint8_t tg3; size_t l3;
        if (!der_tlv(der, q + l2, &r, &tg3, &l3) || tg3 != 0x30) return 0;
        size_t aq = r; uint8_t atg; size_t alen;
        if (!der_tlv(der, r + l3, &aq, &atg, &alen) || atg != 0x06) return 0;
        if (alen == sizeof(OID_SHA256) && !memcmp(der + aq, OID_SHA256, alen)) o->is256 = 1;
        else if (alen == sizeof(OID_SHA1) && !memcmp(der + aq, OID_SHA1, alen)) o->is256 = 0;
        else return 0;  /* PBMAC1 u otro digest: ruta CPU */
        r += l3;
        if (!der_tlv(der, q + l2, &r, &tg3, &l3) || tg3 != 0x04) return 0;
        o->mac = der + r; o->macLen = l3;
        q += l2;
      } else if (tg2 == 0x04) {
        /* RFC 7292 clásico: mac pelado, SHA-1 implícito (Windows, openssl 1.x) */
        o->mac = der + q; o->macLen = l2; o->is256 = 0;
        q += l2;
      } else return 0;
      if (!der_tlv(der, mend, &q, &tg2, &l2) || tg2 != 0x04) return 0;
      o->salt = der + q; o->saltLen = l2; q += l2;
      o->iters = 1;
      size_t save = q; uint8_t itg; size_t ilen2;
      if (der_tlv(der, mend, &q, &itg, &ilen2) && itg == 0x02 && ilen2 >= 1 && ilen2 <= 8) {
          o->iters = 0;
          for (size_t z = 0; z < ilen2; z++) o->iters = (o->iters << 8) | der[q + z];
      } else q = save; }
    if (o->mdLen == 0) return 0;
    if ((o->is256 && o->macLen != 32) || (!o->is256 && o->macLen != 20)) return 0;
    if (o->saltLen == 0 || o->saltLen > MAXSALT) return 0;
    if (o->iters == 0) o->iters = 1;
    if (o->iters > 100000000ull) return 0;
    return 1;
}

/* diccionario en GPU: lee lineas (ruta o «-» = stdin), salta --desde,
 * verifica lotes de BATCH con bf_wl_kernel. El indice reportado es el
 * numero de linea (1-based, contando las >MAXPW omitidas), comparable con
 * la ruta CPU. --max cota el indice global igual que en los otros modos. */
static int run_wl(const char* wlpath, const uint32_t* cv0h,
                  unsigned long long iters, int is256,
                  const uint8_t* macdata, size_t mdLen,
                  const uint32_t* exph, u192 desde, u192 maxn) {
    if (desde.v[1] | desde.v[2]) {
        fprintf(stderr, "[-] --desde demasiado grande para un diccionario\n");
        return 2;
    }
    FILE* in = strcmp(wlpath, "-") ? fopen(wlpath, "rb") : stdin;
    if (!in) { fprintf(stderr, "[-] no se puede leer %s\n", wlpath); return 2; }
    unsigned long long desde0 = desde.v[0], saltadas = 0;
    char* line = NULL; size_t cap = 0;
    while (saltadas < desde0) {
        ssize_t n = getline(&line, &cap, in);
        if (n < 0) {
            fprintf(stderr, "[!] Rango vacio: --desde %llu >= lineas del diccionario\n",
                    desde0);
            free(line);
            return 1;
        }
        saltadas++;
    }
    uint32_t *d_cv0, *d_exp; uint8_t* d_macdata;
    uint64_t* d_words; uint8_t* d_lens; uint64_t* d_idx;
    int* d_found; uint64_t* d_lineidx;
    int herr = 0;
    herr |= (int)hipMalloc((void**)&d_cv0, 32);
    herr |= (int)hipMalloc((void**)&d_exp, 32);
    herr |= (int)hipMalloc((void**)&d_macdata, mdLen);
    herr |= (int)hipMalloc((void**)&d_words, sizeof(uint64_t) * 3 * BATCH);
    herr |= (int)hipMalloc((void**)&d_lens, BATCH);
    herr |= (int)hipMalloc((void**)&d_lineidx, sizeof(uint64_t) * BATCH);
    herr |= (int)hipMalloc((void**)&d_found, sizeof(int));
    herr |= (int)hipMalloc((void**)&d_idx, sizeof(uint64_t));
    if (herr != 0) {
        fprintf(stderr, "[-] GPU no disponible (err=%d); usa la fuerza bruta de CPU\n", herr);
        return 2;
    }
    (void)hipMemcpy(d_cv0, cv0h, 32, hipMemcpyHostToDevice);
    (void)hipMemcpy(d_exp, exph, 32, hipMemcpyHostToDevice);
    (void)hipMemcpy(d_macdata, macdata, mdLen, hipMemcpyHostToDevice);
    uint64_t* h_words = (uint64_t*)malloc(sizeof(uint64_t) * 3 * BATCH);
    uint8_t* h_lens = (uint8_t*)malloc(BATCH);
    uint64_t* h_idx = (uint64_t*)malloc(sizeof(uint64_t) * BATCH);
    if (!h_words || !h_lens || !h_idx) { fprintf(stderr, "[-] sin memoria\n"); return 2; }

    const char* resume_file = getenv("CERT_RESUME_FILE");
    char* last_word = NULL;
    unsigned long long lineas = 0, probados = 0, largas = 0;
    double prog_sec = 3.0;
    { const char* ps = getenv("AUDITOR_GPU_PROGRESO_SEC");
      if (ps && *ps) { double v = atof(ps); if (v >= 0.5) prog_sec = v; } }
    struct timespec t0, tv;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    tv = t0;
    signal(SIGINT, on_senal);
    signal(SIGTERM, on_senal);
    fprintf(stderr, "[i] Diccionario %s en GPU (%s, %llu iteraciones) — desde la linea %llu\n",
            strcmp(wlpath, "-") ? wlpath : "(stdin)", is256 ? "SHA-256" : "SHA-1",
            iters, desde0);
    for (;;) {
        unsigned long long count = 0;
        int eof = 0;
        for (; count < BATCH; ) {
            ssize_t n = getline(&line, &cap, in);
            if (n < 0) { eof = 1; break; }
            while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
            if (!maxn.v[1] && !maxn.v[2] && maxn.v[0] && desde0 + lineas + 1 > maxn.v[0]) {
                /* tope: esta linea (indice global desde0+lineas) y las
                 * siguientes quedan fuera */
                eof = 1;
                break;
            }
            lineas++;
            free(last_word);
            last_word = strdup(line);   /* punto de reanudacion exacto */
            if ((size_t)n > MAXPW) { largas++; continue; }
            uint64_t d0 = 0, d1 = 0, d2 = 0;
            for (ssize_t j = 0; j < n; j++) {
                uint64_t b = (uint8_t)line[j];
                if (j < 8) d0 |= b << (8 * j);
                else if (j < 16) d1 |= b << (8 * (j - 8));
                else d2 |= b << (8 * (j - 16));
            }
            h_words[3 * count] = d0; h_words[3 * count + 1] = d1;
            h_words[3 * count + 2] = d2;
            h_lens[count] = (uint8_t)n;
            h_idx[count] = lineas - 1;   /* desplazamiento desde --desde */
            count++;
        }
        if (count) {
            (void)hipMemcpy(d_words, h_words, sizeof(uint64_t) * 3 * count,
                            hipMemcpyHostToDevice);
            (void)hipMemcpy(d_lens, h_lens, count, hipMemcpyHostToDevice);
            (void)hipMemcpy(d_lineidx, h_idx, sizeof(uint64_t) * count,
                            hipMemcpyHostToDevice);
            (void)hipMemset(d_found, 0, sizeof(int));
            bf_wl_kernel<<<BLOCKS, THREADS>>>(d_cv0, (uint32_t)iters, is256,
                                              d_macdata, (uint32_t)mdLen, d_exp,
                                              d_words, d_lens, d_lineidx,
                                              count, d_found, d_idx);
            hipError_t err = hipDeviceSynchronize();
            if (err != hipSuccess) {
                fprintf(stderr, "[-] fallo en GPU (%s); usa el diccionario en CPU\n",
                        hipGetErrorString(err));
                return 2;
            }
            int found = 0;
            (void)hipMemcpy(&found, d_found, sizeof(int), hipMemcpyDeviceToHost);
            if (found) {
                uint64_t tt = 0;
                (void)hipMemcpy(&tt, d_idx, sizeof(uint64_t), hipMemcpyDeviceToHost);
                if (tt >= count) tt = count - 1;
                uint64_t d0 = h_words[3 * tt], d1 = h_words[3 * tt + 1],
                         d2 = h_words[3 * tt + 2];
                int len = h_lens[tt];
                char pw[MAXPW + 2];
                for (int j = 0; j < len; j++)
                    pw[j] = (char)(j < 8 ? (d0 >> (8 * j))
                                  : j < 16 ? (d1 >> (8 * (j - 8)))
                                           : (d2 >> (8 * (j - 16))));
                pw[len] = 0;
                const char* mostrar = getenv("AUDITOR_MOSTRAR_SECRETOS");
                fprintf(stderr, "[+] Contraseña hallada al candidato %llu",
                        desde0 + h_idx[tt] + 1);
                if (mostrar && strcmp(mostrar, "1") == 0) fprintf(stderr, ": %s", pw);
                fputc('\n', stderr);
                printf("%s\n", pw);
                return 0;
            }
            probados += count;
        }
        struct timespec tn;
        clock_gettime(CLOCK_MONOTONIC, &tn);
        if (difftime(tn.tv_sec, tv.tv_sec) >= prog_sec) {
            tv = tn;
            double el = difftime(tn.tv_sec, t0.tv_sec);
            fprintf(stderr, "  %llu candidatos probados durante %02d:%02d:%02d…\n",
                    probados, (int)(el / 3600), ((int)el / 60) % 60, (int)el % 60);
        }
        if (g_senal) {
            if (resume_file && last_word) {
                FILE* rf = fopen(resume_file, "w");
                if (rf) { fprintf(rf, "%s\n", last_word); fclose(rf); }
            }
            fprintf(stderr, "[!] Búsqueda interrumpida; punto de reanudación guardado\n");
            return 130;
        }
        if (eof) break;
    }
    if (resume_file && last_word) {
        FILE* rf = fopen(resume_file, "w");
        if (rf) { fprintf(rf, "%s\n", last_word); fclose(rf); }
    }
    fprintf(stderr, "[!] Ninguna de las %llu contraseñas probadas coincide\n", probados);
    if (largas)
        fprintf(stderr, "[!] %llu lineas de mas de %d caracteres omitidas "
                        "(la GPU las no soporta; para claves largas usa el motor CPU)\n",
                largas, MAXPW);
    free(line); free(last_word);
    return 1;
}

int main(int argc, char** argv) {
    const char* ruta = NULL; const char* cs = NULL;
    const char* wl = NULL;
    int longitud = 0, comprobar = 0, dni_fmt = 0;
    u192 maxn, desde;
    maxn.v[0] = maxn.v[1] = maxn.v[2] = 0;
    desde = maxn;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--ruta") && i + 1 < argc) ruta = argv[++i];
        else if (!strcmp(argv[i], "--cs") && i + 1 < argc) cs = argv[++i];
        else if (!strcmp(argv[i], "--longitud") && i + 1 < argc) longitud = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--max") && i + 1 < argc) {
            if (parse_u192(argv[++i], &maxn)) {
                fprintf(stderr, "[-] --max no es un decimal valido\n"); return 2; }
        }
        else if (!strcmp(argv[i], "--desde") && i + 1 < argc) {
            if (parse_u192(argv[++i], &desde)) {
                fprintf(stderr, "[-] --desde no es un decimal valido\n"); return 2; }
        }
        else if (!strcmp(argv[i], "--dni") && i + 1 < argc) {
            const char* d = argv[++i];
            if (!strcmp(d, "mayus")) dni_fmt = 1;
            else if (!strcmp(d, "min")) dni_fmt = 2;
            else if (!strcmp(d, "guion-mayus")) dni_fmt = 3;
            else if (!strcmp(d, "guion-min")) dni_fmt = 4;
            else { fprintf(stderr, "[-] --dni: mayus|min|guion-mayus|guion-min\n"); return 2; }
        }
        else if (!strcmp(argv[i], "--wl") && i + 1 < argc) wl = argv[++i];
        else if (!strcmp(argv[i], "--comprobar")) comprobar = 1;
        else { fprintf(stderr, "uso: pkcs12_bf --ruta F [--cs CHARS --longitud N | --dni mayus|min|guion-mayus|guion-min | --wl FICHERO|-] [--max M] [--desde I] | --comprobar\n"); return 2; }
    }
    if (dni_fmt && !comprobar) { cs = "0123456789"; longitud = 8; }
    if (!ruta || (!comprobar && !wl && (longitud < 1 || longitud > MAXPW))) {
        fprintf(stderr, "[-] faltan argumentos o longitud fuera de 1-%d\n", MAXPW);
        return 2;
    }
    int csLen = (comprobar || wl) ? 0 : (int)strlen(cs);
    if (!comprobar && !wl && (cs == NULL || csLen < 2 || csLen > 255)) {
        fprintf(stderr, "[-] juego invalido\n"); return 2;
    }

    FILE* f = fopen(ruta, "rb");
    if (!f) { fprintf(stderr, "[-] no se puede leer %s\n", ruta); return 2; }
    fseek(f, 0, SEEK_END); long fsz = ftell(f); fseek(f, 0, SEEK_SET);
    if (fsz < 32 || fsz > 64 * 1024 * 1024) { fclose(f); fprintf(stderr, "[-] tamano de fichero inesperado\n"); return 2; }
    uint8_t* der = (uint8_t*)malloc((size_t)fsz);
    if (fread(der, 1, (size_t)fsz, f) != (size_t)fsz) { fclose(f); free(der); fprintf(stderr, "[-] lectura truncada\n"); return 2; }
    fclose(f);

    struct P12Info o; memset(&o, 0, sizeof(o)); o.is256 = -1;
    if (!parse_p12(der, (size_t)fsz, &o)) {
        fprintf(stderr, "[-] PKCS#12 no compatible con la ruta GPU (PBMAC1, sin MAC u otro digest); usa la fuerza bruta de CPU\n");
        free(der);
        return 2;
    }
    if (comprobar) {
        fprintf(stderr, "[i] compatible con GPU (%s, %llu iteraciones)\n",
                o.is256 ? "SHA-256" : "SHA-1", o.iters);
        free(der);
        return 0;
    }
    const uint8_t* macdata = o.macdata; size_t mdLen = o.mdLen;
    const uint8_t* mac = o.mac; const uint8_t* salt = o.salt;
    size_t saltLen = o.saltLen; unsigned long long iters = o.iters;
    int is256 = o.is256;

    /* cv0 = estado del hash tras D||S' (constante por fichero); expected
     * como palabras big-endian. */
    uint32_t cv0h[8], exph[8];
    {
        const uint32_t* iv = is256 ? IV256 : IV1;
        uint8_t D[64], S[64];
        memset(D, 3, 64);
        for (int j = 0; j < 64; j++) S[j] = salt[j % saltLen];
        for (int j = 0; j < 8; j++) cv0h[j] = iv[j];
        if (is256) { sha256_compress(cv0h, D); sha256_compress(cv0h, S); }
        else       { sha1_compress(cv0h, D);   sha1_compress(cv0h, S); }
        int uw = is256 ? 8 : 5;
        for (int j = 0; j < 8; j++) exph[j] = 0;
        for (int j = 0; j < uw; j++) exph[j] = be32(mac + 4 * j);
    }

    if (wl) {
        return run_wl(wl, cv0h, iters, is256, macdata, mdLen, exph, desde, maxn);
    }

    /* espacio de busqueda por longitud, en u192: el peor caso del kit
     * (94 simbolos, longitud 24, ~1.7e47) cabe de sobra en 192 bits. */
    u192 cnt[MAXPW];
    u192 total; total.v[0] = total.v[1] = total.v[2] = 0;
    u192 acc = total; acc.v[0] = 1;
    if (dni_fmt) {
        total.v[0] = 100000000ull;
        cnt[0] = total;
        goto espacio_listo;
    }
    for (int l = 1; l <= longitud; l++) {
        if (u192_mul_small_ovf(&acc, (uint32_t)csLen)) {
            /* inalcanzable con MAXPW=24; guarda por si sube */
            int lmax = 0;
            u192 tt = total, aa;
            aa.v[0] = 1; aa.v[1] = aa.v[2] = 0;
            u192 ones; ones.v[0] = ones.v[1] = ones.v[2] = ~0ull;
            for (int k = 1; k <= MAXPW; k++) {
                u192 nx = aa;
                if (u192_mul_small_ovf(&nx, (uint32_t)csLen)) break;
                u192 inv = u192_sub(ones, tt);
                if (u192_lt(inv, nx)) break;
                tt = u192_add(tt, nx); aa = nx; lmax = k;
            }
            fprintf(stderr, "[-] espacio de busqueda desborda 192 bits; "
                            "reduce la longitud (maximo %d para este juego)\n", lmax);
            return 2;
        }
        cnt[l - 1] = acc;
        total = u192_add(total, acc);
    }
espacio_listo:
    if (!u192_is_zero(maxn) && u192_lt(maxn, total)) total = maxn;
    if (!u192_lt(desde, total)) {
        char b1[64], b2[64];
        u192_dec(desde, b1); u192_dec(total, b2);
        fprintf(stderr, "[!] Rango vacio: --desde %s >= total %s\n", b1, b2);
        return 1;
    }
    {
        char b1[64];
        u192_dec(desde, b1);
        fprintf(stderr, "[i] Espacio de busqueda: %.3g candidatos (GPU, %s, %s%u iteraciones)%s\n",
                u192_to_double(u192_sub(total, desde)), is256 ? "SHA-256" : "SHA-1",
                dni_fmt ? "DNI, " : "",
                (unsigned)iters,
                !u192_is_zero(desde) ? " — rango por indice" : "");
        (void)b1;
    }

    uint32_t *d_cv0, *d_exp; uint8_t* d_macdata; char* d_cs;
    uint64_t* d_cnt; int* d_found; uint64_t* d_idx;
    hipError_t err;
    int herr = 0;
    herr |= (int)hipMalloc((void**)&d_cv0, 32);
    herr |= (int)hipMalloc((void**)&d_exp, 32);
    herr |= (int)hipMalloc((void**)&d_macdata, mdLen);
    herr |= (int)hipMalloc((void**)&d_cs, (size_t)csLen);
    herr |= (int)hipMalloc((void**)&d_cnt, sizeof(uint64_t) * 3 * (size_t)longitud);
    herr |= (int)hipMalloc((void**)&d_found, sizeof(int));
    herr |= (int)hipMalloc((void**)&d_idx, sizeof(uint64_t) * 3);
    if (herr != 0) {
        fprintf(stderr, "[-] GPU no disponible (err=%d); usa la fuerza bruta de CPU\n",
                herr);
        return 2;
    }
    uint64_t hcnt[3 * MAXPW];
    for (int l = 0; l < longitud; l++) {
        hcnt[3 * l] = cnt[l].v[0]; hcnt[3 * l + 1] = cnt[l].v[1];
        hcnt[3 * l + 2] = cnt[l].v[2];
    }
    (void)hipMemcpy(d_cv0, cv0h, 32, hipMemcpyHostToDevice);
    (void)hipMemcpy(d_exp, exph, 32, hipMemcpyHostToDevice);
    (void)hipMemcpy(d_macdata, macdata, mdLen, hipMemcpyHostToDevice);
    (void)hipMemcpy(d_cs, cs, (size_t)csLen, hipMemcpyHostToDevice);
    (void)hipMemcpy(d_cnt, hcnt, sizeof(uint64_t) * 3 * (size_t)longitud,
              hipMemcpyHostToDevice);

    u192 done = desde, visto = desde;
    u192 bmax; bmax.v[0] = BATCH; bmax.v[1] = bmax.v[2] = 0;
    double prog_sec = 3.0;
    { const char* ps = getenv("AUDITOR_GPU_PROGRESO_SEC");
      if (ps && *ps) { double v = atof(ps); if (v >= 0.5) prog_sec = v; } }
    struct timespec t0, tv;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    tv = t0;
    signal(SIGINT, on_senal);
    signal(SIGTERM, on_senal);
    /* deja el ultimo candidato probado para --ultima-palabra (si el auditor
     * pide CERT_RESUME_FILE) */
    const char* resume_file = getenv("CERT_RESUME_FILE");
    #define ESCRIBE_RESUME() do {                                        \
        if (resume_file && u192_lt(desde, done)) {                       \
            u192 last = u192_sub_u64(done, 1);                           \
            char cand[64];                                               \
            if (dni_fmt) {                                               \
                unsigned long long n = last.v[0];                        \
                char L = DNILET[n % 23];                                 \
                if (dni_fmt == 2 || dni_fmt == 4) L = (char)(L + 32);    \
                if (dni_fmt >= 3) snprintf(cand, sizeof cand, "%08llu-%c", n, L); \
                else snprintf(cand, sizeof cand, "%08llu%c", n, L);      \
            } else {                                                     \
                u192 x = last;                                           \
                int l = 0;                                               \
                while (l < longitud && !u192_lt(x, cnt[l])) { x = u192_sub(x, cnt[l]); l++; } \
                int len = l + 1;                                         \
                for (int j = len - 1; j >= 0; j--)                       \
                    cand[j] = cs[u192_div_small(&x, (uint32_t)csLen)];   \
                cand[len] = 0;                                           \
            }                                                            \
            FILE* rf = fopen(resume_file, "w");                          \
            if (rf) { fprintf(rf, "%s\n", cand); fclose(rf); }           \
        }                                                                \
    } while (0)
    while (u192_lt(done, total)) {
        u192 rest = u192_sub(total, done);
        unsigned long long batch = u192_lt(rest, bmax) ? rest.v[0] : BATCH;
        (void)hipMemset(d_found, 0, sizeof(int));
        bf_kernel<<<BLOCKS, THREADS>>>(d_cv0, (uint32_t)iters, is256,
                                       d_macdata, (uint32_t)mdLen, d_exp,
                                       d_cs, csLen, d_cnt, longitud, dni_fmt,
                                       done.v[0], done.v[1], done.v[2], batch,
                                       d_found, d_idx);
        err = hipDeviceSynchronize();
        if (err != hipSuccess) {
            fprintf(stderr, "[-] fallo en GPU (%s); usa la fuerza bruta de CPU\n",
                    hipGetErrorString(err));
            return 2;
        }
        int found = 0;
        (void)hipMemcpy(&found, d_found, sizeof(int), hipMemcpyDeviceToHost);
        if (found) {
            uint64_t idx3[3] = {0, 0, 0};
            (void)hipMemcpy(idx3, d_idx, sizeof(uint64_t) * 3, hipMemcpyDeviceToHost);
            u192 idx; idx.v[0] = idx3[0]; idx.v[1] = idx3[1]; idx.v[2] = idx3[2];
            char pw[MAXPW + 2];
            if (dni_fmt) {
                unsigned long long n = idx.v[0];
                char L = DNILET[n % 23];
                if (dni_fmt == 2 || dni_fmt == 4) L = (char)(L + 32);
                if (dni_fmt >= 3) snprintf(pw, sizeof pw, "%08llu-%c", n, L);
                else snprintf(pw, sizeof pw, "%08llu%c", n, L);
            } else {
            u192 x = idx;
            int l = 0;
            while (l < longitud && !u192_lt(x, cnt[l])) { x = u192_sub(x, cnt[l]); l++; }
            int len = l + 1;
            for (int j = len - 1; j >= 0; j--)
                pw[j] = cs[u192_div_small(&x, (uint32_t)csLen)];
            pw[len] = 0;
            }
            char b1[64];
            u192_dec(u192_add_u64(idx, 1), b1);
            const char* mostrar = getenv("AUDITOR_MOSTRAR_SECRETOS");
            fprintf(stderr, "[+] Contraseña hallada al candidato %s", b1);
            if (mostrar && strcmp(mostrar, "1") == 0) fprintf(stderr, ": %s", pw);
            fputc('\n', stderr);
            printf("%s\n", pw);
            return 0;
        }
        done = u192_add_u64(done, batch);
        struct timespec tn;
        clock_gettime(CLOCK_MONOTONIC, &tn);
        if (difftime(tn.tv_sec, tv.tv_sec) >= prog_sec) {
            tv = tn;
            char b1[64];
            u192_dec(done, b1);
            double el = difftime(tn.tv_sec, t0.tv_sec);
            fprintf(stderr, "  %s candidatos probados durante %02d:%02d:%02d…\n",
                    b1, (int)(el / 3600), ((int)el / 60) % 60, (int)el % 60);
        }
        if (g_senal) {
            ESCRIBE_RESUME();
            fprintf(stderr, "[!] Búsqueda interrumpida; punto de reanudación guardado\n");
            return 130;
        }
    }
    ESCRIBE_RESUME();
    {
        char b1[64];
        u192_dec(u192_sub(done, desde), b1);
        fprintf(stderr, "[!] Ninguna de las %s contraseñas probadas coincide\n", b1);
    }
    return 1;
}
