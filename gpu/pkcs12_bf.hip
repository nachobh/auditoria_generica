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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXPW 24
#define MAXSALT 64
#define THREADS 256
#define BLOCKS 512
#define BATCH 262144ULL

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

extern "C" __global__ void __launch_bounds__(THREADS) bf_kernel(
    const uint32_t* cv0, uint32_t iters, int is256,
    const uint8_t* macdata, uint32_t mdLen, const uint32_t* expected,
    const char* cs, int csLen, const unsigned long long* cnt, int maxLen,
    unsigned long long start, unsigned long long end,
    int* found, unsigned long long* found_idx)
{
    unsigned long long stride = (unsigned long long)gridDim.x * blockDim.x;
    unsigned long long i = start + (unsigned long long)blockIdx.x * blockDim.x
                                 + threadIdx.x;
    for (; i < end; i += stride) {
        if (*found) return;
        /* idx -> (longitud, digitos): mismo orden que itertools.product */
        unsigned long long x = i;
        int len = 0;
        while (len < maxLen && x >= cnt[len]) { x -= cnt[len]; len++; }
        if (len >= maxLen) return;
        len++;
        /* digitos empaquetados en 3 uint64 (hasta 24 chars), caracter j */
        uint64_t d0 = 0, d1 = 0, d2 = 0;
        for (int j = len - 1; j >= 0; j--) {
            uint8_t c = (uint8_t)cs[x % (unsigned)csLen];
            x /= (unsigned)csLen;
            if (j < 8)       d0 |= (uint64_t)c << (8 * j);
            else if (j < 16) d1 |= (uint64_t)c << (8 * (j - 8));
            else             d2 |= (uint64_t)c << (8 * (j - 16));
        }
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
        if (hmac_mac(A, macdata, mdLen, is256, expected)) {
            if (atomicExch(found, 1) == 0) *found_idx = i;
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

int main(int argc, char** argv) {
    const char* ruta = NULL; const char* cs = NULL;
    int longitud = 0, comprobar = 0;
    unsigned long long maxn = 0, desde = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--ruta") && i + 1 < argc) ruta = argv[++i];
        else if (!strcmp(argv[i], "--cs") && i + 1 < argc) cs = argv[++i];
        else if (!strcmp(argv[i], "--longitud") && i + 1 < argc) longitud = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--max") && i + 1 < argc) maxn = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--desde") && i + 1 < argc) desde = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--comprobar")) comprobar = 1;
        else { fprintf(stderr, "uso: pkcs12_bf --ruta F [--cs CHARS --longitud N [--max M] [--desde I] | --comprobar]\n"); return 2; }
    }
    if (!ruta || (!comprobar && (longitud < 1 || longitud > MAXPW))) {
        fprintf(stderr, "[-] faltan argumentos o longitud fuera de 1-%d\n", MAXPW);
        return 2;
    }
    int csLen = comprobar ? 0 : (int)strlen(cs);
    if (!comprobar && (cs == NULL || csLen < 2 || csLen > 255)) {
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

    /* espacio de busqueda por longitud; con --max dado, la saturacion de
     * cnt/total en ~0ull es inofensiva: ningun indice del rango la alcanza
     * y el bucle de decodificacion para antes. */
    unsigned long long cnt[MAXPW];
    unsigned long long total = 0;
    unsigned long long acc = 1;
    for (int l = 1; l <= longitud; l++) {
        if (acc > (~0ull / (unsigned long long)csLen)) {
            if (!maxn) {
                /* mayor longitud cuya suma csLen^1..csLen^L cabe en 64 bits */
                int lmax = 0;
                unsigned long long t = 0, a = 1;
                for (int k = 1; k <= MAXPW; k++) {
                    if (a > ~0ull / (unsigned long long)csLen) break;
                    a *= (unsigned long long)csLen;
                    if (t > ~0ull - a) break;
                    t += a; lmax = k;
                }
                fprintf(stderr, "[-] espacio de busqueda desborda 64 bits "
                                "(la GPU indexa candidatos en 64 bits); reduce "
                                "la longitud (maximo %d para este juego)\n", lmax);
                return 2;
            }
            acc = ~0ull;
        } else acc *= (unsigned long long)csLen;
        cnt[l - 1] = acc;
        if (total > ~0ull - acc) total = ~0ull;
        else total += acc;
    }
    if (maxn && maxn < total) total = maxn;
    if (desde >= total) {
        fprintf(stderr, "[!] Rango vacio: --desde %llu >= total %llu\n", desde, total);
        return 1;
    }
    fprintf(stderr, "[i] Espacio de busqueda: %.3g candidatos (GPU, %s, %u iteraciones)%s\n",
            (double)(total - desde), is256 ? "SHA-256" : "SHA-1", (unsigned)iters,
            desde ? " — rango por indice" : "");

    uint32_t *d_cv0, *d_exp; uint8_t* d_macdata; char* d_cs;
    unsigned long long* d_cnt; int* d_found; unsigned long long* d_idx;
    hipError_t err;
    int herr = 0;
    herr |= (int)hipMalloc((void**)&d_cv0, 32);
    herr |= (int)hipMalloc((void**)&d_exp, 32);
    herr |= (int)hipMalloc((void**)&d_macdata, mdLen);
    herr |= (int)hipMalloc((void**)&d_cs, (size_t)csLen);
    herr |= (int)hipMalloc((void**)&d_cnt, sizeof(unsigned long long) * (size_t)longitud);
    herr |= (int)hipMalloc((void**)&d_found, sizeof(int));
    herr |= (int)hipMalloc((void**)&d_idx, sizeof(unsigned long long));
    if (herr != 0) {
        fprintf(stderr, "[-] GPU no disponible (err=%d); usa la fuerza bruta de CPU\n",
                herr);
        return 2;
    }
    (void)hipMemcpy(d_cv0, cv0h, 32, hipMemcpyHostToDevice);
    (void)hipMemcpy(d_exp, exph, 32, hipMemcpyHostToDevice);
    (void)hipMemcpy(d_macdata, macdata, mdLen, hipMemcpyHostToDevice);
    (void)hipMemcpy(d_cs, cs, (size_t)csLen, hipMemcpyHostToDevice);
    (void)hipMemcpy(d_cnt, cnt, sizeof(unsigned long long) * (size_t)longitud,
              hipMemcpyHostToDevice);

    unsigned long long done = desde, visto = desde;
    while (done < total) {
        unsigned long long batch = total - done < BATCH ? total - done : BATCH;
        (void)hipMemset(d_found, 0, sizeof(int));
        bf_kernel<<<BLOCKS, THREADS>>>(d_cv0, (uint32_t)iters, is256,
                                       d_macdata, (uint32_t)mdLen, d_exp,
                                       d_cs, csLen, d_cnt, longitud, done,
                                       done + batch, d_found, d_idx);
        err = hipDeviceSynchronize();
        if (err != hipSuccess) {
            fprintf(stderr, "[-] fallo en GPU (%s); usa la fuerza bruta de CPU\n",
                    hipGetErrorString(err));
            return 2;
        }
        int found = 0;
        (void)hipMemcpy(&found, d_found, sizeof(int), hipMemcpyDeviceToHost);
        if (found) {
            unsigned long long idx = 0;
            (void)hipMemcpy(&idx, d_idx, sizeof(unsigned long long), hipMemcpyDeviceToHost);
            unsigned long long x = idx;
            int l = 0;
            while (l < longitud && x >= cnt[l]) { x -= cnt[l]; l++; }
            int len = l + 1;
            char pw[MAXPW + 1];
            for (int j = len - 1; j >= 0; j--) { pw[j] = cs[x % (unsigned)csLen]; x /= (unsigned)csLen; }
            pw[len] = 0;
            fprintf(stderr, "[+] Contraseña hallada al candidato %llu: %s\n",
                    idx + 1, pw);
            printf("%s\n", pw);
            return 0;
        }
        done += batch;
        if (done - visto >= 10000000ull) {
            visto = done;
            fprintf(stderr, "  %llu candidatos probados…\n", done);
        }
    }
    fprintf(stderr, "[!] Ninguna de las %llu contraseñas probadas coincide\n", done - desde);
    return 1;
}
