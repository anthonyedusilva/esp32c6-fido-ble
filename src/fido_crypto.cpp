#include "fido_crypto.h"
#include "cbor.h"
#include <Preferences.h>
#include <esp_random.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ecp.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/bignum.h>

static Preferences prefs;
static const int MAX_CREDENTIALS = 32;

static int esp_rng_callback(void* ctx, unsigned char* output, size_t len) {
    (void)ctx;
    esp_fill_random(output, len);
    return 0;
}

namespace FidoCrypto {

void init() {
    prefs.begin("fido2", false);
}

void sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    mbedtls_sha256(data, len, out, 0);
}

void randomBytes(uint8_t* out, size_t len) {
    esp_fill_random(out, len);
}

bool generateP256Keypair(uint8_t priv[32], uint8_t pubX[32], uint8_t pubY[32]) {
    mbedtls_ecp_keypair key;
    mbedtls_ecp_keypair_init(&key);

    int ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, &key, esp_rng_callback, nullptr);
    if (ret != 0) {
        mbedtls_ecp_keypair_free(&key);
        return false;
    }

    ret = mbedtls_mpi_write_binary(&key.MBEDTLS_PRIVATE(d), priv, 32);
    if (ret == 0) ret = mbedtls_mpi_write_binary(&key.MBEDTLS_PRIVATE(Q).MBEDTLS_PRIVATE(X), pubX, 32);
    if (ret == 0) ret = mbedtls_mpi_write_binary(&key.MBEDTLS_PRIVATE(Q).MBEDTLS_PRIVATE(Y), pubY, 32);

    mbedtls_ecp_keypair_free(&key);
    return ret == 0;
}

bool getPublicFromPrivate(const uint8_t priv[32], uint8_t pubX[32], uint8_t pubY[32]) {
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);

    int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (ret == 0) ret = mbedtls_mpi_read_binary(&d, priv, 32);
    if (ret == 0) ret = mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, esp_rng_callback, nullptr);
    if (ret == 0) ret = mbedtls_mpi_write_binary(&Q.MBEDTLS_PRIVATE(X), pubX, 32);
    if (ret == 0) ret = mbedtls_mpi_write_binary(&Q.MBEDTLS_PRIVATE(Y), pubY, 32);

    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return ret == 0;
}

bool signP256(const uint8_t priv[32], const uint8_t hash[32], std::vector<uint8_t>& derSig) {
    mbedtls_ecdsa_context ctx;
    mbedtls_ecdsa_init(&ctx);

    int ret = mbedtls_ecp_group_load(&ctx.MBEDTLS_PRIVATE(grp), MBEDTLS_ECP_DP_SECP256R1);
    if (ret == 0) ret = mbedtls_mpi_read_binary(&ctx.MBEDTLS_PRIVATE(d), priv, 32);
    if (ret != 0) {
        mbedtls_ecdsa_free(&ctx);
        return false;
    }

    uint8_t sigBuf[MBEDTLS_ECDSA_MAX_LEN];
    size_t sigLen = 0;
    ret = mbedtls_ecdsa_write_signature(&ctx, MBEDTLS_MD_SHA256, hash, 32,
                                        sigBuf, sizeof(sigBuf), &sigLen,
                                        esp_rng_callback, nullptr);
    mbedtls_ecdsa_free(&ctx);

    if (ret != 0) return false;
    derSig.assign(sigBuf, sigBuf + sigLen);
    return true;
}

std::vector<uint8_t> encodeCoseKey(const uint8_t pubX[32], const uint8_t pubY[32]) {
    CborEncoder enc;
    enc.writeMapHeader(5);
    enc.writeInt(1);  enc.writeInt(2);   // kty: EC2
    enc.writeInt(3);  enc.writeInt(-7);  // alg: ES256
    enc.writeInt(-1); enc.writeInt(1);   // crv: P-256
    enc.writeInt(-2); enc.writeBytes(pubX, 32); // x
    enc.writeInt(-3); enc.writeBytes(pubY, 32); // y
    return enc.buf;
}

// Binary serialization for NVS slot
static std::vector<uint8_t> serializeCred(const FidoCredential& c) {
    std::vector<uint8_t> v;
    v.push_back(1); // version
    v.insert(v.end(), c.rpIdHash, c.rpIdHash + 32);
    v.insert(v.end(), c.credId, c.credId + 32);
    v.insert(v.end(), c.privKey, c.privKey + 32);
    v.push_back((c.signCount >> 24) & 0xFF);
    v.push_back((c.signCount >> 16) & 0xFF);
    v.push_back((c.signCount >> 8) & 0xFF);
    v.push_back(c.signCount & 0xFF);

    uint8_t uidLen = (uint8_t)min((size_t)64, c.userId.size());
    v.push_back(uidLen);
    v.insert(v.end(), c.userId.begin(), c.userId.begin() + uidLen);

    uint8_t unLen = (uint8_t)min((size_t)64, c.userName.size());
    v.push_back(unLen);
    v.insert(v.end(), c.userName.begin(), c.userName.begin() + unLen);

    uint8_t udLen = (uint8_t)min((size_t)64, c.userDisplayName.size());
    v.push_back(udLen);
    v.insert(v.end(), c.userDisplayName.begin(), c.userDisplayName.begin() + udLen);

    return v;
}

static bool deserializeCred(const uint8_t* d, size_t len, FidoCredential& c) {
    if (len < 1 + 32 + 32 + 32 + 4 + 3) return false;
    if (d[0] != 1) return false;
    size_t p = 1;
    memcpy(c.rpIdHash, d + p, 32); p += 32;
    memcpy(c.credId, d + p, 32); p += 32;
    memcpy(c.privKey, d + p, 32); p += 32;
    c.signCount = ((uint32_t)d[p] << 24) | ((uint32_t)d[p+1] << 16) |
                  ((uint32_t)d[p+2] << 8) | d[p+3];
    p += 4;

    uint8_t uidLen = d[p++];
    if (p + uidLen > len) return false;
    c.userId.assign(d + p, d + p + uidLen); p += uidLen;

    if (p >= len) return false;
    uint8_t unLen = d[p++];
    if (p + unLen > len) return false;
    c.userName.assign((const char*)(d + p), unLen); p += unLen;

    if (p >= len) return false;
    uint8_t udLen = d[p++];
    if (p + udLen > len) return false;
    c.userDisplayName.assign((const char*)(d + p), udLen); p += udLen;

    c.valid = true;
    return true;
}

bool loadCredentialAt(int slotIndex, FidoCredential& out) {
    out.valid = false;
    if (slotIndex < 0 || slotIndex >= MAX_CREDENTIALS) return false;
    char key[8];
    snprintf(key, sizeof(key), "c%d", slotIndex);
    size_t len = prefs.getBytesLength(key);
    if (len == 0) return false;
    std::vector<uint8_t> buf(len);
    prefs.getBytes(key, buf.data(), len);
    return deserializeCred(buf.data(), buf.size(), out);
}

bool saveCredential(const FidoCredential& cred) {
    int freeSlot = -1;
    // Check if same rpIdHash + userId already exists (overwrite per WebAuthn spec for RK)
    for (int i = 0; i < MAX_CREDENTIALS; ++i) {
        FidoCredential existing;
        if (loadCredentialAt(i, existing)) {
            if (memcmp(existing.rpIdHash, cred.rpIdHash, 32) == 0 &&
                existing.userId == cred.userId && !cred.userId.empty()) {
                freeSlot = i;
                break;
            }
        } else if (freeSlot == -1) {
            freeSlot = i;
        }
    }
    if (freeSlot == -1) {
        // Ring overwrite slot 0 if full
        freeSlot = 0;
    }
    char key[8];
    snprintf(key, sizeof(key), "c%d", freeSlot);
    auto data = serializeCred(cred);
    return prefs.putBytes(key, data.data(), data.size()) == data.size();
}

bool findCredentialById(const uint8_t* credId, size_t credIdLen, FidoCredential& out, int& slotIndex) {
    if (credIdLen != 32) return false;
    for (int i = 0; i < MAX_CREDENTIALS; ++i) {
        if (loadCredentialAt(i, out)) {
            if (memcmp(out.credId, credId, 32) == 0) {
                slotIndex = i;
                return true;
            }
        }
    }
    return false;
}

std::vector<int> findCredentialsByRpHash(const uint8_t rpIdHash[32]) {
    std::vector<int> res;
    for (int i = 0; i < MAX_CREDENTIALS; ++i) {
        FidoCredential c;
        if (loadCredentialAt(i, c)) {
            if (memcmp(c.rpIdHash, rpIdHash, 32) == 0) {
                res.push_back(i);
            }
        }
    }
    return res;
}

bool updateSignCount(int slotIndex, uint32_t newCount) {
    FidoCredential c;
    if (!loadCredentialAt(slotIndex, c)) return false;
    c.signCount = newCount;
    char key[8];
    snprintf(key, sizeof(key), "c%d", slotIndex);
    auto data = serializeCred(c);
    return prefs.putBytes(key, data.data(), data.size()) == data.size();
}

void resetAllCredentials() {
    prefs.clear();
}

} // namespace FidoCrypto
