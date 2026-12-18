#pragma once
#include <Arduino.h>
#include <vector>
#include <string>

struct FidoCredential {
    bool valid = false;
    uint8_t rpIdHash[32];
    uint8_t credId[32];
    uint8_t privKey[32];
    uint32_t signCount = 0;
    std::vector<uint8_t> userId;
    std::string userName;
    std::string userDisplayName;
};

namespace FidoCrypto {
    void init();
    void sha256(const uint8_t* data, size_t len, uint8_t out[32]);
    void randomBytes(uint8_t* out, size_t len);

    // Generate P-256 keypair: priv[32], pubX[32], pubY[32]
    bool generateP256Keypair(uint8_t priv[32], uint8_t pubX[32], uint8_t pubY[32]);

    // Derive public key (X, Y) from private key
    bool getPublicFromPrivate(const uint8_t priv[32], uint8_t pubX[32], uint8_t pubY[32]);

    // Sign 32-byte digest with P-256 private key, outputs ASN.1 DER signature
    bool signP256(const uint8_t priv[32], const uint8_t hash[32], std::vector<uint8_t>& derSig);

    // Encode COSE EC2 P-256 public key
    std::vector<uint8_t> encodeCoseKey(const uint8_t pubX[32], const uint8_t pubY[32]);

    // NVS Credential Storage
    bool saveCredential(const FidoCredential& cred);
    bool findCredentialById(const uint8_t* credId, size_t credIdLen, FidoCredential& out, int& slotIndex);
    std::vector<int> findCredentialsByRpHash(const uint8_t rpIdHash[32]);
    bool loadCredentialAt(int slotIndex, FidoCredential& out);
    bool updateSignCount(int slotIndex, uint32_t newCount);
    void resetAllCredentials();
}
