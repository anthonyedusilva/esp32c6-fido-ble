#include "ctap2.h"
#include "cbor.h"
#include "fido_crypto.h"
#include <cstring>

namespace Ctap2 {

static UserPresenceCb g_upCb = nullptr;

// Unique 16-byte AAGUID for ESP32-C6 Super Mini FIDO2 BLE
static const uint8_t AAGUID[16] = {
    0xEC, 0x60, 0xF1, 0xD0, 0x20, 0x26, 0x4E, 0x50,
    0x8A, 0x11, 0xC6, 0xE5, 0xF1, 0xD0, 0x00, 0x01
};

// CTAP Status Codes
static const uint8_t CTAP1_ERR_SUCCESS           = 0x00;
static const uint8_t CTAP1_ERR_INVALID_COMMAND   = 0x01;
static const uint8_t CTAP1_ERR_INVALID_PARAMETER = 0x02;
static const uint8_t CTAP1_ERR_INVALID_LENGTH    = 0x03;
static const uint8_t CTAP2_ERR_CREDENTIAL_EXCLUDED = 0x19;
static const uint8_t CTAP2_ERR_UNSUPPORTED_ALG   = 0x26;
static const uint8_t CTAP2_ERR_ACTION_TIMEOUT    = 0x27;
static const uint8_t CTAP2_ERR_OPERATION_DENIED  = 0x2D;
static const uint8_t CTAP2_ERR_NO_CREDENTIALS    = 0x2E;
static const uint8_t CTAP2_ERR_USER_ACTION_TIMEOUT = 0x2F;
static const uint8_t CTAP2_ERR_INVALID_CBOR      = 0x12;
static const uint8_t CTAP2_ERR_MISSING_PARAMETER = 0x14;

// State for GetNextAssertion
static std::vector<int> g_lastAssertionSlots;
static size_t g_nextAssertionIdx = 0;
static uint8_t g_lastClientDataHash[32];
static uint8_t g_lastRpIdHash[32];

void init(UserPresenceCb upCallback) {
    g_upCb = upCallback;
    FidoCrypto::init();
}

static std::vector<uint8_t> makeError(uint8_t code) {
    return std::vector<uint8_t>{ code };
}

static std::vector<uint8_t> handleGetInfo() {
    CborEncoder enc;
    enc.buf.push_back(CTAP1_ERR_SUCCESS);

    enc.writeMapHeader(4);

    // 0x01: versions
    enc.writeUInt(0x01);
    enc.writeArrayHeader(1);
    enc.writeText("FIDO_2_0");

    // 0x03: aaguid
    enc.writeUInt(0x03);
    enc.writeBytes(AAGUID, 16);

    // 0x04: options (canonical CBOR order: length then lexicographical)
    enc.writeUInt(0x04);
    enc.writeMapHeader(4);
    enc.writeText("rk");   enc.writeBool(true);
    enc.writeText("up");   enc.writeBool(true);
    enc.writeText("uv");   enc.writeBool(true);
    enc.writeText("plat"); enc.writeBool(false);

    // 0x05: maxMsgSize
    enc.writeUInt(0x05);
    enc.writeUInt(1024);

    return enc.buf;
}

static std::vector<uint8_t> handleMakeCredential(const uint8_t* data, size_t len) {
    CborDecoder dec(data, len);
    size_t mapLen = 0;
    if (!dec.readMapHeader(mapLen)) return makeError(CTAP2_ERR_INVALID_CBOR);

    std::vector<uint8_t> clientDataHash;
    std::string rpId;
    std::vector<uint8_t> userId;
    std::string userName;
    std::string userDisplayName;
    bool supportsEs256 = false;
    bool hasParams = false;
    std::vector<std::vector<uint8_t>> excludeIds;

    for (size_t i = 0; i < mapLen; ++i) {
        int64_t key = 0;
        if (!dec.readInt(key)) return makeError(CTAP2_ERR_INVALID_CBOR);

        switch (key) {
            case 0x01: // clientDataHash
                if (!dec.readBytes(clientDataHash) || clientDataHash.size() != 32)
                    return makeError(CTAP1_ERR_INVALID_PARAMETER);
                break;

            case 0x02: { // rp
                size_t rpMapLen = 0;
                if (!dec.readMapHeader(rpMapLen)) return makeError(CTAP2_ERR_INVALID_CBOR);
                for (size_t j = 0; j < rpMapLen; ++j) {
                    std::string k;
                    if (!dec.readText(k)) return makeError(CTAP2_ERR_INVALID_CBOR);
                    if (k == "id") {
                        if (!dec.readText(rpId)) return makeError(CTAP2_ERR_INVALID_CBOR);
                    } else {
                        if (!dec.skipItem()) return makeError(CTAP2_ERR_INVALID_CBOR);
                    }
                }
                break;
            }

            case 0x03: { // user
                size_t uMapLen = 0;
                if (!dec.readMapHeader(uMapLen)) return makeError(CTAP2_ERR_INVALID_CBOR);
                for (size_t j = 0; j < uMapLen; ++j) {
                    std::string k;
                    if (!dec.readText(k)) return makeError(CTAP2_ERR_INVALID_CBOR);
                    if (k == "id") {
                        if (!dec.readBytes(userId)) return makeError(CTAP2_ERR_INVALID_CBOR);
                    } else if (k == "name") {
                        if (!dec.readText(userName)) return makeError(CTAP2_ERR_INVALID_CBOR);
                    } else if (k == "displayName") {
                        if (!dec.readText(userDisplayName)) return makeError(CTAP2_ERR_INVALID_CBOR);
                    } else {
                        if (!dec.skipItem()) return makeError(CTAP2_ERR_INVALID_CBOR);
                    }
                }
                break;
            }

            case 0x04: { // pubKeyCredParams
                size_t arrLen = 0;
                if (!dec.readArrayHeader(arrLen)) return makeError(CTAP2_ERR_INVALID_CBOR);
                hasParams = true;
                for (size_t j = 0; j < arrLen; ++j) {
                    size_t pMapLen = 0;
                    if (!dec.readMapHeader(pMapLen)) return makeError(CTAP2_ERR_INVALID_CBOR);
                    std::string type;
                    int64_t alg = 0;
                    for (size_t k = 0; k < pMapLen; ++k) {
                        std::string pk;
                        if (!dec.readText(pk)) return makeError(CTAP2_ERR_INVALID_CBOR);
                        if (pk == "type") {
                            if (!dec.readText(type)) return makeError(CTAP2_ERR_INVALID_CBOR);
                        } else if (pk == "alg") {
                            if (!dec.readInt(alg)) return makeError(CTAP2_ERR_INVALID_CBOR);
                        } else {
                            if (!dec.skipItem()) return makeError(CTAP2_ERR_INVALID_CBOR);
                        }
                    }
                    if (type == "public-key" && alg == -7) {
                        supportsEs256 = true;
                    }
                }
                break;
            }

            case 0x05: { // excludeList
                size_t arrLen = 0;
                if (!dec.readArrayHeader(arrLen)) return makeError(CTAP2_ERR_INVALID_CBOR);
                for (size_t j = 0; j < arrLen; ++j) {
                    size_t dMapLen = 0;
                    if (!dec.readMapHeader(dMapLen)) return makeError(CTAP2_ERR_INVALID_CBOR);
                    std::vector<uint8_t> id;
                    for (size_t k = 0; k < dMapLen; ++k) {
                        std::string dk;
                        if (!dec.readText(dk)) return makeError(CTAP2_ERR_INVALID_CBOR);
                        if (dk == "id") {
                            if (!dec.readBytes(id)) return makeError(CTAP2_ERR_INVALID_CBOR);
                        } else {
                            if (!dec.skipItem()) return makeError(CTAP2_ERR_INVALID_CBOR);
                        }
                    }
                    if (!id.empty()) excludeIds.push_back(id);
                }
                break;
            }

            default:
                if (!dec.skipItem()) return makeError(CTAP2_ERR_INVALID_CBOR);
                break;
        }
    }

    if (clientDataHash.size() != 32 || rpId.empty() || userId.empty() || !hasParams) {
        return makeError(CTAP2_ERR_MISSING_PARAMETER);
    }
    if (!supportsEs256) {
        return makeError(CTAP2_ERR_UNSUPPORTED_ALG);
    }

    uint8_t rpIdHash[32];
    FidoCrypto::sha256((const uint8_t*)rpId.data(), rpId.size(), rpIdHash);

    // Check excludeList
    for (const auto& exId : excludeIds) {
        FidoCredential existing;
        int slot = -1;
        if (FidoCrypto::findCredentialById(exId.data(), exId.size(), existing, slot)) {
            if (memcmp(existing.rpIdHash, rpIdHash, 32) == 0) {
                if (g_upCb) g_upCb(25000);
                return makeError(CTAP2_ERR_CREDENTIAL_EXCLUDED);
            }
        }
    }

    // Request User Presence (button press)
    if (g_upCb && !g_upCb(25000)) {
        return makeError(CTAP2_ERR_USER_ACTION_TIMEOUT);
    }

    // Generate new credential
    FidoCredential cred;
    memcpy(cred.rpIdHash, rpIdHash, 32);
    FidoCrypto::randomBytes(cred.credId, 32);
    uint8_t pubX[32], pubY[32];
    if (!FidoCrypto::generateP256Keypair(cred.privKey, pubX, pubY)) {
        return makeError(CTAP2_ERR_OPERATION_DENIED);
    }
    cred.signCount = 1;
    cred.userId = userId;
    cred.userName = userName;
    cred.userDisplayName = userDisplayName;
    cred.valid = true;

    if (!FidoCrypto::saveCredential(cred)) {
        return makeError(CTAP2_ERR_OPERATION_DENIED);
    }

    // Build authData
    std::vector<uint8_t> coseKey = FidoCrypto::encodeCoseKey(pubX, pubY);
    std::vector<uint8_t> authData;
    authData.insert(authData.end(), rpIdHash, rpIdHash + 32);
    authData.push_back(0x45); // Flags: UP (0x01) | UV (0x04) | AT (0x40)
    // signCount = 1 (big endian)
    authData.push_back(0x00);
    authData.push_back(0x00);
    authData.push_back(0x00);
    authData.push_back(0x01);
    // attestedCredentialData: AAGUID (16) + credIdLen (2) + credId (32) + coseKey
    authData.insert(authData.end(), AAGUID, AAGUID + 16);
    authData.push_back(0x00);
    authData.push_back(32);
    authData.insert(authData.end(), cred.credId, cred.credId + 32);
    authData.insert(authData.end(), coseKey.begin(), coseKey.end());

    // Build CBOR response with "none" attestation
    CborEncoder enc;
    enc.buf.push_back(CTAP1_ERR_SUCCESS);
    enc.writeMapHeader(3);
    enc.writeUInt(0x01); enc.writeText("none");
    enc.writeUInt(0x02); enc.writeBytes(authData);
    enc.writeUInt(0x03); enc.writeMapHeader(0);

    return enc.buf;
}

static std::vector<uint8_t> buildAssertionResponse(int slotIndex, const uint8_t clientDataHash[32],
                                                 bool includeUser, size_t totalCreds) {
    FidoCredential cred;
    if (!FidoCrypto::loadCredentialAt(slotIndex, cred)) {
        return makeError(CTAP2_ERR_NO_CREDENTIALS);
    }

    cred.signCount++;
    FidoCrypto::updateSignCount(slotIndex, cred.signCount);

    std::vector<uint8_t> authData;
    authData.insert(authData.end(), cred.rpIdHash, cred.rpIdHash + 32);
    authData.push_back(0x05); // Flags: UP (0x01) | UV (0x04)
    authData.push_back((cred.signCount >> 24) & 0xFF);
    authData.push_back((cred.signCount >> 16) & 0xFF);
    authData.push_back((cred.signCount >> 8) & 0xFF);
    authData.push_back(cred.signCount & 0xFF);

    // Sign SHA256(authData || clientDataHash)
    std::vector<uint8_t> toSign = authData;
    toSign.insert(toSign.end(), clientDataHash, clientDataHash + 32);
    uint8_t digest[32];
    FidoCrypto::sha256(toSign.data(), toSign.size(), digest);

    std::vector<uint8_t> sig;
    if (!FidoCrypto::signP256(cred.privKey, digest, sig)) {
        return makeError(CTAP2_ERR_OPERATION_DENIED);
    }

    size_t mapCount = 3;
    if (includeUser && !cred.userId.empty()) mapCount++;
    if (totalCreds > 1) mapCount++;

    CborEncoder enc;
    enc.buf.push_back(CTAP1_ERR_SUCCESS);
    enc.writeMapHeader(mapCount);

    // 0x01: credential
    enc.writeUInt(0x01);
    enc.writeMapHeader(2);
    enc.writeText("id");   enc.writeBytes(cred.credId, 32);
    enc.writeText("type"); enc.writeText("public-key");

    // 0x02: authData
    enc.writeUInt(0x02);
    enc.writeBytes(authData);

    // 0x03: signature
    enc.writeUInt(0x03);
    enc.writeBytes(sig);

    // 0x04: user (for resident keys when allowList is empty)
    if (includeUser && !cred.userId.empty()) {
        enc.writeUInt(0x04);
        size_t uFields = 1;
        if (!cred.userName.empty()) uFields++;
        if (!cred.userDisplayName.empty()) uFields++;
        enc.writeMapHeader(uFields);
        enc.writeText("id"); enc.writeBytes(cred.userId);
        if (!cred.userName.empty()) {
            enc.writeText("name"); enc.writeText(cred.userName);
        }
        if (!cred.userDisplayName.empty()) {
            enc.writeText("displayName"); enc.writeText(cred.userDisplayName);
        }
    }

    // 0x05: numberOfCredentials
    if (totalCreds > 1) {
        enc.writeUInt(0x05);
        enc.writeUInt(totalCreds);
    }

    return enc.buf;
}

static std::vector<uint8_t> handleGetAssertion(const uint8_t* data, size_t len) {
    CborDecoder dec(data, len);
    size_t mapLen = 0;
    if (!dec.readMapHeader(mapLen)) return makeError(CTAP2_ERR_INVALID_CBOR);

    std::string rpId;
    std::vector<uint8_t> clientDataHash;
    std::vector<std::vector<uint8_t>> allowIds;
    bool upRequired = true;

    for (size_t i = 0; i < mapLen; ++i) {
        int64_t key = 0;
        if (!dec.readInt(key)) return makeError(CTAP2_ERR_INVALID_CBOR);

        switch (key) {
            case 0x01:
                if (!dec.readText(rpId)) return makeError(CTAP2_ERR_INVALID_CBOR);
                break;
            case 0x02:
                if (!dec.readBytes(clientDataHash) || clientDataHash.size() != 32)
                    return makeError(CTAP1_ERR_INVALID_PARAMETER);
                break;
            case 0x03: { // allowList
                size_t arrLen = 0;
                if (!dec.readArrayHeader(arrLen)) return makeError(CTAP2_ERR_INVALID_CBOR);
                for (size_t j = 0; j < arrLen; ++j) {
                    size_t dMapLen = 0;
                    if (!dec.readMapHeader(dMapLen)) return makeError(CTAP2_ERR_INVALID_CBOR);
                    std::vector<uint8_t> id;
                    for (size_t k = 0; k < dMapLen; ++k) {
                        std::string dk;
                        if (!dec.readText(dk)) return makeError(CTAP2_ERR_INVALID_CBOR);
                        if (dk == "id") {
                            if (!dec.readBytes(id)) return makeError(CTAP2_ERR_INVALID_CBOR);
                        } else {
                            if (!dec.skipItem()) return makeError(CTAP2_ERR_INVALID_CBOR);
                        }
                    }
                    if (!id.empty()) allowIds.push_back(id);
                }
                break;
            }
            case 0x05: { // options
                size_t oMapLen = 0;
                if (!dec.readMapHeader(oMapLen)) return makeError(CTAP2_ERR_INVALID_CBOR);
                for (size_t j = 0; j < oMapLen; ++j) {
                    std::string ok;
                    if (!dec.readText(ok)) return makeError(CTAP2_ERR_INVALID_CBOR);
                    if (ok == "up") {
                        if (!dec.readBool(upRequired)) return makeError(CTAP2_ERR_INVALID_CBOR);
                    } else {
                        if (!dec.skipItem()) return makeError(CTAP2_ERR_INVALID_CBOR);
                    }
                }
                break;
            }
            default:
                if (!dec.skipItem()) return makeError(CTAP2_ERR_INVALID_CBOR);
                break;
        }
    }

    if (rpId.empty() || clientDataHash.size() != 32) {
        return makeError(CTAP2_ERR_MISSING_PARAMETER);
    }

    uint8_t rpIdHash[32];
    FidoCrypto::sha256((const uint8_t*)rpId.data(), rpId.size(), rpIdHash);

    std::vector<int> matchingSlots;
    bool hadAllowList = !allowIds.empty();

    if (hadAllowList) {
        for (const auto& id : allowIds) {
            FidoCredential c;
            int slot = -1;
            if (FidoCrypto::findCredentialById(id.data(), id.size(), c, slot)) {
                if (memcmp(c.rpIdHash, rpIdHash, 32) == 0) {
                    matchingSlots.push_back(slot);
                }
            }
        }
    } else {
        matchingSlots = FidoCrypto::findCredentialsByRpHash(rpIdHash);
    }

    if (matchingSlots.empty()) {
        return makeError(CTAP2_ERR_NO_CREDENTIALS);
    }

    if (upRequired && g_upCb && !g_upCb(25000)) {
        return makeError(CTAP2_ERR_USER_ACTION_TIMEOUT);
    }

    memcpy(g_lastClientDataHash, clientDataHash.data(), 32);
    memcpy(g_lastRpIdHash, rpIdHash, 32);
    g_lastAssertionSlots = matchingSlots;
    g_nextAssertionIdx = 1;

    return buildAssertionResponse(matchingSlots[0], clientDataHash.data(),
                                  !hadAllowList, matchingSlots.size());
}

static std::vector<uint8_t> handleGetNextAssertion() {
    if (g_nextAssertionIdx >= g_lastAssertionSlots.size()) {
        return makeError(CTAP2_ERR_NO_CREDENTIALS);
    }
    int slot = g_lastAssertionSlots[g_nextAssertionIdx++];
    return buildAssertionResponse(slot, g_lastClientDataHash, true, 0);
}

std::vector<uint8_t> handleMessage(const std::vector<uint8_t>& req) {
    if (req.empty()) return makeError(CTAP1_ERR_INVALID_LENGTH);

    uint8_t cmd = req[0];
    const uint8_t* payload = req.data() + 1;
    size_t payloadLen = req.size() - 1;

    switch (cmd) {
        case 0x04: // authenticatorGetInfo
            Serial.println("[CTAP2] GetInfo");
            return handleGetInfo();
        case 0x01: // authenticatorMakeCredential
            Serial.println("[CTAP2] MakeCredential");
            return handleMakeCredential(payload, payloadLen);
        case 0x02: // authenticatorGetAssertion
            Serial.println("[CTAP2] GetAssertion");
            return handleGetAssertion(payload, payloadLen);
        case 0x03: // authenticatorGetNextAssertion
            Serial.println("[CTAP2] GetNextAssertion");
            return handleGetNextAssertion();
        case 0x07: // authenticatorReset
            Serial.println("[CTAP2] Reset");
            if (g_upCb && !g_upCb(25000)) return makeError(CTAP2_ERR_USER_ACTION_TIMEOUT);
            FidoCrypto::resetAllCredentials();
            return makeError(CTAP1_ERR_SUCCESS);
        case 0x0B: // authenticatorSelection
            Serial.println("[CTAP2] Selection");
            if (g_upCb && !g_upCb(25000)) return makeError(CTAP2_ERR_USER_ACTION_TIMEOUT);
            return makeError(CTAP1_ERR_SUCCESS);
        default:
            Serial.printf("[CTAP2] Unsupported cmd: 0x%02X\n", cmd);
            return makeError(CTAP1_ERR_INVALID_COMMAND);
    }
}

} // namespace Ctap2
