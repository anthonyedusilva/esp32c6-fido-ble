#pragma once
#include <Arduino.h>
#include <vector>
#include <functional>

namespace Ctap2 {
    // Callback to request user presence (button press); returns true if confirmed, false on timeout/cancel
    using UserPresenceCb = std::function<bool(uint32_t timeoutMs)>;

    void init(UserPresenceCb upCallback);

    // Process a raw CTAP2 (or CTAP1/U2F) message payload from FIDO_CMD_MSG (0x83)
    // Returns full response bytes (status byte + optional CBOR payload)
    std::vector<uint8_t> handleMessage(const std::vector<uint8_t>& req);
}
