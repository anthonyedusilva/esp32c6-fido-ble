#include <Arduino.h>
#include <NimBLEDevice.h>
#include <vector>
#include "ctap2.h"

// ESP32-C6 Super Mini pins
static const int PIN_BTN = 9;  // BOOT button (active LOW)
static const int PIN_LED = 8;  // Onboard LED / NeoPixel

// FIDO BLE GATT UUIDs
static const char* FIDO_SVC_UUID      = "0000FFFD-0000-1000-8000-00805F9B34FB";
static const char* FIDO_CTRL_PT_UUID  = "F1D0FFF1-DEAA-ECEE-B42F-C9BA7ED623BB";
static const char* FIDO_STATUS_UUID   = "F1D0FFF2-DEAA-ECEE-B42F-C9BA7ED623BB";
static const char* FIDO_CTRL_LEN_UUID = "F1D0FFF3-DEAA-ECEE-B42F-C9BA7ED623BB";
static const char* FIDO_REV_BIT_UUID  = "F1D0FFF4-DEAA-ECEE-B42F-C9BA7ED623BB";

// FIDO BLE Commands
static const uint8_t FIDO_CMD_PING      = 0x81;
static const uint8_t FIDO_CMD_KEEPALIVE = 0x82;
static const uint8_t FIDO_CMD_MSG       = 0x83;
static const uint8_t FIDO_CMD_ERROR     = 0xBF;

// Keepalive status
static const uint8_t KEEPALIVE_PROCESSING = 0x01;
static const uint8_t KEEPALIVE_UP_NEEDED  = 0x02;

static const uint16_t FIDO_MAX_PACKET_LEN = 64;

static NimBLEServer* pServer = nullptr;
static NimBLECharacteristic* pStatusChar = nullptr;
static volatile bool deviceConnected = false;

// Reassembly state
static std::vector<uint8_t> rxBuf;
static uint16_t rxExpectedLen = 0;
static uint8_t rxCmd = 0;
static uint8_t rxNextSeq = 0;
static bool rxInProgress = false;

// Pending command for main loop
static SemaphoreHandle_t msgMutex = nullptr;
static SemaphoreHandle_t cmdSem = nullptr;
static volatile bool hasPendingCmd = false;
static uint8_t pendingCmd = 0;
static std::vector<uint8_t> pendingPayload;

static void setLed(bool on, uint8_t r = 0, uint8_t g = 0, uint8_t b = 40) {
    if (on) {
        rgbLedWrite(PIN_LED, r, g, b);
    } else {
        rgbLedWrite(PIN_LED, 0, 0, 0);
    }
}

static void sendFidoResponse(uint8_t cmd, const uint8_t* data, size_t len) {
    if (!deviceConnected || !pStatusChar) return;

    uint16_t mtuPayload = FIDO_MAX_PACKET_LEN;
    size_t offset = 0;

    // Initialization packet
    std::vector<uint8_t> pkt;
    pkt.push_back(cmd);
    pkt.push_back((uint8_t)((len >> 8) & 0xFF));
    pkt.push_back((uint8_t)(len & 0xFF));

    size_t firstChunk = min(len, (size_t)(mtuPayload - 3));
    if (firstChunk > 0) {
        pkt.insert(pkt.end(), data, data + firstChunk);
        offset += firstChunk;
    }

    pStatusChar->setValue(pkt.data(), pkt.size());
    pStatusChar->notify();

    // Continuation packets
    uint8_t seq = 0;
    while (offset < len) {
        pkt.clear();
        pkt.push_back(seq & 0x7F);
        size_t chunk = min(len - offset, (size_t)(mtuPayload - 1));
        pkt.insert(pkt.end(), data + offset, data + offset + chunk);
        offset += chunk;
        seq++;

        pStatusChar->setValue(pkt.data(), pkt.size());
        pStatusChar->notify();
        delay(2);
    }
}

static void sendKeepalive(uint8_t status) {
    sendFidoResponse(FIDO_CMD_KEEPALIVE, &status, 1);
}

static bool waitForUserPresence(uint32_t timeoutMs) {
    Serial.println("[UP] Aguardando toque no botao BOOT (GPIO 9)...");
    uint32_t start = millis();
    uint32_t lastKeepalive = 0;
    uint32_t lastBlink = 0;
    bool ledState = false;

    // Wait for button release first if already held
    while (digitalRead(PIN_BTN) == LOW && (millis() - start < 2000)) {
        delay(10);
    }

    while (millis() - start < timeoutMs) {
        if (!deviceConnected) {
            setLed(false);
            return false;
        }

        if (millis() - lastKeepalive >= 500) {
            sendKeepalive(KEEPALIVE_UP_NEEDED);
            lastKeepalive = millis();
        }

        if (millis() - lastBlink >= 150) {
            ledState = !ledState;
            setLed(ledState, 0, 50, 0); // Green blink = waiting for touch
            lastBlink = millis();
        }

        if (digitalRead(PIN_BTN) == LOW) {
            delay(30); // debounce
            if (digitalRead(PIN_BTN) == LOW) {
                Serial.println("[UP] Confirmado!");
                setLed(true, 0, 60, 0);
                delay(120);
                setLed(false);
                return true;
            }
        }
        delay(10);
    }

    Serial.println("[UP] Timeout!");
    setLed(true, 60, 0, 0);
    delay(200);
    setLed(false);
    return false;
}

class ServerCallbacks : public NimBLEServerCallbacks {
    void onConnect(NimBLEServer* s, NimBLEConnInfo& connInfo) override {
        deviceConnected = true;
        Serial.printf("[BLE] Conectado: %s\n", connInfo.getAddress().toString().c_str());
        setLed(true, 0, 0, 30);
        delay(60);
        setLed(false);
    }

    void onDisconnect(NimBLEServer* s, NimBLEConnInfo& connInfo, int reason) override {
        deviceConnected = false;
        rxInProgress = false;
        Serial.printf("[BLE] Desconectado (reason=%d), reiniciando advertising\n", reason);
        NimBLEDevice::startAdvertising();
    }
};

class ControlPointCallbacks : public NimBLECharacteristicCallbacks {
    void onWrite(NimBLECharacteristic* pChar, NimBLEConnInfo& connInfo) override {
        std::string val = pChar->getValue();
        if (val.empty()) return;
        const uint8_t* d = (const uint8_t*)val.data();
        size_t len = val.size();

        if (d[0] & 0x80) {
            // Initialization packet
            if (len < 3) return;
            rxCmd = d[0];
            rxExpectedLen = ((uint16_t)d[1] << 8) | d[2];
            rxBuf.clear();
            rxNextSeq = 0;

            size_t copyLen = min(len - 3, (size_t)rxExpectedLen);
            rxBuf.insert(rxBuf.end(), d + 3, d + 3 + copyLen);
            rxInProgress = (rxBuf.size() < rxExpectedLen);
        } else {
            // Continuation packet
            if (!rxInProgress) return;
            uint8_t seq = d[0] & 0x7F;
            if (seq != rxNextSeq) {
                rxInProgress = false;
                return;
            }
            rxNextSeq++;
            size_t rem = rxExpectedLen - rxBuf.size();
            size_t copyLen = min(len - 1, rem);
            rxBuf.insert(rxBuf.end(), d + 1, d + 1 + copyLen);
            rxInProgress = (rxBuf.size() < rxExpectedLen);
        }

        if (!rxInProgress && rxBuf.size() == rxExpectedLen) {
            if (msgMutex && xSemaphoreTake(msgMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
                if (!hasPendingCmd) {
                    pendingCmd = rxCmd;
                    pendingPayload = rxBuf;
                    hasPendingCmd = true;
                    if (cmdSem) xSemaphoreGive(cmdSem);
                }
                xSemaphoreGive(msgMutex);
            }
        }
    }
};

class RevBitCallbacks : public NimBLECharacteristicCallbacks {
    void onWrite(NimBLECharacteristic* pChar, NimBLEConnInfo& connInfo) override {
        std::string val = pChar->getValue();
        Serial.printf("[FIDO] Client selecionou revision bitfield: 0x%02X\n",
                      val.empty() ? 0 : (uint8_t)val[0]);
    }
};

void setup() {
    // Reduce CPU from 160MHz to 80MHz to cut heat and battery draw in half
    setCpuFrequencyMhz(80);

    Serial.begin(115200);
    delay(400);
    Serial.println("\n=== ESP32-C6 Super Mini FIDO2 BLE ===");

    pinMode(PIN_BTN, INPUT_PULLUP);
    setLed(false);
    msgMutex = xSemaphoreCreateMutex();
    cmdSem = xSemaphoreCreateBinary();

    Ctap2::init(waitForUserPresence);

    NimBLEDevice::init("ESP32C6-FIDO2");
    NimBLEDevice::setPower(ESP_PWR_LVL_N0); // 0 dBm (saves battery & reduces heat)
    NimBLEDevice::setMTU(517);
    // Bonding enabled, No MITM, compatible with Linux BlueZ JustWorks
    NimBLEDevice::setSecurityAuth(true, false, false);
    NimBLEDevice::setSecurityIOCap(BLE_HS_IO_NO_INPUT_OUTPUT);

    pServer = NimBLEDevice::createServer();
    pServer->setCallbacks(new ServerCallbacks());

    NimBLEService* pFidoSvc = pServer->createService(FIDO_SVC_UUID);

    // fidoControlPoint (Write / Write No Rsp)
    NimBLECharacteristic* pCtrlPt = pFidoSvc->createCharacteristic(
        FIDO_CTRL_PT_UUID,
        NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR
    );
    pCtrlPt->setCallbacks(new ControlPointCallbacks());

    // fidoStatus (Notify)
    pStatusChar = pFidoSvc->createCharacteristic(
        FIDO_STATUS_UUID,
        NIMBLE_PROPERTY::NOTIFY
    );

    // fidoControlPointLength (Read, 2 bytes big-endian: 64)
    NimBLECharacteristic* pCtrlLen = pFidoSvc->createCharacteristic(
        FIDO_CTRL_LEN_UUID,
        NIMBLE_PROPERTY::READ
    );
    uint8_t ctrlLenVal[2] = { (uint8_t)(FIDO_MAX_PACKET_LEN >> 8), (uint8_t)(FIDO_MAX_PACKET_LEN & 0xFF) };
    pCtrlLen->setValue(ctrlLenVal, 2);

    // fidoServiceRevisionBitfield (Read/Write, 0x20 = FIDO2 / CTAP2)
    NimBLECharacteristic* pRevBit = pFidoSvc->createCharacteristic(
        FIDO_REV_BIT_UUID,
        NIMBLE_PROPERTY::READ | NIMBLE_PROPERTY::WRITE
    );
    uint8_t revVal = 0x20;
    pRevBit->setValue(&revVal, 1);
    pRevBit->setCallbacks(new RevBitCallbacks());

    // Device Information Service (0x180A) - exigido pelo driver BLE do Windows
    NimBLEService* pDisSvc = pServer->createService(NimBLEUUID((uint16_t)0x180A));
    pDisSvc->createCharacteristic(NimBLEUUID((uint16_t)0x2A29), NIMBLE_PROPERTY::READ)->setValue("ESP32C6-DIY");
    pDisSvc->createCharacteristic(NimBLEUUID((uint16_t)0x2A24), NIMBLE_PROPERTY::READ)->setValue("FIDO2-BLE");
    pDisSvc->createCharacteristic(NimBLEUUID((uint16_t)0x2A26), NIMBLE_PROPERTY::READ)->setValue("1.0.0");

    pServer->start();

    NimBLEAdvertising* pAdv = NimBLEDevice::getAdvertising();
    pAdv->addServiceUUID(NimBLEUUID((uint16_t)0xFFFD));
    pAdv->setServiceData(NimBLEUUID((uint16_t)0xFFFD), std::string("\x80", 1));
    pAdv->setName("ESP32C6-FIDO2");
    pAdv->setMinInterval(160); // 100ms (power-saving advertising)
    pAdv->setMaxInterval(320); // 200ms
    pAdv->enableScanResponse(true);
    pAdv->start();

    Serial.println("[BLE] Pronto e anunciando servico FIDO (0xFFFD)!");
}

void loop() {
    // Sleep until a BLE command arrives (avoids busy-looping at 200Hz)
    if (cmdSem) {
        xSemaphoreTake(cmdSem, pdMS_TO_TICKS(250));
    } else {
        delay(50);
    }

    bool run = false;
    uint8_t cmd = 0;
    std::vector<uint8_t> payload;

    if (msgMutex && xSemaphoreTake(msgMutex, pdMS_TO_TICKS(10)) == pdTRUE) {
        if (hasPendingCmd) {
            cmd = pendingCmd;
            payload = std::move(pendingPayload);
            hasPendingCmd = false;
            run = true;
        }
        xSemaphoreGive(msgMutex);
    }

    if (run) {
        if (cmd == FIDO_CMD_PING) {
            sendFidoResponse(FIDO_CMD_PING, payload.data(), payload.size());
        } else if (cmd == FIDO_CMD_MSG) {
            std::vector<uint8_t> rsp = Ctap2::handleMessage(payload);
            sendFidoResponse(FIDO_CMD_MSG, rsp.data(), rsp.size());
        } else {
            uint8_t err = 0x01; // INVALID_CMD
            sendFidoResponse(FIDO_CMD_ERROR, &err, 1);
        }
    }
}
