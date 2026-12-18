# ESP32-C6 Super Mini — Chave FIDO2 Bluetooth (BLE)

Firmware **FIDO2 / CTAP2 over BLE** (`0xFFFD`) para o **ESP32-C6 Super Mini** (RISC-V), transformando a placa em uma chave de segurança Bluetooth com armazenamento persistente de credenciais/Passkeys na Flash NVS.

## Recursos
- **Protocolo:** FIDO2 / CTAP2 over BLE (`GetInfo`, `MakeCredential`, `GetAssertion`, `GetNextAssertion`, `Reset`, `Selection`)
- **Criptografia:** ECDSA P-256 (`ES256`) via `mbedTLS` + TRNG de hardware
- **Armazenamento:** Até 32 credenciais/Passkeys persistidas na NVS (`Preferences`)
- **Controles na placa:**
  - **Botão BOOT (GPIO 9):** Confirmação física de presença (*User Presence*)
  - **LED onboard (GPIO 8):** Pisca verde aguardando toque; verde sólido ao confirmar; vermelho no timeout

---

## 1. Compilar e gravar o firmware (PlatformIO)
```bash
git clone https://github.com/anthonyedusilva/esp32c6-fido-ble.git
cd esp32c6-fido-ble
pio run -t upload
```

---

## 2. Uso no Linux (Ponte BLE → USB HID virtual `/dev/uhid`)
Navegadores no Linux (Chrome, Brave, Firefox) e ferramentas como `libfido2` / `ssh-keygen` leem chaves FIDO via `/dev/hidraw*`. A ponte em Python cria um dispositivo HID virtual conectado ao ESP32-C6 via BLE com reconexão automática.

```bash
pip install -r linux-bridge/requirements.txt
sudo python3 linux-bridge/fido2_ble_uhid.py
```

### Instalar como serviço sempre ativo (`systemd`):
```bash
chmod +x linux-bridge/install-service.sh
./linux-bridge/install-service.sh
```
Ver logs em tempo real:
```bash
sudo journalctl -u esp32c6-fido-bridge -f
```

---

## 3. Uso no Android / Windows
- **Android:** Pareie com **`ESP32C6-FIDO2`** nas configurações de Bluetooth e use em sites/apps com suporte a chaves de segurança.
- **Windows:** Para uso nativo direto via BLE no Windows, habilite `NimBLEDevice::setSecurityAuth(true, false, true)` + `WRITE_ENC` / `READ_ENC` em `src/main.cpp` (no Windows 11 também pode ser necessário habilitar o suporte BLE nas flags do navegador em `chrome://flags` / `edge://flags`).
