#pragma once
#include <Arduino.h>
#include <vector>
#include <string>
#include <cstring>

// Minimal canonical CBOR encoder & decoder for CTAP2

class CborEncoder {
public:
    std::vector<uint8_t> buf;

    void writeTypeAndLen(uint8_t majorType, uint64_t val) {
        uint8_t mt = (majorType & 0x07) << 5;
        if (val < 24) {
            buf.push_back(mt | (uint8_t)val);
        } else if (val <= 0xFF) {
            buf.push_back(mt | 24);
            buf.push_back((uint8_t)val);
        } else if (val <= 0xFFFF) {
            buf.push_back(mt | 25);
            buf.push_back((uint8_t)(val >> 8));
            buf.push_back((uint8_t)(val & 0xFF));
        } else if (val <= 0xFFFFFFFFULL) {
            buf.push_back(mt | 26);
            buf.push_back((uint8_t)(val >> 24));
            buf.push_back((uint8_t)((val >> 16) & 0xFF));
            buf.push_back((uint8_t)((val >> 8) & 0xFF));
            buf.push_back((uint8_t)(val & 0xFF));
        } else {
            buf.push_back(mt | 27);
            for (int i = 7; i >= 0; --i) {
                buf.push_back((uint8_t)((val >> (i * 8)) & 0xFF));
            }
        }
    }

    void writeUInt(uint64_t v) { writeTypeAndLen(0, v); }

    void writeInt(int64_t v) {
        if (v >= 0) {
            writeUInt((uint64_t)v);
        } else {
            writeTypeAndLen(1, (uint64_t)(-1 - v));
        }
    }

    void writeBytes(const uint8_t* data, size_t len) {
        writeTypeAndLen(2, len);
        buf.insert(buf.end(), data, data + len);
    }

    void writeBytes(const std::vector<uint8_t>& v) {
        writeBytes(v.data(), v.size());
    }

    void writeText(const char* s) {
        size_t len = strlen(s);
        writeTypeAndLen(3, len);
        buf.insert(buf.end(), (const uint8_t*)s, (const uint8_t*)s + len);
    }

    void writeText(const std::string& s) {
        writeTypeAndLen(3, s.size());
        buf.insert(buf.end(), (const uint8_t*)s.data(), (const uint8_t*)s.data() + s.size());
    }

    void writeArrayHeader(size_t count) { writeTypeAndLen(4, count); }
    void writeMapHeader(size_t count) { writeTypeAndLen(5, count); }
    void writeBool(bool b) { buf.push_back(b ? 0xF5 : 0xF4); }
};

class CborDecoder {
public:
    const uint8_t* data;
    size_t len;
    size_t pos;

    CborDecoder(const uint8_t* d, size_t l) : data(d), len(l), pos(0) {}

    bool hasMore() const { return pos < len; }

    bool peekHeader(uint8_t& majorType, uint8_t& addInfo) const {
        if (pos >= len) return false;
        majorType = (data[pos] >> 5) & 0x07;
        addInfo = data[pos] & 0x1F;
        return true;
    }

    bool readTypeAndVal(uint8_t& majorType, uint64_t& val) {
        if (pos >= len) return false;
        uint8_t b = data[pos++];
        majorType = (b >> 5) & 0x07;
        uint8_t ai = b & 0x1F;
        if (ai < 24) {
            val = ai;
            return true;
        } else if (ai == 24) {
            if (pos + 1 > len) return false;
            val = data[pos++];
            return true;
        } else if (ai == 25) {
            if (pos + 2 > len) return false;
            val = ((uint64_t)data[pos] << 8) | data[pos + 1];
            pos += 2;
            return true;
        } else if (ai == 26) {
            if (pos + 4 > len) return false;
            val = ((uint64_t)data[pos] << 24) | ((uint64_t)data[pos + 1] << 16) |
                  ((uint64_t)data[pos + 2] << 8) | data[pos + 3];
            pos += 4;
            return true;
        } else if (ai == 27) {
            if (pos + 8 > len) return false;
            val = 0;
            for (int i = 0; i < 8; ++i) {
                val = (val << 8) | data[pos++];
            }
            return true;
        }
        return false; // Indefinite length not expected in CTAP2
    }

    bool readInt(int64_t& out) {
        uint8_t mt;
        uint64_t val;
        size_t saved = pos;
        if (!readTypeAndVal(mt, val)) return false;
        if (mt == 0) {
            out = (int64_t)val;
            return true;
        } else if (mt == 1) {
            out = -1 - (int64_t)val;
            return true;
        }
        pos = saved;
        return false;
    }

    bool readUInt(uint64_t& out) {
        uint8_t mt;
        uint64_t val;
        size_t saved = pos;
        if (!readTypeAndVal(mt, val)) return false;
        if (mt == 0) {
            out = val;
            return true;
        }
        pos = saved;
        return false;
    }

    bool readBytes(std::vector<uint8_t>& out) {
        uint8_t mt;
        uint64_t val;
        size_t saved = pos;
        if (!readTypeAndVal(mt, val) || mt != 2 || pos + val > len) {
            pos = saved;
            return false;
        }
        out.assign(data + pos, data + pos + val);
        pos += (size_t)val;
        return true;
    }

    bool readText(std::string& out) {
        uint8_t mt;
        uint64_t val;
        size_t saved = pos;
        if (!readTypeAndVal(mt, val) || mt != 3 || pos + val > len) {
            pos = saved;
            return false;
        }
        out.assign((const char*)(data + pos), (size_t)val);
        pos += (size_t)val;
        return true;
    }

    bool readBool(bool& out) {
        if (pos >= len) return false;
        if (data[pos] == 0xF5) { pos++; out = true; return true; }
        if (data[pos] == 0xF4) { pos++; out = false; return true; }
        return false;
    }

    bool readArrayHeader(size_t& count) {
        uint8_t mt;
        uint64_t val;
        size_t saved = pos;
        if (!readTypeAndVal(mt, val) || mt != 4) {
            pos = saved;
            return false;
        }
        count = (size_t)val;
        return true;
    }

    bool readMapHeader(size_t& count) {
        uint8_t mt;
        uint64_t val;
        size_t saved = pos;
        if (!readTypeAndVal(mt, val) || mt != 5) {
            pos = saved;
            return false;
        }
        count = (size_t)val;
        return true;
    }

    bool skipItem() {
        uint8_t mt;
        uint64_t val;
        if (!readTypeAndVal(mt, val)) return false;
        switch (mt) {
            case 0:
            case 1:
            case 7:
                return true;
            case 2:
            case 3:
                if (pos + val > len) return false;
                pos += (size_t)val;
                return true;
            case 4:
                for (uint64_t i = 0; i < val; ++i) {
                    if (!skipItem()) return false;
                }
                return true;
            case 5:
                for (uint64_t i = 0; i < val; ++i) {
                    if (!skipItem() || !skipItem()) return false;
                }
                return true;
            default:
                return false;
        }
    }
};
