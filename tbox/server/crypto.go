package main

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Fixed key inside libnts_crypt.so (get_realkey output, verified under Unicorn).
// rootkey.conf = AES-128-ECB-PKCS7(real_key, rootkey_aes_key_16)
var rootkeyRealKey = []byte{0x8b, 0xce, 0xf0, 0xcb, 0x8d, 0x98, 0x06, 0x28, 0x5b, 0xb2, 0xa5, 0x4d, 0xfd, 0x3d, 0x53, 0x8c}

// Config key hardcoded in Telematics (.data).
var telematicsConfigKey = []byte("HSAEYZ20H5000000")

func aesECBRawEncrypt(key, data []byte) ([]byte, error) {
	if len(key) < 16 {
		return nil, fmt.Errorf("AES key too short: %d", len(key))
	}
	if len(data)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("AES ECB data not block aligned: %d", len(data))
	}
	block, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], data[i:i+aes.BlockSize])
	}
	return out, nil
}

func aesECBRawDecrypt(key, data []byte) ([]byte, error) {
	if len(key) < 16 {
		return nil, fmt.Errorf("AES key too short: %d", len(key))
	}
	if len(data)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("AES ECB data not block aligned: %d", len(data))
	}
	block, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += aes.BlockSize {
		block.Decrypt(out[i:i+aes.BlockSize], data[i:i+aes.BlockSize])
	}
	return out, nil
}

func pkcs7Pad(data []byte) []byte {
	n := aes.BlockSize - (len(data) % aes.BlockSize)
	out := make([]byte, len(data)+n)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(n)
	}
	return out
}

func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty PKCS7 data")
	}
	n := int(data[len(data)-1])
	if n < 1 || n > aes.BlockSize || n > len(data) {
		return nil, errors.New("bad PKCS7 padding")
	}
	for i := len(data) - n; i < len(data); i++ {
		if int(data[i]) != n {
			return nil, errors.New("bad PKCS7 padding")
		}
	}
	return data[:len(data)-n], nil
}

func aesECBEncryptPad(key, data []byte) ([]byte, error) {
	return aesECBRawEncrypt(key, pkcs7Pad(data))
}

func aesECBDecryptUnpad(key, data []byte) ([]byte, error) {
	raw, err := aesECBRawDecrypt(key, data)
	if err != nil {
		return nil, err
	}
	return pkcs7Unpad(raw)
}

// deriveRootkeyAESKey unwraps a 64-hex rootkey.conf value into the 16-byte rootkey AES key.
func deriveRootkeyAESKey(rootkeyHex string) ([]byte, error) {
	h := strings.TrimSpace(rootkeyHex)
	if len(h) != 64 {
		return nil, fmt.Errorf("rootkey must be 64 hex chars, got %d", len(h))
	}
	raw, err := hex.DecodeString(h)
	if err != nil {
		return nil, fmt.Errorf("rootkey is not hex: %w", err)
	}
	pt, err := aesECBRawDecrypt(rootkeyRealKey, raw)
	if err != nil {
		return nil, err
	}
	key, err := pkcs7Unpad(pt)
	if err != nil {
		return nil, err
	}
	if len(key) != 16 {
		return nil, fmt.Errorf("rootkey unwrap length %d, expected 16", len(key))
	}
	return key, nil
}

// makeRootkeyHex wraps a 16-byte AES key into the 64-hex rootkey.conf format.
func makeRootkeyHex(aesKey []byte) (string, error) {
	if len(aesKey) != 16 {
		return "", fmt.Errorf("AES key must be 16 bytes, got %d", len(aesKey))
	}
	ct, err := aesECBRawEncrypt(rootkeyRealKey, pkcs7Pad(aesKey))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(ct), nil
}

func hmacMD5(key, data []byte) []byte {
	m := hmac.New(md5.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func sha1Sum(data []byte) []byte {
	s := sha1.Sum(data)
	return s[:]
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// encryptTelematicsValue encrypts one telematics.ini [remote] value:
// AES-128-ECB(key=HSAEYZ20H5000000, zero-padded UTF-8) -> base64.
func encryptTelematicsValue(s string) (string, error) {
	raw := []byte(s)
	n := ((len(raw) + 1 + aes.BlockSize - 1) / aes.BlockSize) * aes.BlockSize
	padded := make([]byte, n)
	copy(padded, raw)
	ct, err := aesECBRawEncrypt(telematicsConfigKey, padded)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ct), nil
}

func decryptTelematicsValue(b64 string) (string, error) {
	ct, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", err
	}
	pt, err := aesECBRawDecrypt(telematicsConfigKey, ct)
	if err != nil {
		return "", err
	}
	if i := strings.IndexByte(string(pt), 0); i >= 0 {
		pt = pt[:i]
	}
	return string(pt), nil
}
