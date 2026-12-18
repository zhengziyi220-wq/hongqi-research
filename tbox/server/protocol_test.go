package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func TestRootkeyVectors(t *testing.T) {
	// Unicorn-verified vector: rootkey dc0161... unwraps to AES key 001122...
	const rk = "dc0161bfae1198902df386280d23e7a887505ce30c9c24e270d8de1c86775851"
	key, err := deriveRootkeyAESKey(rk)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	if hex.EncodeToString(key) != "00112233445566778899aabbccddeeff" {
		t.Fatalf("unexpected key %x", key)
	}
	got, err := makeRootkeyHex(key)
	if err != nil {
		t.Fatalf("make: %v", err)
	}
	if got != rk {
		t.Fatalf("roundtrip rootkey mismatch: %s", got)
	}
	if _, err := deriveRootkeyAESKey("00"); err == nil {
		t.Fatal("expected invalid rootkey error")
	}
}

func TestTelematicsConfigCodec(t *testing.T) {
	// Known prod values from the T-Box analysis.
	cases := map[string]string{
		"fawtsp-tbox.faw.cn": "gMPWnhcLyrriF7p0odbA8hHZITuI0r3vVSaIdXteNsw=",
		"10.7.112.244":       "wwzELr4TPXuf8FVI5Bsbzg==",
		"1088":               "cHqCLkF1kxBNsNqWTmF6Cw==",
	}
	for plain, enc := range cases {
		dec, err := decryptTelematicsValue(enc)
		if err != nil || dec != plain {
			t.Fatalf("decrypt %q: got %q err %v", enc, dec, err)
		}
		// The original server ciphertext may contain non-zero bytes after the
		// hostname NUL; re-encryption is the canonical hostname+NUL+zero-padding
		// form, so round-trip rather than compare ciphertext for the hostname.
		got, err := encryptTelematicsValue(plain)
		if err != nil {
			t.Fatalf("encrypt %q: %v", plain, err)
		}
		dec2, err := decryptTelematicsValue(got)
		if err != nil || dec2 != plain {
			t.Fatalf("encrypt/decrypt %q: got %q err %v", plain, dec2, err)
		}
	}
}

func TestRootkeyFileLifecycle(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "data", "rootkey.conf")
	h1, k1, src, generated, err := loadRootkey("", "", file, testLogger())
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if !generated || src == "" || len(k1) != 16 {
		t.Fatalf("generated=%v src=%q keylen=%d", generated, src, len(k1))
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read generated file: %v", err)
	}
	if len(b) != 64 || string(b) != h1 {
		t.Fatalf("rootkey file len=%d content=%q", len(b), string(b))
	}
	h2, k2, _, generated2, err := loadRootkey("", "", file, testLogger())
	if err != nil || generated2 || h2 != h1 || !bytes.Equal(k1, k2) {
		t.Fatalf("reload: h2=%s gen2=%v err=%v", h2, generated2, err)
	}
	// Explicit rootkey wins over file.
	h3, k3, _, _, err := loadRootkey(testRootkey, "", file, testLogger())
	if err != nil || h3 != testRootkey || hex.EncodeToString(k3) != "00112233445566778899aabbccddeeff" {
		t.Fatalf("explicit rootkey: h3=%s k3=%x err=%v", h3, k3, err)
	}
}

func TestTimestampRoundtrip(t *testing.T) {
	want := time.Date(2026, 12, 18, 14, 35, 42, 123*int(time.Millisecond), time.Local)
	b := encodeTimeStamp(want)
	if got := hex.EncodeToString(b); got != "069324e8ea007b" {
		t.Fatalf("timestamp wire = %s", got)
	}
	got, err := decodeTimeStamp(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Year() != 2026 || got.Month() != 12 || got.Day() != 18 ||
		got.Hour() != 14 || got.Minute() != 35 || got.Second() != 42 || got.Nanosecond()/1e6 != 123 {
		t.Fatalf("decoded timestamp mismatch: %v", got)
	}
}

func TestFrameRoundtrip(t *testing.T) {
	key := mustHex(t, "00112233445566778899aabbccddeeff")
	payload := []byte("hello-tbox")
	for _, enc := range []bool{false, true} {
		f, err := encodeFrame(2, 1, payload, enc, key, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(f, framePrefix) || !bytes.HasSuffix(f, frameTrailer) {
			t.Fatal("frame prefix/trailer mismatch")
		}
		dec, err := decodeFrame(f, key)
		if err != nil {
			t.Fatalf("decode (enc=%v): %v", enc, err)
		}
		if dec.AID != 2 || dec.MID != 1 || dec.Encrypted != enc || !bytes.Equal(dec.Payload, payload) {
			t.Fatalf("decoded frame mismatch: %+v", dec)
		}
		// Tamper detection.
		bad := append([]byte(nil), f...)
		bad[30] ^= 1
		if _, err := decodeFrame(bad, key); err == nil {
			t.Fatal("expected sha1 error for tampered frame")
		}
	}
}

func TestFrameParser(t *testing.T) {
	f1, _ := encodeFrame(0, 1, []byte("aaa"), false, nil, 0, 0)
	f2, _ := encodeFrame(0, 2, []byte("bbbbbb"), false, nil, 0, 0)
	all := append(f1, f2...)
	p := &frameParser{}
	var frames [][]byte
	for i := 0; i < len(all); i += 3 {
		end := i + 3
		if end > len(all) {
			end = len(all)
		}
		chunk, err := p.Push(all[i:end])
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, chunk...)
	}
	if len(frames) != 2 || !bytes.Equal(frames[0], f1) || !bytes.Equal(frames[1], f2) {
		t.Fatalf("parser frames = %d", len(frames))
	}
}

func TestDataResponse(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 31, 32, 33, 48, 64, 127, 128, 255} {
		data := bytes.Repeat([]byte{0x5a}, n)
		dr, err := decodeDataResponse(encodeDataResponse(data))
		if err != nil {
			t.Fatalf("len %d: %v", n, err)
		}
		if !bytes.Equal(dr.Payload, data) {
			t.Fatalf("len %d payload mismatch", n)
		}
	}
}

func TestMessages(t *testing.T) {
	key := mustHex(t, "00112233445566778899aabbccddeeff")
	token := mustHex(t, "04a1b2c3d4")
	rootkeyKey := key

	// Auth signup / ready.
	apply := encodeAuthApplyUp(3, []byte("TBOX-SIM-TUID"))
	ai, err := parseAuthApplyUp(apply)
	if err != nil || ai.Manufacturer != 3 || ai.TUID != "TBOX-SIM-TUID" {
		t.Fatalf("AuthApplyUp: %+v %v", ai, err)
	}
	veh := vehicleDescriptor{
		VIN: "TESTVIN0000000001", IMEI: "860000000000001", ICCID: "89860000000000000001",
		IVISN: "IVI-SIM", TBoxSN: "TBOX-SIM",
	}
	descr := encodeVehicleDescriptor(veh)
	if len(descr) != 115 {
		t.Fatalf("descriptor len %d", len(descr))
	}
	pd, err := parseVehicleDescriptor(descr)
	if err != nil || pd.VIN != veh.VIN || pd.IMEI != veh.IMEI {
		t.Fatalf("descriptor parse: %+v %v", pd, err)
	}
	ready := encodeAuthReadyUp(nil, veh)
	if len(ready) != 122 {
		t.Fatalf("AuthReadyUp len %d", len(ready))
	}
	pr, err := parseAuthReadyUp(ready)
	if err != nil || pr.Vehicle.VIN != veh.VIN {
		t.Fatalf("AuthReadyUp parse: %+v %v", pr, err)
	}
	ack, err := encodeAuthReadyACKDown(nil, token)
	if err != nil || len(ack) != 12 {
		t.Fatalf("ACK len %d err %v", len(ack), err)
	}

	// AKeyDown / CTUp / CSDown / RSUp / SKeyDown.
	k1 := mustHex(t, "11111111111111111111111111111111")
	challenge := mustHex(t, "22222222222222222222222222222222")
	ak, err := encodeAKeyDown(nil, rootkeyKey, k1, challenge)
	if err != nil {
		t.Fatal(err)
	}
	akd, err := parseAKeyDown(ak, rootkeyKey)
	if err != nil || !bytes.Equal(akd.K1, k1) || !bytes.Equal(akd.Challenge, challenge) {
		t.Fatalf("AKeyDown: %v", err)
	}
	hmac16 := bytes.Repeat([]byte{0x33}, 16)
	ct, err := encodeCTUp(nil, k1, challenge, hmac16)
	if err != nil {
		t.Fatal(err)
	}
	ctd, err := parseCTUp(ct, k1)
	if err != nil || !bytes.Equal(ctd.Challenge, challenge) || !bytes.Equal(ctd.HMAC16, hmac16) {
		t.Fatalf("CTUp: %v", err)
	}
	cs, err := encodeCSDown(nil, k1, hmac16, 1)
	if err != nil {
		t.Fatal(err)
	}
	csd, err := parseCSDown(cs, k1)
	if err != nil || !bytes.Equal(csd.HMAC16, hmac16) || csd.Flag != 1 {
		t.Fatalf("CSDown: %v", err)
	}
	rsHmac := bytes.Repeat([]byte{0x44}, 16)
	rs, err := encodeRSUp(nil, rsHmac, 1)
	if err != nil {
		t.Fatal(err)
	}
	rsd, err := parseRSUp(rs)
	if err != nil || !bytes.Equal(rsd.HMAC16, rsHmac) || rsd.Flag != 1 {
		t.Fatalf("RSUp: %v", err)
	}
	sessionKey := bytes.Repeat([]byte{0x55}, 16)
	sk, err := encodeSKeyDown(nil, k1, sessionKey, rsHmac)
	if err != nil {
		t.Fatal(err)
	}
	skd, err := parseSKeyDown(sk, k1)
	if err != nil || !bytes.Equal(skd.SessionKey, sessionKey) {
		t.Fatalf("SKeyDown: %v", err)
	}
	check, _ := aesECBEncryptPad(sessionKey, rsHmac)
	if !bytes.Equal(skd.CheckEnc, check) {
		t.Fatal("SKeyDown check mismatch")
	}

	// RtCtrl + generic envelopes.
	tlv, err := encodeTLV([][2]byte{{1, 1}, {0x16, 24}})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := encodeRtCtrlCmdDown(nil, token, 1, 1, tlv)
	if err != nil {
		t.Fatal(err)
	}
	parsedCmd, err := parseRtCtrlCmdDown(cmd)
	if err != nil || parsedCmd.Source != 1 || len(parsedCmd.TLV) != 2 || parsedCmd.TLV[1] != [2]byte{0x16, 24} {
		t.Fatalf("RtCtrlCmdDown: %+v %v", parsedCmd, err)
	}
	notify, err := encodeRtCtrlNotifyUp(nil, token, 1, 0, []byte{0})
	if err != nil {
		t.Fatal(err)
	}
	pn, err := parseRtCtrlNotifyUp(notify)
	if err != nil || pn.Source != 1 || pn.Error != 0 || len(pn.Data) != 1 {
		t.Fatalf("RtCtrlNotifyUp: %+v %v", pn, err)
	}
	ack14, err := encodeRtCtrlAckDown(nil, token, 1)
	if err != nil || len(ack14) != 14 {
		t.Fatalf("ack14 len %d err %v", len(ack14), err)
	}
	if _, err := parseRtCtrlAckDown(ack14); err != nil {
		t.Fatal(err)
	}
	// Business command/notify/ack.
	genericCmd, err := encodeCommandPayload(nil, token, 2, 1, condBaseQuery)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := parseCommandPayload(genericCmd)
	if err != nil || pc.Source != 2 || !bytes.Equal(pc.Payload, condBaseQuery) {
		t.Fatalf("command payload: %+v %v", pc, err)
	}
	if q, err := parseCondQuery(pc.Payload); err != nil || q.Kind != 1 || q.Group != 0 {
		t.Fatalf("cond query: %+v %v", q, err)
	}
	genericNotify, err := encodeNotifyPayload(nil, token, 2, 0, []byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	pgn, err := parseNotifyPayload(genericNotify)
	if err != nil || pgn.Source != 2 || !bytes.Equal(pgn.Data, []byte{1, 2, 3}) {
		t.Fatalf("notify payload: %+v %v", pgn, err)
	}
	// Heartbeat / token+data / RtSet.
	hb := append(append([]byte{}, encodeTimeStamp(time.Now())...), token...)
	if _, err := parseHeartBeatUp(hb); err != nil {
		t.Fatal(err)
	}
	td, err := encodeTokenDataUp(nil, token, []byte{9, 8})
	if err != nil {
		t.Fatal(err)
	}
	ptd, err := parseTokenDataUp(td)
	if err != nil || !bytes.Equal(ptd.Data, []byte{9, 8}) {
		t.Fatalf("tokenData: %v", err)
	}
	pairs, err := decodeRtSetPairs([]byte{2, 0, 0x10, 0x0c, 0x20})
	if err != nil || len(pairs) != 2 || pairs[1] != [2]byte{0x0c, 0x20} {
		t.Fatalf("RtSet pairs: %+v %v", pairs, err)
	}
}

func TestCertMessages(t *testing.T) {
	vin := "TESTVIN0000000001"
	ai := bytes.Repeat([]byte{0x41}, 26)
	up, err := encodeCertReqIDVerifUp(nil, vin, ai, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := parseCertReqIDVerifUp(up)
	if err != nil || p.VIN != vin || !bytes.Equal(p.ActiveInfo, ai) {
		t.Fatalf("CertReqIdVerifUp: %+v %v", p, err)
	}
	r, err := encodeCertReqIDVerifResultDown(nil, 0)
	if err != nil || len(r) != 9 {
		t.Fatalf("result len %d err %v", len(r), err)
	}
	if _, err := assertCertResult(t, r, false, 0); err != nil {
		t.Fatal(err)
	}
	cr, err := encodeCertReqResultDown(nil, 0, []byte{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	pr, err := parseCertResultDown(cr, true)
	if err != nil || pr.Error != 0 || !bytes.Equal(pr.Data, []byte{1, 2}) {
		t.Fatalf("CertReqResultDown: %+v %v", pr, err)
	}
	// CertReqUp: T-Box sends ts + empty Data_Response = 8 bytes.
	cq := append([]byte{}, encodeTimeStamp(time.Now())...)
	cq = append(cq, encodeDataResponse(nil)...)
	if len(cq) != 8 {
		t.Fatalf("CertReqUp len %d", len(cq))
	}
	if _, data, err := parseCertReqUp(cq); err != nil || len(data) != 0 {
		t.Fatalf("CertReqUp parse: %v", err)
	}
}

func assertCertResult(t *testing.T, b []byte, withData bool, wantErr byte) (*notifyUp, error) {
	t.Helper()
	got, err := parseCertResultDown(b, withData)
	if err == nil && got.Error != wantErr {
		t.Fatalf("error = %d, want %d", got.Error, wantErr)
	}
	return got, err
}
