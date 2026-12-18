package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

// T-Box <-> TSP protocol, reverse-engineered from Telematics 7905811-CF614003_T.
// Lab/bench only; this is not an official FAW protocol implementation.

var (
	framePrefix  = []byte{0x7d, 0x6e, 0x2c, 0x5f}
	frameTrailer = []byte{0x0d, 0x0c, 0x55, 0x4f}
)

const maxFrameSize = 1 << 20

var errNeedMore = errors.New("need more data")

// AIDs.
const (
	aidAuth      byte = 0
	aidHeartbeat byte = 1
	aidRtCtrl    byte = 2
	aidCond      byte = 3
	aidRtSet     byte = 4
	aidRootKey   byte = 5
	aidUpgrade   byte = 6
	aidEmergency byte = 7
	aidVehCond   byte = 8
	aidLocation  byte = 9
	aidAlarm     byte = 10
	aidDiag      byte = 11
	aidCertReq   byte = 20
	aidCertID    byte = 21
)

// MIDs (qualified by AID where needed).
const (
	midAuthApplyUp        byte = 1
	midAKeyDown           byte = 2
	midCTUp               byte = 3
	midCSDown             byte = 4
	midRSUp               byte = 5
	midSKeyDown           byte = 6
	midAuthReadyUp        byte = 7
	midAuthReadyACKDown   byte = 8
	midHeartbeatUp        byte = 1
	midRtCtrlCmdDown      byte = 1
	midRtCtrlNotifyUp     byte = 2
	midRtCtrlAckDown      byte = 3
	midCondInquiryCmdDown byte = 1
	midCondInquiryNotify  byte = 2
	midCondAckDown        byte = 3
	midRtSetCmdDown       byte = 1
	midRtSetNotifyUp      byte = 2
	midRtSetAckDown       byte = 3
	midLocationCmdDown    byte = 1
	midLocationNotifyUp   byte = 2
	midLocationAckDown    byte = 3
	midDiagRequestDown    byte = 1
	midDiagResponseUp     byte = 2
	midDiagAckDown        byte = 3
	midCertReqIDVerifUp   byte = 1
	midCertReqIDVerifDown byte = 2
	midCertReqUp          byte = 3
	midCertReqResultDown  byte = 4
	midCertIDVerifUp      byte = 1
	midCertIDVerifDown    byte = 2
)

// RtCtrl TLV types (TaskManager::rtCtrlRequest).
const (
	ctrlLock        byte = 0x01
	ctrlLamp0       byte = 0x02
	ctrlLamp1       byte = 0x03
	ctrlCarLocation byte = 0x04
	ctrlLight       byte = 0x05
	ctrlTrunk       byte = 0x06
	ctrlACPowerOn   byte = 0x14
	ctrlACPowerOff  byte = 0x15
	ctrlACTemp      byte = 0x16
	ctrlACAirflow   byte = 0x17
	ctrlACModeA     byte = 0x18
	ctrlACModeB     byte = 0x19
	ctrlACDefrost   byte = 0x1a
	ctrlACRearDef   byte = 0x1b
	ctrlEngine      byte = 0x1e
	ctrlSeatDriver  byte = 0x28
	ctrlSeatPass    byte = 0x29
)

var (
	condBaseQuery        = []byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x00}
	defaultLocationQuery = []byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00}
)

type frame struct {
	AID        byte
	MID        byte
	Encrypted  bool
	Payload    []byte
	RawPayload []byte
	Header     []byte
	Prefix     []byte
	Trailer    []byte
	Total      int
}

type frameParser struct {
	buf []byte
}

func (p *frameParser) Push(chunk []byte) ([][]byte, error) {
	p.buf = append(p.buf, chunk...)
	var frames [][]byte
	for {
		if len(p.buf) < 29 {
			break
		}
		total, err := frameLength(p.buf)
		if err != nil {
			if errors.Is(err, errNeedMore) {
				break
			}
			return frames, err
		}
		if len(p.buf) < total {
			break
		}
		pkt := append([]byte(nil), p.buf[:total]...)
		frames = append(frames, pkt)
		p.buf = p.buf[total:]
	}
	if len(p.buf) > maxFrameSize {
		return frames, fmt.Errorf("frame buffer too large: %d", len(p.buf))
	}
	return frames, nil
}

func frameLength(buf []byte) (int, error) {
	if len(buf) < 29 {
		return 0, errNeedMore
	}
	var appLen int
	if buf[26]&0xf0 == 0x20 {
		appLen = int(buf[27])<<8 | int(buf[28])
	} else {
		appLen = int(buf[28])
	}
	if appLen < 5 {
		return 0, fmt.Errorf("invalid app header length %d", appLen)
	}
	total := 28 + appLen
	if total > maxFrameSize {
		return 0, fmt.Errorf("frame too large: %d", total)
	}
	return total, nil
}

func encodeFrame(aid, mid byte, payload []byte, encrypted bool, key []byte, flags0, flags1 byte) ([]byte, error) {
	body := payload
	if encrypted {
		if len(key) < 16 {
			return nil, errors.New("encrypted frame without key")
		}
		var err error
		body, err = aesECBEncryptPad(key, payload)
		if err != nil {
			return nil, err
		}
	}
	appLen := len(body) + 5
	hdr := make([]byte, 5)
	hdr[0] = (aid&0x3f)<<2 | (flags0 & 0x03)
	hdr[1] = (mid&0x1f)<<3 | flags1&0x03
	if encrypted {
		hdr[1] |= 0x04
	}
	if appLen > 0xff {
		hdr[2] = 0x21
		hdr[3] = byte(appLen >> 8)
		hdr[4] = byte(appLen)
	} else {
		hdr[2] = 0x01
		hdr[3] = 0
		hdr[4] = byte(appLen)
	}
	digest := sha1Sum(append(append([]byte(nil), hdr...), body...))
	out := make([]byte, 0, 4+20+5+len(body)+4)
	out = append(out, framePrefix...)
	out = append(out, digest...)
	out = append(out, hdr...)
	out = append(out, body...)
	out = append(out, frameTrailer...)
	return out, nil
}

func decodeFrame(buf []byte, key []byte) (*frame, error) {
	if len(buf) < 33 {
		return nil, fmt.Errorf("frame too short: %d", len(buf))
	}
	total, err := frameLength(buf)
	if err != nil {
		return nil, err
	}
	if len(buf) < total {
		return nil, fmt.Errorf("frame truncated: %d/%d", len(buf), total)
	}
	pkt := buf[:total]
	appLen := total - 28
	digest := pkt[4:24]
	hdr := pkt[24:29]
	body := pkt[29 : 24+appLen]
	trailer := pkt[24+appLen : total]
	if !bytes.Equal(sha1Sum(pkt[24:24+appLen]), digest) {
		return nil, errors.New("sha1 mismatch")
	}
	aid := hdr[0] >> 2
	mid := hdr[1] >> 3
	encrypted := hdr[1]&0x04 != 0
	payload := body
	if encrypted {
		if len(key) < 16 {
			return nil, errors.New("encrypted frame but no session key")
		}
		payload, err = aesECBDecryptUnpad(key, body)
		if err != nil {
			return nil, err
		}
	}
	return &frame{
		AID: aid, MID: mid, Encrypted: encrypted,
		Payload: payload, RawPayload: body,
		Header: hdr, Prefix: pkt[:4], Trailer: trailer, Total: total,
	}, nil
}

// Time_Stamp (7 bytes, Time_Stamp::encode/decode).
func encodeTimeStamp(t time.Time) []byte {
	y := t.Year() - 1900
	m := int(t.Month())
	d := t.Day()
	h := t.Hour()
	mi := t.Minute()
	s := t.Second()
	ms := t.Nanosecond() / int(time.Millisecond)
	obj4 := ((y + 0xa6) & 0x3f) | (((m >> 2) & 3) << 6)
	obj5 := (m & 3) | ((d & 0x1f) << 2) | (((h >> 4) & 1) << 7)
	obj6 := (h & 0xf) | (((mi >> 2) & 0xf) << 4)
	obj7 := (mi & 3) | ((s & 0x3f) << 2)
	w1 := ((obj4 >> 6) | ((obj4 & 0x3f) << 2)) & 0xff
	w2 := ((((obj5 & 0x7f) >> 2) << 1) + ((obj5 & 0x03) << 6) + tern(obj5&0x80 != 0, 1, 0)) & 0xff
	w3 := ((obj6 >> 4) | ((obj6 & 0x0f) << 4)) & 0xff
	w4 := ((obj7 >> 2) | ((obj7 & 0x03) << 6)) & 0xff
	return []byte{6, byte(w1), byte(w2), byte(w3), byte(w4), byte(ms >> 8), byte(ms)}
}

func decodeTimeStamp(buf []byte) (time.Time, error) {
	if len(buf) < 7 {
		return time.Time{}, errors.New("timestamp must be 7 bytes")
	}
	w1, w2, w3, w4 := int(buf[1]), int(buf[2]), int(buf[3]), int(buf[4])
	obj4 := ((w1 >> 2) & 0x3f) | ((w1 & 3) << 6)
	obj5 := ((w2 >> 6) & 3) | (((w2 >> 1) & 0x1f) << 2) | ((w2 & 1) << 7)
	obj6 := ((w3 >> 4) & 0x0f) | ((w3 & 0x0f) << 4)
	obj7 := ((w4 >> 6) & 3) | ((w4 & 0x3f) << 2)
	year := 1900 + ((obj4 & 0x3f) + 0x5a)
	month := (obj5 & 3) | ((obj4 >> 6) << 2)
	day := (obj5 >> 2) & 0x1f
	hour := (obj6 & 0x0f) | ((obj5 >> 7) << 4)
	minute := (obj7 & 3) | ((obj6 >> 4) << 2)
	second := obj7 >> 2
	ms := (int(buf[5]) << 8) | int(buf[6])
	return time.Date(year, time.Month(month), day, hour, minute, second, ms*int(time.Millisecond), time.Local), nil
}

func tern(cond bool, a, b int) int {
	if cond {
		return a
	}
	return b
}

// Primitive elements.
func encodeDataResponse(payload []byte) []byte {
	n := len(payload)
	if n < 0x20 {
		return append([]byte{byte(n & 0x1f)}, payload...)
	}
	return append([]byte{byte(0x20 | ((n >> 7) & 0x1f)), byte(n & 0x7f)}, payload...)
}

func decodeDataResponse(buf []byte) (*dataResponse, error) {
	if len(buf) < 1 {
		return nil, errors.New("Data_Response too short")
	}
	two := buf[0]&0x20 != 0
	off := 1
	if two {
		off = 2
	}
	if len(buf) < off {
		return nil, errors.New("Data_Response header truncated")
	}
	return &dataResponse{Raw: buf, Header: buf[:off], Payload: buf[off:]}, nil
}

type dataResponse struct {
	Raw     []byte
	Header  []byte
	Payload []byte
}

func encodeAuthToken(token []byte) ([]byte, error) {
	if len(token) > 31 {
		return nil, errors.New("AuthToken too long")
	}
	return append([]byte{byte(len(token) & 0x1f)}, token...), nil
}

func decodeAuthToken(buf []byte) (*authToken, error) {
	if len(buf) != 5 {
		return nil, fmt.Errorf("AuthToken must be 5 bytes, got %d", len(buf))
	}
	return &authToken{Raw: buf, Token: buf[1:], Flags: buf[0]}, nil
}

type authToken struct {
	Raw   []byte
	Token []byte
	Flags byte
}

func encodeSource(val byte) []byte { return []byte{0x00, val} }

func encodeManufacturer(val byte) []byte { return []byte{0x00, val} }

func encodeTUIdentifier(tuid []byte) []byte {
	return append([]byte{byte(len(tuid))}, tuid...)
}

type vehicleDescriptor struct {
	Header []byte `json:"-"`
	VIN    string `json:"vin"`
	IMEI   string `json:"imei"`
	ICCID  string `json:"iccid"`
	IVISN  string `json:"iviSn"`
	TBoxSN string `json:"tboxSn"`
	Extra  []byte `json:"-"`
}

func encodeVehicleDescriptor(v vehicleDescriptor) []byte {
	fix := func(s string, n int) []byte {
		b := []byte(strings.ReplaceAll(s, "\x00", ""))
		o := make([]byte, n)
		copy(o, b)
		return o
	}
	extra := v.Extra
	if extra == nil {
		extra = []byte{0x30}
	}
	fields := append([]byte{}, fix(v.VIN, 17)...)
	fields = append(fields, fix(v.IMEI, 15)...)
	fields = append(fields, fix(v.ICCID, 20)...)
	fields = append(fields, fix(v.IVISN, 30)...)
	fields = append(fields, fix(v.TBoxSN, 30)...)
	total := len(fields) + len(extra)
	hdr := []byte{byte(total >> 7), byte(total & 0x7f)}
	out := append(hdr, fields...)
	out = append(out, extra...)
	return out
}

func parseVehicleDescriptor(buf []byte) (*vehicleDescriptor, error) {
	if len(buf) < 0x73 {
		return nil, fmt.Errorf("Vehicle_Descriptor too short: %d", len(buf))
	}
	s := func(a, b int) string {
		return strings.TrimRight(string(buf[a:b]), "\x00")
	}
	return &vehicleDescriptor{
		Header: append([]byte(nil), buf[:2]...),
		VIN:    s(2, 19), IMEI: s(19, 34), ICCID: s(34, 54),
		IVISN: s(54, 84), TBoxSN: s(84, 114),
		Extra: append([]byte(nil), buf[114:]...),
	}, nil
}

type authApplyUpInfo struct {
	Manufacturer byte
	TUID         string
	Raw          []byte
}

func encodeAuthApplyUp(manufacturer byte, tuid []byte) []byte {
	out := append(encodeManufacturer(manufacturer), encodeTUIdentifier(tuid)...)
	return out
}

func parseAuthApplyUp(payload []byte) (*authApplyUpInfo, error) {
	if len(payload) < 4 {
		return nil, errors.New("AuthApplyUp too short")
	}
	return &authApplyUpInfo{
		Manufacturer: payload[1],
		TUID:         strings.TrimRight(string(payload[3:]), "\x00"),
		Raw:          payload,
	}, nil
}

type authReadyUpInfo struct {
	Timestamp []byte
	Vehicle   *vehicleDescriptor
	Raw       []byte
}

func encodeAuthReadyUp(ts []byte, v vehicleDescriptor) []byte {
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	return append(append([]byte(nil), ts...), encodeVehicleDescriptor(v)...)
}

func parseAuthReadyUp(payload []byte) (*authReadyUpInfo, error) {
	if len(payload) < 0x7a {
		return nil, fmt.Errorf("AuthReadyUp too short: %d", len(payload))
	}
	v, err := parseVehicleDescriptor(payload[7:])
	if err != nil {
		return nil, err
	}
	return &authReadyUpInfo{Timestamp: payload[:7], Vehicle: v, Raw: payload}, nil
}

func encodeAuthReadyACKDown(ts, authToken []byte) ([]byte, error) {
	if len(authToken) != 5 {
		return nil, errors.New("authToken must be 5 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	return append(append([]byte(nil), ts...), authToken...), nil
}

func encodeAKeyDown(ts, rootkeyAESKey, k1, challenge []byte) ([]byte, error) {
	if len(k1) != 16 {
		return nil, errors.New("k1 must be 16 bytes")
	}
	if len(challenge) != 16 {
		return nil, errors.New("challenge must be 16 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	encK1, err := aesECBEncryptPad(rootkeyAESKey, k1)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(nil), ts...), encodeDataResponse(append(encK1, challenge...))...), nil
}

type aKeyDownInfo struct {
	Timestamp []byte
	K1        []byte
	Challenge []byte
	Raw       []byte
}

func parseAKeyDown(payload, rootkeyAESKey []byte) (*aKeyDownInfo, error) {
	if len(payload) < 7 {
		return nil, errors.New("AKeyDown too short")
	}
	dr, err := decodeDataResponse(payload[7:])
	if err != nil {
		return nil, err
	}
	if len(dr.Payload) != 48 {
		return nil, fmt.Errorf("AKeyDown data len %d, expected 48", len(dr.Payload))
	}
	k1, err := aesECBDecryptUnpad(rootkeyAESKey, dr.Payload[:32])
	if err != nil {
		return nil, err
	}
	return &aKeyDownInfo{Timestamp: payload[:7], K1: k1, Challenge: append([]byte(nil), dr.Payload[32:48]...), Raw: payload}, nil
}

func encodeCTUp(ts, k1, challenge, hmac16 []byte) ([]byte, error) {
	if len(challenge) == 0 {
		return nil, errors.New("challenge empty")
	}
	if len(hmac16) != 16 {
		return nil, errors.New("hmac16 must be 16 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	encChallenge, err := aesECBEncryptPad(k1, challenge)
	if err != nil {
		return nil, err
	}
	body := append(encChallenge, hmac16...)
	return append(append([]byte(nil), ts...), encodeDataResponse(body)...), nil
}

type ctUpInfo struct {
	Timestamp []byte
	Challenge []byte
	HMAC16    []byte
	Raw       []byte
}

func parseCTUp(payload, k1 []byte) (*ctUpInfo, error) {
	if len(payload) < 7 {
		return nil, errors.New("CTUp too short")
	}
	dr, err := decodeDataResponse(payload[7:])
	if err != nil {
		return nil, err
	}
	if len(dr.Payload) != 48 {
		return nil, fmt.Errorf("CTUp data len %d, expected 48", len(dr.Payload))
	}
	challenge, err := aesECBDecryptUnpad(k1, dr.Payload[:32])
	if err != nil {
		return nil, err
	}
	return &ctUpInfo{Timestamp: payload[:7], Challenge: challenge, HMAC16: append([]byte(nil), dr.Payload[32:48]...), Raw: payload}, nil
}

func encodeCSDown(ts, k1, ctHmac16 []byte, flag byte) ([]byte, error) {
	if len(ctHmac16) != 16 {
		return nil, errors.New("ctHmac16 must be 16 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	encHMAC, err := aesECBEncryptPad(k1, ctHmac16)
	if err != nil {
		return nil, err
	}
	body := append(encHMAC, flag)
	return append(append([]byte(nil), ts...), encodeDataResponse(body)...), nil
}

type csDownInfo struct {
	Timestamp []byte
	HMAC16    []byte
	Flag      byte
	Raw       []byte
}

func parseCSDown(payload, k1 []byte) (*csDownInfo, error) {
	if len(payload) < 7 {
		return nil, errors.New("CSDown too short")
	}
	dr, err := decodeDataResponse(payload[7:])
	if err != nil {
		return nil, err
	}
	if len(dr.Payload) != 33 {
		return nil, fmt.Errorf("CSDown data len %d, expected 33", len(dr.Payload))
	}
	hmac, err := aesECBDecryptUnpad(k1, dr.Payload[:32])
	if err != nil {
		return nil, err
	}
	return &csDownInfo{Timestamp: payload[:7], HMAC16: hmac, Flag: dr.Payload[32], Raw: payload}, nil
}

func encodeRSUp(ts, hmac16 []byte, flag byte) ([]byte, error) {
	if len(hmac16) != 16 {
		return nil, errors.New("rsUp hmac16 must be 16 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	body := append(append([]byte(nil), hmac16...), flag)
	return append(append([]byte(nil), ts...), encodeDataResponse(body)...), nil
}

type rsUpInfo struct {
	Timestamp []byte
	HMAC16    []byte
	Flag      byte
	Raw       []byte
}

func parseRSUp(payload []byte) (*rsUpInfo, error) {
	if len(payload) < 7 {
		return nil, errors.New("RSUp too short")
	}
	dr, err := decodeDataResponse(payload[7:])
	if err != nil {
		return nil, err
	}
	if len(dr.Payload) != 17 {
		return nil, fmt.Errorf("RSUp data len %d, expected 17", len(dr.Payload))
	}
	return &rsUpInfo{Timestamp: payload[:7], HMAC16: append([]byte(nil), dr.Payload[:16]...), Flag: dr.Payload[16], Raw: payload}, nil
}

func encodeSKeyDown(ts, k1, sessionKey16, rsHmac16 []byte) ([]byte, error) {
	if len(sessionKey16) != 16 {
		return nil, errors.New("session key must be 16 bytes")
	}
	if len(rsHmac16) != 16 {
		return nil, errors.New("rs hmac must be 16 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	encSession, err := aesECBEncryptPad(k1, sessionKey16)
	if err != nil {
		return nil, err
	}
	encCheck, err := aesECBEncryptPad(sessionKey16, rsHmac16)
	if err != nil {
		return nil, err
	}
	body := append(encSession, encCheck...)
	return append(append([]byte(nil), ts...), encodeDataResponse(body)...), nil
}

type sKeyDownInfo struct {
	Timestamp  []byte
	SessionKey []byte
	CheckEnc   []byte
	Raw        []byte
}

func parseSKeyDown(payload, k1 []byte) (*sKeyDownInfo, error) {
	if len(payload) < 7 {
		return nil, errors.New("SKeyDown too short")
	}
	dr, err := decodeDataResponse(payload[7:])
	if err != nil {
		return nil, err
	}
	if len(dr.Payload) != 64 {
		return nil, fmt.Errorf("SKeyDown data len %d, expected 64", len(dr.Payload))
	}
	sessionKey, err := aesECBDecryptUnpad(k1, dr.Payload[:32])
	if err != nil {
		return nil, err
	}
	return &sKeyDownInfo{
		Timestamp: payload[:7], SessionKey: sessionKey,
		CheckEnc: append([]byte(nil), dr.Payload[32:64]...), Raw: payload,
	}, nil
}

// Service_Request / TLV.
func encodeServiceRequest(typ byte, payload []byte) []byte {
	if len(payload) < 0x20 {
		out := []byte{0x20, byte(len(payload) + 1), typ}
		return append(out, payload...)
	}
	out := []byte{byte((len(payload) + 1) & 0x1f), typ}
	return append(out, payload...)
}

type serviceRequest struct {
	Type      byte
	Payload   []byte
	Raw       []byte
	HeaderLen int
}

func decodeServiceRequest(buf []byte) (*serviceRequest, error) {
	if len(buf) < 3 {
		return nil, errors.New("Service_Request too short")
	}
	if buf[0]&0x20 == 0 {
		if len(buf) < 2 {
			return nil, errors.New("Service_Request too short")
		}
		return &serviceRequest{Type: buf[1], Payload: buf[2:], Raw: buf, HeaderLen: 1}, nil
	}
	return &serviceRequest{Type: buf[2], Payload: buf[3:], Raw: buf, HeaderLen: 2}, nil
}

func encodeTLV(pairs [][2]byte) ([]byte, error) {
	if len(pairs) > 255 {
		return nil, errors.New("too many TLV pairs")
	}
	out := []byte{byte(len(pairs))}
	for _, p := range pairs {
		out = append(out, p[0], p[1])
	}
	return out, nil
}

func decodeTLV(buf []byte) ([][2]byte, error) {
	if len(buf) < 1 {
		return nil, errors.New("empty TLV")
	}
	n := int(buf[0])
	if len(buf) < 1+2*n {
		return nil, fmt.Errorf("TLV truncated: %d < %d", len(buf), 1+2*n)
	}
	pairs := make([][2]byte, 0, n)
	for i := 0; i < n; i++ {
		pairs = append(pairs, [2]byte{buf[1+2*i], buf[2+2*i]})
	}
	return pairs, nil
}

func encodeRtCtrlCmdDown(ts, authToken []byte, source, serviceType byte, tlv []byte) ([]byte, error) {
	if len(authToken) != 5 {
		return nil, errors.New("authToken must be 5 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	out := append([]byte{}, ts...)
	out = append(out, authToken...)
	out = append(out, encodeSource(source)...)
	out = append(out, encodeServiceRequest(serviceType, tlv)...)
	return out, nil
}

type rtCtrlCmd struct {
	Timestamp   []byte
	AuthToken   []byte
	Source      byte
	ServiceType byte
	TLV         [][2]byte
	Raw         []byte
}

func parseRtCtrlCmdDown(payload []byte) (*rtCtrlCmd, error) {
	if len(payload) < 17 {
		return nil, errors.New("RtCtrlCmdDown too short")
	}
	sr, err := decodeServiceRequest(payload[14:])
	if err != nil {
		return nil, err
	}
	tlv, err := decodeTLV(sr.Payload)
	if err != nil {
		return nil, err
	}
	return &rtCtrlCmd{
		Timestamp: payload[:7], AuthToken: append([]byte(nil), payload[7:12]...),
		Source: payload[13], ServiceType: sr.Type, TLV: tlv, Raw: payload,
	}, nil
}

func encodeRtCtrlAckDown(ts, authToken []byte, source byte) ([]byte, error) {
	if len(authToken) != 5 {
		return nil, errors.New("authToken must be 5 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	out := append([]byte{}, ts...)
	out = append(out, authToken...)
	out = append(out, encodeSource(source)...)
	return out, nil
}

func parseRtCtrlAckDown(payload []byte) (*notifyUp, error) {
	if len(payload) != 14 {
		return nil, fmt.Errorf("RtCtrlAckDown len %d, expected 14", len(payload))
	}
	return &notifyUp{Timestamp: payload[:7], AuthToken: append([]byte(nil), payload[7:12]...), Source: payload[13], Raw: payload}, nil
}

type notifyUp struct {
	Timestamp []byte
	AuthToken []byte
	Source    byte
	Error     byte
	Data      []byte
	Raw       []byte
}

func parseRtCtrlNotifyUp(payload []byte) (*notifyUp, error) {
	if len(payload) < 17 {
		return nil, errors.New("RtCtrlNotifyUp too short")
	}
	dr, err := decodeDataResponse(payload[16:])
	if err != nil {
		return nil, err
	}
	return &notifyUp{
		Timestamp: payload[:7], AuthToken: append([]byte(nil), payload[7:12]...),
		Source: payload[13], Error: payload[15],
		Data: append([]byte(nil), dr.Payload...), Raw: payload,
	}, nil
}

func encodeRtCtrlNotifyUp(ts, authToken []byte, source, errCode byte, data []byte) ([]byte, error) {
	if len(authToken) != 5 {
		return nil, errors.New("authToken must be 5 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	out := append([]byte{}, ts...)
	out = append(out, authToken...)
	out = append(out, encodeSource(source)...)
	out = append(out, 0x00, errCode)
	out = append(out, encodeDataResponse(data)...)
	return out, nil
}

// Generic CmdDown / NotifyUp / AckDown envelopes for Cond/RtSet/Location/Diag.
func encodeCommandPayload(ts, authToken []byte, source, serviceType byte, payload []byte) ([]byte, error) {
	if len(authToken) != 5 {
		return nil, errors.New("authToken must be 5 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	out := append([]byte{}, ts...)
	out = append(out, authToken...)
	out = append(out, encodeSource(source)...)
	out = append(out, encodeServiceRequest(serviceType, payload)...)
	return out, nil
}

type commandPayload struct {
	Timestamp   []byte
	AuthToken   []byte
	Source      byte
	ServiceType byte
	Payload     []byte
	Raw         []byte
}

func parseCommandPayload(payload []byte) (*commandPayload, error) {
	if len(payload) < 17 {
		return nil, errors.New("command payload too short")
	}
	sr, err := decodeServiceRequest(payload[14:])
	if err != nil {
		return nil, err
	}
	return &commandPayload{
		Timestamp: payload[:7], AuthToken: append([]byte(nil), payload[7:12]...),
		Source: payload[13], ServiceType: sr.Type, Payload: sr.Payload, Raw: payload,
	}, nil
}

func encodeNotifyPayload(ts, authToken []byte, source, errCode byte, data []byte) ([]byte, error) {
	if len(authToken) != 5 {
		return nil, errors.New("authToken must be 5 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	out := append([]byte{}, ts...)
	out = append(out, authToken...)
	out = append(out, encodeSource(source)...)
	out = append(out, 0x00, errCode)
	out = append(out, encodeDataResponse(data)...)
	return out, nil
}

func parseNotifyPayload(payload []byte) (*notifyUp, error) {
	if len(payload) < 17 {
		return nil, errors.New("notify payload too short")
	}
	dr, err := decodeDataResponse(payload[16:])
	if err != nil {
		return nil, err
	}
	return &notifyUp{
		Timestamp: payload[:7], AuthToken: append([]byte(nil), payload[7:12]...),
		Source: payload[13], Error: payload[15],
		Data: append([]byte(nil), dr.Payload...), Raw: payload,
	}, nil
}

func encodeAckPayload(ts, authToken []byte, source byte) ([]byte, error) {
	if len(authToken) != 5 {
		return nil, errors.New("authToken must be 5 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	out := append([]byte{}, ts...)
	out = append(out, authToken...)
	out = append(out, encodeSource(source)...)
	return out, nil
}

func parseAckPayload(payload []byte) (*notifyUp, error) {
	if len(payload) != 14 {
		return nil, fmt.Errorf("ack payload len %d, expected 14", len(payload))
	}
	return &notifyUp{Timestamp: payload[:7], AuthToken: append([]byte(nil), payload[7:12]...), Source: payload[13], Raw: payload}, nil
}

func encodeTokenDataUp(ts, authToken []byte, data []byte) ([]byte, error) {
	if len(authToken) != 5 {
		return nil, errors.New("authToken must be 5 bytes")
	}
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	out := append([]byte{}, ts...)
	out = append(out, authToken...)
	out = append(out, encodeDataResponse(data)...)
	return out, nil
}

type tokenDataUp struct {
	Timestamp []byte
	AuthToken []byte
	Data      []byte
	Raw       []byte
}

func parseTokenDataUp(payload []byte) (*tokenDataUp, error) {
	if len(payload) < 13 {
		return nil, errors.New("token+data payload too short")
	}
	dr, err := decodeDataResponse(payload[12:])
	if err != nil {
		return nil, err
	}
	return &tokenDataUp{
		Timestamp: payload[:7], AuthToken: append([]byte(nil), payload[7:12]...),
		Data: append([]byte(nil), dr.Payload...), Raw: payload,
	}, nil
}

type heartbeatUp struct {
	Timestamp []byte
	AuthToken []byte
	Raw       []byte
}

func parseHeartBeatUp(payload []byte) (*heartbeatUp, error) {
	if len(payload) != 12 {
		return nil, fmt.Errorf("HeartBeatUp len %d, expected 12", len(payload))
	}
	return &heartbeatUp{Timestamp: payload[:7], AuthToken: append([]byte(nil), payload[7:12]...), Raw: payload}, nil
}

func encodeRtSetPairs(pairs [][2]byte) ([]byte, error) {
	if len(pairs) > 255 {
		return nil, errors.New("too many RtSet pairs")
	}
	out := []byte{byte(len(pairs))}
	for _, p := range pairs {
		out = append(out, p[0], p[1])
	}
	return out, nil
}

func decodeRtSetPairs(buf []byte) ([][2]byte, error) {
	if len(buf) < 1 {
		return nil, errors.New("empty RtSet payload")
	}
	n := int(buf[0])
	if len(buf) < 1+2*n {
		return nil, errors.New("RtSet payload truncated")
	}
	pairs := make([][2]byte, 0, n)
	for i := 0; i < n; i++ {
		pairs = append(pairs, [2]byte{buf[1+2*i], buf[2+2*i]})
	}
	return pairs, nil
}

func encodeCondQuery(group, kind uint16, data []byte) []byte {
	hdr := make([]byte, 6)
	binary.BigEndian.PutUint16(hdr[0:2], group)
	binary.BigEndian.PutUint16(hdr[2:4], kind)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(data)))
	return append(hdr, data...)
}

type condQuery struct {
	Group uint16
	Kind  uint16
	Data  []byte
	Raw   []byte
}

func parseCondQuery(buf []byte) (*condQuery, error) {
	if len(buf) < 6 {
		return nil, errors.New("Cond query too short")
	}
	group := binary.BigEndian.Uint16(buf[0:2])
	kind := binary.BigEndian.Uint16(buf[2:4])
	n := int(binary.BigEndian.Uint16(buf[4:6]))
	if len(buf) != 6+n {
		return nil, fmt.Errorf("Cond query length mismatch: %d != %d", len(buf), 6+n)
	}
	return &condQuery{Group: group, Kind: kind, Data: buf[6:], Raw: buf}, nil
}

// Certificate / PKI messages.
type certReqIDVerifUp struct {
	Timestamp  []byte
	VIN        string
	ActiveInfo []byte
	Extra      []byte
	Raw        []byte
}

func encodeCertReqIDVerifUp(ts []byte, vin string, activeInfo, extra []byte) ([]byte, error) {
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	v := make([]byte, 17)
	copy(v, []byte(strings.ReplaceAll(vin, "\x00", "")))
	ai := make([]byte, 26)
	copy(ai, activeInfo)
	data := append(v, ai...)
	data = append(data, extra...)
	out := append([]byte{}, ts...)
	out = append(out, encodeDataResponse(data)...)
	return out, nil
}

func parseCertReqIDVerifUp(payload []byte) (*certReqIDVerifUp, error) {
	if len(payload) < 9 {
		return nil, errors.New("CertReqIdVerifUp too short")
	}
	dr, err := decodeDataResponse(payload[7:])
	if err != nil {
		return nil, err
	}
	if len(dr.Payload) < 43 {
		return nil, fmt.Errorf("CertReqIdVerifUp data len %d, expected >=43", len(dr.Payload))
	}
	return &certReqIDVerifUp{
		Timestamp:  payload[:7],
		VIN:        strings.TrimRight(string(dr.Payload[:17]), "\x00"),
		ActiveInfo: append([]byte(nil), dr.Payload[17:43]...),
		Extra:      append([]byte(nil), dr.Payload[43:]...),
		Raw:        payload,
	}, nil
}

func parseCertReqUp(payload []byte) ([]byte, []byte, error) {
	if len(payload) < 8 {
		return nil, nil, errors.New("CertReqUp too short")
	}
	var data []byte
	if len(payload) > 8 {
		dr, err := decodeDataResponse(payload[7:])
		if err != nil {
			return nil, nil, err
		}
		data = append([]byte(nil), dr.Payload...)
	}
	return payload[:7], data, nil
}

// encodeCertReqUp builds ts + Data_Response(empty) = 8 bytes (what the T-Box sends).
func encodeCertReqUp(ts []byte) ([]byte, error) {
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	return append(append([]byte(nil), ts...), encodeDataResponse(nil)...), nil
}

func encodeCertResultDown(ts []byte, errCode byte, data []byte, withData bool) ([]byte, error) {
	if ts == nil {
		ts = encodeTimeStamp(time.Now())
	}
	out := append([]byte{}, ts...)
	out = append(out, 0x00, errCode)
	if withData {
		out = append(out, encodeDataResponse(data)...)
	}
	return out, nil
}

func parseCertResultDown(payload []byte, withData bool) (*notifyUp, error) {
	min := 9
	if withData {
		min = 11
	}
	if len(payload) < min {
		return nil, errors.New("cert result too short")
	}
	out := &notifyUp{
		Timestamp: payload[:7], Error: payload[8],
		Raw: payload,
	}
	if withData {
		dr, err := decodeDataResponse(payload[9:])
		if err != nil {
			return nil, err
		}
		out.Data = append([]byte(nil), dr.Payload...)
	}
	return out, nil
}

func encodeCertReqIDVerifResultDown(ts []byte, errCode byte) ([]byte, error) {
	return encodeCertResultDown(ts, errCode, nil, false)
}

func encodeCertIDVerifResultDown(ts []byte, errCode byte) ([]byte, error) {
	return encodeCertResultDown(ts, errCode, nil, false)
}

func encodeCertReqResultDown(ts []byte, errCode byte, data []byte) ([]byte, error) {
	if data == nil {
		data = []byte{0}
	}
	return encodeCertResultDown(ts, errCode, data, true)
}

// Rootkey rotation: same envelope as RtCtrl for RootKeyCmdDown/Notify/Ack. These
// helpers are kept for protocol completeness; the current server does not rotate.
func encodeRootKeyCmdDown(ts, authToken []byte, source, serviceType byte, newRootkey []byte) ([]byte, error) {
	return encodeCommandPayload(ts, authToken, source, serviceType, newRootkey)
}

func encodeRootKeyAckDown(ts, authToken []byte, source byte) ([]byte, error) {
	return encodeRtCtrlAckDown(ts, authToken, source)
}
