package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

const testRootkey = "dc0161bfae1198902df386280d23e7a887505ce30c9c24e270d8de1c86775851"

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

func startTestServer(t *testing.T, mutate func(*Config)) *Server {
	t.Helper()
	cfg := Config{
		TSPAddr:    "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		RootkeyHex: testRootkey,
		AutoAck:    true,
		PKIMode:    "accept",
		APIKey:     "test-key",
		Logger:     testLogger(),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Stop(ctx)
	})
	return srv
}

type simClient struct {
	t         *testing.T
	conn      net.Conn
	rootkey   []byte
	tuid      string
	vehicle   vehicleDescriptor
	parser    frameParser
	writeMu   sync.Mutex
	mu        sync.Mutex
	k1        []byte
	challenge []byte
	ctHMAC    []byte
	rsHMAC    []byte
	key       []byte
	token     []byte
	state     string

	authOnce      sync.Once
	certOnce      sync.Once
	authenticated chan struct{}
	certEnrolled  chan struct{}
	controls      chan *rtCtrlCmd
	conds         chan *commandPayload
	rtsets        chan *commandPayload
	locations     chan *commandPayload
	diags         chan *commandPayload
	acks          chan struct{}
	certResults   chan *notifyUp
	errCh         chan error
	done          chan struct{}

	autoCertFlow bool
}

func newSimClient(t *testing.T, addr, rootkeyHex string) *simClient {
	t.Helper()
	key, err := deriveRootkeyAESKey(rootkeyHex)
	if err != nil {
		t.Fatalf("sim rootkey: %v", err)
	}
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	s := &simClient{
		t: t, conn: conn, rootkey: key, tuid: "TBOX-SIM-TUID",
		vehicle: vehicleDescriptor{
			VIN: "TESTVIN0000000001", IMEI: "860000000000001",
			ICCID: "89860000000000000001", IVISN: "IVI-SIM-0000000000000000000000",
			TBoxSN: "TBOX-SIM-000000000000000000000",
		},
		state:         "connected",
		authenticated: make(chan struct{}),
		certEnrolled:  make(chan struct{}),
		controls:      make(chan *rtCtrlCmd, 16),
		conds:         make(chan *commandPayload, 16),
		rtsets:        make(chan *commandPayload, 16),
		locations:     make(chan *commandPayload, 16),
		diags:         make(chan *commandPayload, 16),
		acks:          make(chan struct{}, 16),
		certResults:   make(chan *notifyUp, 16),
		errCh:         make(chan error, 8),
		done:          make(chan struct{}),
	}
	go s.readLoop()
	if err := s.send(aidAuth, midAuthApplyUp, encodeAuthApplyUp(3, []byte(s.tuid)), false); err != nil {
		t.Fatalf("send AuthApplyUp: %v", err)
	}
	select {
	case <-s.authenticated:
	case err := <-s.errCh:
		t.Fatalf("sim error: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for simulated T-Box auth")
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func (s *simClient) Close() {
	_ = s.conn.Close()
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
	}
}

func (s *simClient) readLoop() {
	defer close(s.done)
	buf := make([]byte, 64*1024)
	for {
		n, err := s.conn.Read(buf)
		if n > 0 {
			frames, perr := s.parser.Push(buf[:n])
			if perr != nil {
				select {
				case s.errCh <- perr:
				default:
				}
				return
			}
			for _, raw := range frames {
				if err := s.handleRaw(raw); err != nil {
					select {
					case s.errCh <- err:
					default:
					}
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *simClient) send(aid, mid byte, payload []byte, encrypted bool) error {
	s.mu.Lock()
	key := s.key
	s.mu.Unlock()
	var encKey []byte
	if encrypted {
		encKey = key
	}
	f, err := encodeFrame(aid, mid, payload, encrypted, encKey, 0, 0)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err = s.conn.Write(f)
	return err
}

func (s *simClient) handleRaw(raw []byte) error {
	s.mu.Lock()
	key := s.key
	s.mu.Unlock()
	var decKey []byte
	if len(raw) > 25 && raw[25]&0x04 != 0 {
		decKey = key
	}
	f, err := decodeFrame(raw, decKey)
	if err != nil {
		f, err = decodeFrame(raw, key)
	}
	if err != nil {
		return err
	}
	switch {
	case f.AID == aidAuth:
		return s.handleAuth(f.MID, f.Payload)
	case f.AID == aidRtCtrl && f.MID == midRtCtrlCmdDown:
		cmd, err := parseRtCtrlCmdDown(f.Payload)
		if err != nil {
			return err
		}
		s.controls <- cmd
		s.mu.Lock()
		token := append([]byte(nil), s.token...)
		s.mu.Unlock()
		notify, err := encodeRtCtrlNotifyUp(nil, token, cmd.Source, 0, []byte{0})
		if err != nil {
			return err
		}
		return s.send(aidRtCtrl, midRtCtrlNotifyUp, notify, true)
	case f.AID == aidRtCtrl && f.MID == midRtCtrlAckDown:
		s.acks <- struct{}{}
	case f.AID == aidCond && f.MID == midCondInquiryCmdDown:
		return s.handleBusiness(f, s.conds, aidCond, midCondInquiryNotify, []byte{0, 0, 0, 1, 0, 0, 0, 0})
	case f.AID == aidRtSet && f.MID == midRtSetCmdDown:
		return s.handleBusiness(f, s.rtsets, aidRtSet, midRtSetNotifyUp, []byte{0})
	case f.AID == aidLocation && f.MID == midLocationCmdDown:
		return s.handleBusiness(f, s.locations, aidLocation, midLocationNotifyUp, []byte{0})
	case f.AID == aidDiag && f.MID == midDiagRequestDown:
		return s.handleBusiness(f, s.diags, aidDiag, midDiagResponseUp, []byte{0})
	case f.AID == aidCertReq || f.AID == aidCertID:
		return s.handleCert(f)
	}
	return nil
}

func (s *simClient) handleBusiness(f *frame, ch chan *commandPayload, aid, mid byte, data []byte) error {
	cmd, err := parseCommandPayload(f.Payload)
	if err != nil {
		return err
	}
	ch <- cmd
	s.mu.Lock()
	token := append([]byte(nil), s.token...)
	s.mu.Unlock()
	notify, err := encodeNotifyPayload(nil, token, cmd.Source, 0, data)
	if err != nil {
		return err
	}
	return s.send(aid, mid, notify, true)
}

func (s *simClient) handleAuth(mid byte, payload []byte) error {
	switch mid {
	case midAKeyDown:
		ak, err := parseAKeyDown(payload, s.rootkey)
		if err != nil {
			return err
		}
		rnd, _ := randomBytes(16)
		ctHMAC := hmacMD5(s.rootkey, rnd)
		s.mu.Lock()
		s.k1, s.challenge, s.ctHMAC = ak.K1, ak.Challenge, ctHMAC
		s.mu.Unlock()
		ct, err := encodeCTUp(nil, ak.K1, ak.Challenge, ctHMAC)
		if err != nil {
			return err
		}
		return s.send(aidAuth, midCTUp, ct, false)
	case midCSDown:
		s.mu.Lock()
		k1, ctHMAC := s.k1, s.ctHMAC
		s.mu.Unlock()
		cs, err := parseCSDown(payload, k1)
		if err != nil {
			return err
		}
		if !bytes.Equal(cs.HMAC16, ctHMAC) {
			return fmt.Errorf("CSDown hmac mismatch")
		}
		rnd, _ := randomBytes(16)
		rsHMAC := hmacMD5(s.rootkey, rnd)
		s.mu.Lock()
		s.rsHMAC = rsHMAC
		s.mu.Unlock()
		rs, err := encodeRSUp(nil, rsHMAC, 1)
		if err != nil {
			return err
		}
		return s.send(aidAuth, midRSUp, rs, false)
	case midSKeyDown:
		s.mu.Lock()
		k1, rsHMAC := s.k1, s.rsHMAC
		s.mu.Unlock()
		sk, err := parseSKeyDown(payload, k1)
		if err != nil {
			return err
		}
		check, err := aesECBEncryptPad(sk.SessionKey, rsHMAC)
		if err != nil || !bytes.Equal(check, sk.CheckEnc) {
			return fmt.Errorf("SKeyDown check mismatch")
		}
		s.mu.Lock()
		s.key = sk.SessionKey
		s.state = "authready"
		s.mu.Unlock()
		ready := encodeAuthReadyUp(nil, s.vehicle)
		return s.send(aidAuth, midAuthReadyUp, ready, true)
	case midAuthReadyACKDown:
		if len(payload) < 12 {
			return fmt.Errorf("AuthReadyACKDown too short")
		}
		s.mu.Lock()
		s.token = append([]byte(nil), payload[7:12]...)
		s.state = "authenticated"
		s.mu.Unlock()
		s.authOnce.Do(func() { close(s.authenticated) })
	}
	return nil
}

func (s *simClient) sendCertReqIDVerifUp(vin string, activeInfo []byte) error {
	s.mu.Lock()
	s.autoCertFlow = true
	s.mu.Unlock()
	p, err := encodeCertReqIDVerifUp(nil, vin, activeInfo, nil)
	if err != nil {
		return err
	}
	return s.send(aidCertReq, midCertReqIDVerifUp, p, true)
}

func (s *simClient) sendCertIDVerifUp(vin string, activeInfo []byte) error {
	p, err := encodeCertReqIDVerifUp(nil, vin, activeInfo, nil)
	if err != nil {
		return err
	}
	return s.send(aidCertID, midCertIDVerifUp, p, true)
}

func (s *simClient) handleCert(f *frame) error {
	s.mu.Lock()
	token := append([]byte(nil), s.token...)
	autoFlow := s.autoCertFlow
	s.mu.Unlock()
	if f.AID == aidCertReq && f.MID == midCertReqIDVerifDown {
		r, err := parseCertResultDown(f.Payload, false)
		if err != nil {
			return err
		}
		s.certResults <- r
		if r.Error == 0 && autoFlow {
			p, err := encodeCertReqUp(nil)
			if err != nil {
				return err
			}
			return s.send(aidCertReq, midCertReqUp, p, true)
		}
		return nil
	}
	if f.AID == aidCertReq && f.MID == midCertReqResultDown {
		r, err := parseCertResultDown(f.Payload, true)
		if err != nil {
			return err
		}
		s.certResults <- r
		s.certOnce.Do(func() { close(s.certEnrolled) })
		return nil
	}
	if f.AID == aidCertID && f.MID == midCertIDVerifDown {
		r, err := parseCertResultDown(f.Payload, false)
		if err != nil {
			return err
		}
		s.certResults <- r
	}
	_ = token
	return nil
}

func waitFor[T any](t *testing.T, ch <-chan T, d time.Duration, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(d):
		var zero T
		t.Fatalf("timeout waiting for %s", what)
		return zero
	}
}

func waitUntil(t *testing.T, d time.Duration, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func doHTTP(t *testing.T, method, url, body, apiKey string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	cl := &http.Client{Timeout: 3 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatalf("HTTP %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read HTTP body: %v", err)
	}
	return resp.StatusCode, b
}

func TestServerHandshakePKIBusinessAndControl(t *testing.T) {
	srv := startTestServer(t, nil)
	sim := newSimClient(t, srv.TSPAddr(), testRootkey)

	// Handshake + HTTP status.
	st := srv.Status()
	if !st.Authenticated || st.Vehicle == nil || st.Vehicle.VIN != "TESTVIN0000000001" {
		t.Fatalf("unexpected status after auth: %+v vehicle=%+v", st, st.Vehicle)
	}
	base := "http://" + srv.HTTPAddr()
	if code, _ := doHTTP(t, "GET", base+"/status", "", ""); code != http.StatusUnauthorized {
		t.Fatalf("GET /status without key = %d, want 401", code)
	}
	code, body := doHTTP(t, "GET", base+"/status", "", "test-key")
	if code != http.StatusOK {
		t.Fatalf("GET /status = %d body=%s", code, body)
	}
	var gotStatus statusView
	if err := json.Unmarshal(body, &gotStatus); err != nil {
		t.Fatalf("status json: %v", err)
	}
	if !gotStatus.Authenticated || gotStatus.Vehicle == nil || gotStatus.Vehicle.VIN != "TESTVIN0000000001" {
		t.Fatalf("status json mismatch: %+v", gotStatus)
	}
	if code, _ := doHTTP(t, "GET", base+"/healthz", "", ""); code != http.StatusOK {
		t.Fatalf("GET /healthz = %d", code)
	}

	// PKI: CertReqIdVerifUp -> result 0 -> CertReqUp -> CertReqResultDown.
	if err := sim.sendCertReqIDVerifUp("TESTVIN0000000001", bytes.Repeat([]byte{0x41}, 26)); err != nil {
		t.Fatalf("send CertReqIdVerifUp: %v", err)
	}
	certRes := waitFor(t, sim.certResults, 4*time.Second, "CertReqIdVerifResultDown")
	if certRes.Error != 0 {
		t.Fatalf("CertReqIdVerifResultDown error=%d", certRes.Error)
	}
	select {
	case <-sim.certEnrolled:
	case <-time.After(4 * time.Second):
		t.Fatal("timeout waiting for CertReqResultDown")
	}
	waitUntil(t, 2*time.Second, func() bool { return srv.Status().CertState == "cert-req" }, "certState cert-req")

	// Business channels.
	if err := srv.SendCondBaseQuery(); err != nil {
		t.Fatalf("SendCondBaseQuery: %v", err)
	}
	condCmd := waitFor(t, sim.conds, 3*time.Second, "CondInquiryCmdDown")
	if q, err := parseCondQuery(condCmd.Payload); err != nil || q.Kind != 1 || q.Group != 0 {
		t.Fatalf("cond query: %+v %v", condCmd.Payload, err)
	}
	waitUntil(t, 3*time.Second, func() bool { return srv.Status().LastCond != nil }, "lastCond")
	if got := srv.Status().LastCond.DataHex; got != "0000000100000000" {
		t.Fatalf("lastCond data=%s", got)
	}

	if err := srv.SendRtSet([][2]byte{{0, 0x10}, {0x0c, 0x20}}); err != nil {
		t.Fatalf("SendRtSet: %v", err)
	}
	rtsetCmd := waitFor(t, sim.rtsets, 3*time.Second, "RtSetCmdDown")
	pairs, err := decodeRtSetPairs(rtsetCmd.Payload)
	if err != nil || len(pairs) != 2 || pairs[1] != [2]byte{0x0c, 0x20} {
		t.Fatalf("rtset pairs: %+v %v", pairs, err)
	}
	waitUntil(t, 3*time.Second, func() bool { return srv.Status().LastRtSet != nil }, "lastRtSet")

	if err := srv.SendLocationQuery(nil); err != nil {
		t.Fatalf("SendLocationQuery: %v", err)
	}
	locCmd := waitFor(t, sim.locations, 3*time.Second, "LocationCmdDown")
	if !bytes.Equal(locCmd.Payload, defaultLocationQuery) {
		t.Fatalf("location query payload=%x", locCmd.Payload)
	}
	waitUntil(t, 3*time.Second, func() bool { return srv.Status().LastLocation != nil }, "lastLocation")

	if err := srv.SendDiagRequest([]byte{1, 2, 3}); err != nil {
		t.Fatalf("SendDiagRequest: %v", err)
	}
	diagCmd := waitFor(t, sim.diags, 3*time.Second, "DiagRequestDown")
	if !bytes.Equal(diagCmd.Payload, []byte{1, 2, 3}) {
		t.Fatalf("diag payload=%x", diagCmd.Payload)
	}
	waitUntil(t, 3*time.Second, func() bool { return srv.Status().LastDiag != nil }, "lastDiag")

	// RtCtrl via direct API + ACK.
	if err := srv.SendRtCtrl([][2]byte{{ctrlLock, 1}}, 1, 1); err != nil {
		t.Fatalf("SendRtCtrl lock: %v", err)
	}
	cmd := waitFor(t, sim.controls, 3*time.Second, "RtCtrlCmdDown")
	if len(cmd.TLV) != 1 || cmd.TLV[0] != [2]byte{ctrlLock, 1} {
		t.Fatalf("control tlv: %+v", cmd.TLV)
	}
	waitFor(t, sim.acks, 3*time.Second, "RtCtrlAckDown")
	waitUntil(t, 3*time.Second, func() bool { return srv.Status().LastNotify != nil }, "lastNotify")

	// HTTP /control named command + raw TLV + rtset.
	code, body = doHTTP(t, "POST", base+"/control", `{"command":"trunk"}`, "test-key")
	if code != http.StatusOK {
		t.Fatalf("POST /control trunk = %d body=%s", code, body)
	}
	cmd = waitFor(t, sim.controls, 3*time.Second, "RtCtrlCmdDown trunk")
	if len(cmd.TLV) != 1 || cmd.TLV[0] != [2]byte{ctrlTrunk, 1} {
		t.Fatalf("trunk tlv: %+v", cmd.TLV)
	}
	waitFor(t, sim.acks, 3*time.Second, "RtCtrlAckDown trunk")

	code, body = doHTTP(t, "POST", base+"/control", `{"tlv":[[20,1],[22,24]]}`, "test-key")
	if code != http.StatusOK {
		t.Fatalf("POST /control tlv = %d body=%s", code, body)
	}
	cmd = waitFor(t, sim.controls, 3*time.Second, "RtCtrlCmdDown tlv")
	if len(cmd.TLV) != 2 || cmd.TLV[0] != [2]byte{20, 1} || cmd.TLV[1] != [2]byte{22, 24} {
		t.Fatalf("control tlv: %+v", cmd.TLV)
	}
	waitFor(t, sim.acks, 3*time.Second, "RtCtrlAckDown tlv")

	code, body = doHTTP(t, "POST", base+"/control", `{"rtset":[[12,32]]}`, "test-key")
	if code != http.StatusOK {
		t.Fatalf("POST /control rtset = %d body=%s", code, body)
	}
	rtsetCmd = waitFor(t, sim.rtsets, 3*time.Second, "RtSetCmdDown http")
	pairs, _ = decodeRtSetPairs(rtsetCmd.Payload)
	if len(pairs) != 1 || pairs[0] != [2]byte{12, 32} {
		t.Fatalf("http rtset pairs: %+v", pairs)
	}

	// Auth errors and bad requests.
	if code, _ := doHTTP(t, "POST", base+"/control", `{"command":"ac_on"}`, ""); code != http.StatusUnauthorized {
		t.Fatalf("unauthorized control = %d", code)
	}
	if code, _ := doHTTP(t, "POST", base+"/control", `{"command":"bogus"}`, "test-key"); code != http.StatusBadRequest {
		t.Fatalf("bad command = %d", code)
	}
	// Disconnect should clear authenticated state.
	sim.Close()
	waitUntil(t, 3*time.Second, func() bool { return srv.Status().State == "disconnected" }, "disconnected state")
}

func TestServerNoAuthAndNoPKI(t *testing.T) {
	srv := startTestServer(t, func(c *Config) {
		c.APIKey = ""
		c.PKIMode = "none"
	})
	sim := newSimClient(t, srv.TSPAddr(), testRootkey)
	base := "http://" + srv.HTTPAddr()
	code, body := doHTTP(t, "GET", base+"/status", "", "")
	if code != http.StatusOK {
		t.Fatalf("GET /status no auth = %d body=%s", code, body)
	}
	if err := sim.sendCertReqIDVerifUp("TESTVIN0000000001", bytes.Repeat([]byte{0x41}, 26)); err != nil {
		t.Fatalf("send cert: %v", err)
	}
	// In none mode the server should not answer; wait briefly and ensure certEnrolled is not closed.
	select {
	case <-sim.certEnrolled:
		t.Fatal("unexpected cert result in PKI none mode")
	case <-time.After(300 * time.Millisecond):
	}
	if err := srv.SendCommand("lock", 1); err != nil {
		t.Fatalf("SendCommand: %v", err)
	}
	cmd := waitFor(t, sim.controls, 3*time.Second, "RtCtrlCmdDown")
	if len(cmd.TLV) != 1 || cmd.TLV[0] != [2]byte{ctrlLock, 1} {
		t.Fatalf("control tlv: %+v", cmd.TLV)
	}
}

func TestServerEncryptDownlink(t *testing.T) {
	srv := startTestServer(t, func(c *Config) {
		c.EncryptDownlink = true
	})
	sim := newSimClient(t, srv.TSPAddr(), testRootkey)
	if err := srv.SendCommand("ac_on", 1); err != nil {
		t.Fatalf("SendCommand: %v", err)
	}
	cmd := waitFor(t, sim.controls, 3*time.Second, "RtCtrlCmdDown")
	if len(cmd.TLV) != 1 || cmd.TLV[0] != [2]byte{ctrlACPowerOn, 1} {
		t.Fatalf("control tlv: %+v", cmd.TLV)
	}
	waitFor(t, sim.acks, 3*time.Second, "RtCtrlAckDown")
	waitUntil(t, 3*time.Second, func() bool { return srv.Status().LastNotify != nil }, "lastNotify")
}

func TestUIRoutes(t *testing.T) {
	srv := startTestServer(t, nil)
	base := "http://" + srv.HTTPAddr()
	code, body := doHTTP(t, "GET", base+"/ui/", "", "")
	if code != http.StatusOK || !strings.Contains(string(body), "T-Box 控制台") {
		head := body
		if len(head) > 80 {
			head = head[:80]
		}
		t.Fatalf("GET /ui/ = %d, body head=%q", code, string(head))
	}
	code, body = doHTTP(t, "GET", base+"/ui/app.js", "", "")
	if code != http.StatusOK || !strings.Contains(string(body), "sendControl") {
		t.Fatalf("GET /ui/app.js = %d len=%d", code, len(body))
	}
	code, body = doHTTP(t, "GET", base+"/ui/styles.css", "", "")
	if code != http.StatusOK || len(body) < 1000 {
		t.Fatalf("GET /ui/styles.css = %d len=%d", code, len(body))
	}
}
