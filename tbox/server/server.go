package main

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Config struct {
	TSPAddr  string
	HTTPAddr string

	// RootkeyHex is the 64-hex rootkey.conf content. RootkeyKey is the derived
	// 16-byte AES key. At least one must be set (NewServer derives one from the
	// other). Main normally loads/persists the rootkey before creating Server.
	RootkeyHex string
	RootkeyKey []byte

	SessionKeyHex   string
	EncryptDownlink bool
	AutoAck         bool
	PKIMode         string
	APIKey          string
	OnAuth          string
	Logger          *slog.Logger

	OurHost string
	OurIP   string
	OurPort string
}

var errNotAuthenticated = errors.New("not authenticated")

type Server struct {
	cfg Config
	log *slog.Logger

	rootkeyHex   string
	rootkeyKey   []byte
	fixedSession []byte
	pkiMode      string
	autoAck      bool
	encryptDown  bool
	started      time.Time

	mu         sync.Mutex
	conn       net.Conn
	state      string
	sessionKey []byte
	authToken  []byte
	k1         []byte
	challenge  []byte
	ctHmac     []byte
	rsHmac     []byte
	vehicle    *vehicleDescriptor

	lastNotify    *notifyUp
	lastCond      *notifyUp
	lastRtSet     *notifyUp
	lastLocation  *notifyUp
	lastDiag      *notifyUp
	lastHeartbeat *heartbeatUp
	lastEmergency *tokenDataView
	lastVehCond   *tokenDataView
	lastAlarm     *tokenDataView
	certState     string

	listener     net.Listener
	httpListener net.Listener
	httpServer   *http.Server
	stopOnce     sync.Once
	wg           sync.WaitGroup
}

type tokenDataView struct {
	MID          int    `json:"mid"`
	TimestampHex string `json:"timestampHex"`
	DataHex      string `json:"dataHex"`
}

type notifyView struct {
	Source       int    `json:"source"`
	Error        int    `json:"error"`
	TimestampHex string `json:"timestampHex"`
	DataHex      string `json:"dataHex"`
}

type heartbeatView struct {
	TimestampHex string `json:"timestampHex"`
}

type statusView struct {
	State         string             `json:"state"`
	Authenticated bool               `json:"authenticated"`
	Vehicle       *vehicleDescriptor `json:"vehicle,omitempty"`
	LastNotify    *notifyView        `json:"lastNotify,omitempty"`
	LastCond      *notifyView        `json:"lastCond,omitempty"`
	LastRtSet     *notifyView        `json:"lastRtSet,omitempty"`
	LastLocation  *notifyView        `json:"lastLocation,omitempty"`
	LastDiag      *notifyView        `json:"lastDiag,omitempty"`
	LastHeartbeat *heartbeatView     `json:"lastHeartbeat,omitempty"`
	LastEmergency *tokenDataView     `json:"lastEmergency,omitempty"`
	LastVehCond   *tokenDataView     `json:"lastVehCond,omitempty"`
	LastAlarm     *tokenDataView     `json:"lastAlarm,omitempty"`
	CertState     string             `json:"certState,omitempty"`
	PKIMode       string             `json:"pkiMode"`
	UptimeSeconds float64            `json:"uptimeSeconds"`
}

func NewServer(cfg Config) (*Server, error) {
	if cfg.TSPAddr == "" {
		cfg.TSPAddr = ":1088"
	}
	if cfg.HTTPAddr == "" {
		cfg.HTTPAddr = "127.0.0.1:8080"
	}
	if cfg.PKIMode == "" {
		cfg.PKIMode = "none"
	}
	switch cfg.PKIMode {
	case "none", "accept", "reject":
	default:
		return nil, fmt.Errorf("invalid pki mode %q (want none|accept|reject)", cfg.PKIMode)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	var rootkeyKey []byte
	var rootkeyHex string
	if len(cfg.RootkeyKey) > 0 {
		if len(cfg.RootkeyKey) != 16 {
			return nil, fmt.Errorf("rootkey AES key must be 16 bytes, got %d", len(cfg.RootkeyKey))
		}
		rootkeyKey = append([]byte(nil), cfg.RootkeyKey...)
		h, err := makeRootkeyHex(rootkeyKey)
		if err != nil {
			return nil, err
		}
		rootkeyHex = h
	} else if cfg.RootkeyHex != "" {
		key, err := deriveRootkeyAESKey(cfg.RootkeyHex)
		if err != nil {
			return nil, err
		}
		rootkeyKey = key
		rootkeyHex = strings.ToLower(strings.TrimSpace(cfg.RootkeyHex))
	} else {
		return nil, errors.New("no rootkey provided")
	}
	var fixedSession []byte
	if cfg.SessionKeyHex != "" {
		b, err := hex.DecodeString(strings.TrimSpace(cfg.SessionKeyHex))
		if err != nil || len(b) != 16 {
			return nil, errors.New("session key must be 32 hex chars")
		}
		fixedSession = b
	}
	return &Server{
		cfg:          cfg,
		log:          cfg.Logger,
		rootkeyHex:   rootkeyHex,
		rootkeyKey:   rootkeyKey,
		fixedSession: fixedSession,
		pkiMode:      cfg.PKIMode,
		autoAck:      cfg.AutoAck,
		encryptDown:  cfg.EncryptDownlink,
		started:      time.Now(),
		state:        "init",
	}, nil
}

func (s *Server) RootkeyHex() string { return s.rootkeyHex }
func (s *Server) RootkeyAESKey() []byte {
	return append([]byte(nil), s.rootkeyKey...)
}

func (s *Server) TSPAddr() string {
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.cfg.TSPAddr
}

func (s *Server) HTTPAddr() string {
	if s.httpListener != nil {
		return s.httpListener.Addr().String()
	}
	return s.cfg.HTTPAddr
}

func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.TSPAddr)
	if err != nil {
		return fmt.Errorf("listen TSP %s: %w", s.cfg.TSPAddr, err)
	}
	s.listener = ln
	s.log.Info("TSP listening", "addr", ln.Addr().String())
	s.log.Info("rootkey loaded", "rootkey_conf_hex", s.rootkeyHex, "rootkey_aes_key", hex.EncodeToString(s.rootkeyKey))

	if s.cfg.HTTPAddr != "" {
		hl, err := net.Listen("tcp", s.cfg.HTTPAddr)
		if err != nil {
			ln.Close()
			return fmt.Errorf("listen HTTP %s: %w", s.cfg.HTTPAddr, err)
		}
		s.httpListener = hl
		s.httpServer = &http.Server{
			Handler:           s.httpHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		s.log.Info("HTTP control API listening", "addr", hl.Addr().String(), "auth_required", s.cfg.APIKey != "")
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if err := s.httpServer.Serve(hl); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.log.Error("HTTP server error", "err", err)
			}
		}()
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				s.log.Error("accept error", "err", err)
				return
			}
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				s.handleConn(c)
			}(conn)
		}
	}()
	_ = ctx
	return nil
}

func (s *Server) Stop(ctx context.Context) {
	s.stopOnce.Do(func() {
		if s.listener != nil {
			_ = s.listener.Close()
		}
		s.mu.Lock()
		if s.conn != nil {
			_ = s.conn.Close()
			s.conn = nil
		}
		s.state = "stopped"
		s.mu.Unlock()
		if s.httpServer != nil {
			_ = s.httpServer.Shutdown(ctx)
		}
		done := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
		}
	})
}

func (s *Server) handleConn(conn net.Conn) {
	s.log.Info("T-Box connected", "remote", conn.RemoteAddr().String())
	s.mu.Lock()
	if s.conn != nil {
		s.log.Warn("replacing old T-Box connection")
		_ = s.conn.Close()
	}
	s.conn = conn
	s.state = "connected"
	s.sessionKey = nil
	s.authToken = nil
	s.vehicle = nil
	s.k1 = nil
	s.challenge = nil
	s.ctHmac = nil
	s.rsHmac = nil
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if s.conn == conn {
			s.conn = nil
			s.state = "disconnected"
			s.sessionKey = nil
		}
		s.mu.Unlock()
		_ = conn.Close()
		s.log.Info("T-Box disconnected", "remote", conn.RemoteAddr().String())
	}()

	parser := &frameParser{}
	buf := make([]byte, 64*1024)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			frames, perr := parser.Push(buf[:n])
			if perr != nil {
				s.log.Error("frame parser error", "err", perr)
				return
			}
			for _, raw := range frames {
				s.handleRawFrame(conn, raw)
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.log.Warn("T-Box read error", "err", err)
			}
			return
		}
	}
}

func (s *Server) handleRawFrame(conn net.Conn, raw []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != conn {
		return
	}
	var key []byte
	if len(raw) > 25 && raw[25]&0x04 != 0 {
		key = s.sessionKey
	}
	f, err := decodeFrame(raw, key)
	if err != nil {
		f, err = decodeFrame(raw, s.sessionKey)
	}
	if err != nil {
		s.log.Error("frame decode error", "err", err, "len", len(raw))
		return
	}
	s.log.Debug("recv", "aid", f.AID, "mid", f.MID, "len", len(f.Payload), "encrypted", f.Encrypted)
	s.dispatchLocked(f)
}

func (s *Server) dispatchLocked(f *frame) {
	switch {
	case f.AID == aidAuth:
		s.handleAuthLocked(f.MID, f.Payload)
	case f.AID == aidHeartbeat && f.MID == midHeartbeatUp:
		hb, err := parseHeartBeatUp(f.Payload)
		if err != nil {
			s.log.Warn("HeartBeatUp parse error", "err", err)
			return
		}
		s.lastHeartbeat = hb
		s.log.Info("heartbeat")
	case f.AID == aidRtCtrl && f.MID == midRtCtrlNotifyUp:
		s.handleRtCtrlNotifyLocked(f.Payload)
	case f.AID == aidCond && f.MID == midCondInquiryNotify:
		s.handleBusinessNotifyLocked(f, "cond", aidCond, midCondAckDown)
	case f.AID == aidRtSet && f.MID == midRtSetNotifyUp:
		s.handleBusinessNotifyLocked(f, "rtset", aidRtSet, midRtSetAckDown)
	case f.AID == aidLocation && f.MID == midLocationNotifyUp:
		s.handleBusinessNotifyLocked(f, "location", aidLocation, midLocationAckDown)
	case f.AID == aidDiag && f.MID == midDiagResponseUp:
		s.handleBusinessNotifyLocked(f, "diag", aidDiag, midDiagAckDown)
	case f.AID == aidEmergency:
		td, err := parseTokenDataUp(f.Payload)
		if err != nil {
			s.log.Warn("EmergencyUp parse error", "err", err)
			return
		}
		s.lastEmergency = tokenView(f.MID, td)
		s.log.Info("EmergencyUp", "len", len(td.Data))
	case f.AID == aidVehCond:
		td, err := parseTokenDataUp(f.Payload)
		if err != nil {
			s.log.Warn("VehicleCondUp parse error", "err", err, "mid", f.MID)
			return
		}
		s.lastVehCond = tokenView(f.MID, td)
		s.log.Debug("VehicleCondUp", "mid", f.MID, "len", len(td.Data))
	case f.AID == aidAlarm:
		td, err := parseTokenDataUp(f.Payload)
		if err != nil {
			s.log.Warn("VehicleAlarmUp parse error", "err", err, "mid", f.MID)
			return
		}
		s.lastAlarm = tokenView(f.MID, td)
		s.log.Info("VehicleAlarmUp", "mid", f.MID, "len", len(td.Data))
	case f.AID == aidCertReq || f.AID == aidCertID:
		s.handlePKILocked(f)
	default:
		s.log.Info("unhandled message", "aid", f.AID, "mid", f.MID, "len", len(f.Payload))
	}
}

func tokenView(mid byte, td *tokenDataUp) *tokenDataView {
	return &tokenDataView{
		MID:          int(mid),
		TimestampHex: hex.EncodeToString(td.Timestamp),
		DataHex:      hex.EncodeToString(td.Data),
	}
}

func (s *Server) sendLocked(aid, mid byte, payload []byte, encrypted bool) error {
	if s.conn == nil {
		return errors.New("no T-Box connection")
	}
	var key []byte
	if encrypted {
		if len(s.sessionKey) < 16 {
			return errors.New("encrypted downlink without session key")
		}
		key = s.sessionKey
	}
	f, err := encodeFrame(aid, mid, payload, encrypted, key, 0, 0)
	if err != nil {
		return err
	}
	s.log.Debug("send", "aid", aid, "mid", mid, "len", len(payload), "encrypted", encrypted)
	_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = s.conn.Write(f)
	if err != nil {
		s.log.Warn("write error", "err", err)
		_ = s.conn.Close()
	}
	return err
}

func (s *Server) handleAuthLocked(mid byte, payload []byte) {
	switch mid {
	case midAuthApplyUp:
		info, err := parseAuthApplyUp(payload)
		if err != nil {
			s.log.Warn("AuthApplyUp parse error", "err", err)
			return
		}
		s.log.Info("AuthApplyUp", "manufacturer", info.Manufacturer, "tuid", info.TUID)
		k1, err := randomBytes(16)
		if err != nil {
			s.log.Error("random k1", "err", err)
			return
		}
		challenge, err := randomBytes(16)
		if err != nil {
			s.log.Error("random challenge", "err", err)
			return
		}
		s.k1 = k1
		s.challenge = challenge
		p, err := encodeAKeyDown(nil, s.rootkeyKey, s.k1, s.challenge)
		if err != nil {
			s.log.Error("encode AKeyDown", "err", err)
			return
		}
		s.state = "akeydown"
		if err := s.sendLocked(aidAuth, midAKeyDown, p, false); err != nil {
			s.log.Warn("send AKeyDown", "err", err)
		}
	case midCTUp:
		if s.k1 == nil {
			s.log.Warn("CTUp before AKeyDown")
			return
		}
		ct, err := parseCTUp(payload, s.k1)
		if err != nil {
			s.log.Warn("CTUp parse error", "err", err)
			return
		}
		if !bytesEqual(ct.Challenge, s.challenge) {
			s.log.Warn("CTUp challenge mismatch", "got", hex.EncodeToString(ct.Challenge))
			return
		}
		s.ctHmac = ct.HMAC16
		s.log.Info("CTUp", "hmac", hex.EncodeToString(s.ctHmac))
		p, err := encodeCSDown(nil, s.k1, s.ctHmac, 1)
		if err != nil {
			s.log.Error("encode CSDown", "err", err)
			return
		}
		s.state = "csdown"
		if err := s.sendLocked(aidAuth, midCSDown, p, false); err != nil {
			s.log.Warn("send CSDown", "err", err)
		}
	case midRSUp:
		rs, err := parseRSUp(payload)
		if err != nil {
			s.log.Warn("RSUp parse error", "err", err)
			return
		}
		if rs.Flag != 1 {
			s.log.Warn("RSUp flag != 1", "flag", rs.Flag)
			return
		}
		s.rsHmac = rs.HMAC16
		var sessionKey []byte
		if len(s.fixedSession) == 16 {
			sessionKey = append([]byte(nil), s.fixedSession...)
		} else {
			sessionKey, err = randomBytes(16)
			if err != nil {
				s.log.Error("random session key", "err", err)
				return
			}
		}
		s.sessionKey = sessionKey
		s.log.Info("RSUp", "hmac", hex.EncodeToString(s.rsHmac), "flag", rs.Flag)
		p, err := encodeSKeyDown(nil, s.k1, s.sessionKey, s.rsHmac)
		if err != nil {
			s.log.Error("encode SKeyDown", "err", err)
			return
		}
		s.state = "skeydown"
		if err := s.sendLocked(aidAuth, midSKeyDown, p, false); err != nil {
			s.log.Warn("send SKeyDown", "err", err)
		}
	case midAuthReadyUp:
		if len(s.sessionKey) < 16 {
			s.log.Warn("AuthReadyUp without session key")
			return
		}
		ar, err := parseAuthReadyUp(payload)
		if err != nil {
			s.log.Warn("AuthReadyUp parse error", "err", err)
			return
		}
		s.vehicle = ar.Vehicle
		tokenRaw, err := randomBytes(4)
		if err != nil {
			s.log.Error("random auth token", "err", err)
			return
		}
		token, err := encodeAuthToken(tokenRaw)
		if err != nil {
			s.log.Error("encode auth token", "err", err)
			return
		}
		s.authToken = token
		s.log.Info("AuthReadyUp",
			"vin", ar.Vehicle.VIN, "imei", ar.Vehicle.IMEI, "iccid", ar.Vehicle.ICCID,
			"iviSn", ar.Vehicle.IVISN, "tboxSn", ar.Vehicle.TBoxSN)
		ack, err := encodeAuthReadyACKDown(nil, s.authToken)
		if err != nil {
			s.log.Error("encode AuthReadyACKDown", "err", err)
			return
		}
		s.state = "authenticated"
		if err := s.sendLocked(aidAuth, midAuthReadyACKDown, ack, s.encryptDown); err != nil {
			s.log.Warn("send AuthReadyACKDown", "err", err)
			return
		}
		s.log.Info("authenticated",
			"session_key", hex.EncodeToString(s.sessionKey),
			"auth_token", hex.EncodeToString(s.authToken))
		if spec := strings.TrimSpace(s.cfg.OnAuth); spec != "" {
			go func() {
				time.Sleep(300 * time.Millisecond)
				if err := s.SendCommands(spec); err != nil {
					s.log.Warn("on-auth commands failed", "err", err, "spec", spec)
				}
			}()
		}
	default:
		s.log.Info("unhandled auth mid", "mid", mid)
	}
}

func bytesEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

func (s *Server) handleRtCtrlNotifyLocked(payload []byte) {
	n, err := parseRtCtrlNotifyUp(payload)
	if err != nil {
		s.log.Warn("RtCtrlNotifyUp parse error", "err", err)
		return
	}
	s.lastNotify = n
	s.log.Info("RtCtrlNotifyUp", "source", n.Source, "error", n.Error, "data", hex.EncodeToString(n.Data))
	if s.autoAck && len(s.authToken) == 5 {
		src := n.Source
		if src == 0 {
			src = 1
		}
		p, err := encodeRtCtrlAckDown(nil, s.authToken, src)
		if err != nil {
			s.log.Error("encode RtCtrlAckDown", "err", err)
			return
		}
		if err := s.sendLocked(aidRtCtrl, midRtCtrlAckDown, p, s.encryptDown); err != nil {
			s.log.Warn("send RtCtrlAckDown", "err", err)
		}
	}
}

func (s *Server) handleBusinessNotifyLocked(f *frame, kind string, ackAID, ackMID byte) {
	n, err := parseNotifyPayload(f.Payload)
	if err != nil {
		s.log.Warn("business notify parse error", "kind", kind, "err", err)
		return
	}
	switch kind {
	case "cond":
		s.lastCond = n
	case "rtset":
		s.lastRtSet = n
	case "location":
		s.lastLocation = n
	case "diag":
		s.lastDiag = n
	}
	s.log.Info("business notify", "kind", kind, "source", n.Source, "error", n.Error, "data", hex.EncodeToString(n.Data))
	if s.autoAck && len(s.authToken) == 5 {
		src := n.Source
		if src == 0 {
			src = 1
		}
		p, err := encodeAckPayload(nil, s.authToken, src)
		if err != nil {
			s.log.Error("encode business ack", "err", err)
			return
		}
		if err := s.sendLocked(ackAID, ackMID, p, s.encryptDown); err != nil {
			s.log.Warn("send business ack", "err", err, "kind", kind)
		}
	}
}

func (s *Server) handlePKILocked(f *frame) {
	switch {
	case f.AID == aidCertReq && f.MID == midCertReqIDVerifUp:
		q, err := parseCertReqIDVerifUp(f.Payload)
		if err != nil {
			s.log.Warn("CertReqIdVerifUp parse error", "err", err)
			return
		}
		s.certState = "req-id-verify"
		s.log.Info("CertReqIdVerifUp", "vin", q.VIN, "activeInfo", hex.EncodeToString(q.ActiveInfo))
		if s.pkiMode == "accept" || s.pkiMode == "reject" {
			errCode := byte(2)
			if s.pkiMode == "accept" {
				errCode = 0
				s.certState = "waiting-cert-req"
			}
			p, err := encodeCertReqIDVerifResultDown(nil, errCode)
			if err != nil {
				s.log.Error("encode CertReqIdVerifResultDown", "err", err)
				return
			}
			if err := s.sendLocked(aidCertReq, midCertReqIDVerifDown, p, s.encryptDown); err != nil {
				s.log.Warn("send CertReqIdVerifResultDown", "err", err)
			}
		}
	case f.AID == aidCertReq && f.MID == midCertReqUp:
		_, data, err := parseCertReqUp(f.Payload)
		if err != nil {
			s.log.Warn("CertReqUp parse error", "err", err)
			return
		}
		s.certState = "cert-req"
		s.log.Info("CertReqUp", "data", hex.EncodeToString(data))
		if s.pkiMode == "accept" || s.pkiMode == "reject" {
			errCode := byte(2)
			if s.pkiMode == "accept" {
				errCode = 0
			}
			// Real T-Box certificateReqResultDown closes TspClient when Data_Response is non-null;
			// send a minimal 1-byte payload so Data_Response decodes.
			p, err := encodeCertReqResultDown(nil, errCode, []byte{0})
			if err != nil {
				s.log.Error("encode CertReqResultDown", "err", err)
				return
			}
			if err := s.sendLocked(aidCertReq, midCertReqResultDown, p, s.encryptDown); err != nil {
				s.log.Warn("send CertReqResultDown", "err", err)
			}
		}
	case f.AID == aidCertID && f.MID == midCertIDVerifUp:
		q, err := parseCertReqIDVerifUp(f.Payload)
		if err != nil {
			s.log.Warn("CertIdVerifUp parse error", "err", err)
			return
		}
		s.certState = "id-verify"
		s.log.Info("CertIdVerifUp", "vin", q.VIN, "activeInfo", hex.EncodeToString(q.ActiveInfo))
		if s.pkiMode == "accept" || s.pkiMode == "reject" {
			errCode := byte(2)
			if s.pkiMode == "accept" {
				errCode = 0
			}
			p, err := encodeCertIDVerifResultDown(nil, errCode)
			if err != nil {
				s.log.Error("encode CertIdVerifResultDown", "err", err)
				return
			}
			if err := s.sendLocked(aidCertID, midCertIDVerifDown, p, s.encryptDown); err != nil {
				s.log.Warn("send CertIdVerifResultDown", "err", err)
			}
		}
	default:
		s.log.Info("unhandled PKI", "aid", f.AID, "mid", f.MID, "len", len(f.Payload))
	}
}

func (s *Server) sendRtCtrlLocked(tlv [][2]byte, source, serviceType byte) error {
	if len(s.authToken) != 5 {
		return errNotAuthenticated
	}
	tlvBuf, err := encodeTLV(tlv)
	if err != nil {
		return err
	}
	p, err := encodeRtCtrlCmdDown(nil, s.authToken, source, serviceType, tlvBuf)
	if err != nil {
		return err
	}
	return s.sendLocked(aidRtCtrl, midRtCtrlCmdDown, p, s.encryptDown)
}

func commandTLV(command string, value int) ([][2]byte, error) {
	if value < 0 || value > 255 {
		return nil, fmt.Errorf("value %d out of range 0..255", value)
	}
	var b = byte(value)
	switch command {
	case "lock":
		return [][2]byte{{ctrlLock, 1}}, nil
	case "unlock":
		return [][2]byte{{ctrlLock, 0}}, nil
	case "trunk":
		return [][2]byte{{ctrlTrunk, b}}, nil
	case "find":
		return [][2]byte{{ctrlCarLocation, 1}}, nil
	case "light":
		return [][2]byte{{ctrlLight, b}}, nil
	case "ac_on":
		return [][2]byte{{ctrlACPowerOn, 1}}, nil
	case "ac_off":
		return [][2]byte{{ctrlACPowerOff, 0}}, nil
	case "ac_temp":
		return [][2]byte{{ctrlACTemp, b}}, nil
	case "engine_on":
		return [][2]byte{{ctrlEngine, 1}}, nil
	case "engine_off":
		return [][2]byte{{ctrlEngine, 0}}, nil
	case "seat_driver":
		return [][2]byte{{ctrlSeatDriver, b}}, nil
	case "seat_passenger":
		return [][2]byte{{ctrlSeatPass, b}}, nil
	default:
		return nil, fmt.Errorf("unknown command %q", command)
	}
}

func (s *Server) SendRtCtrl(tlv [][2]byte, source, serviceType byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.sendRtCtrlLocked(tlv, source, serviceType); err != nil {
		return err
	}
	s.log.Info("RtCtrlCmdDown sent", "source", source, "serviceType", serviceType, "tlv", formatTLV(tlv))
	return nil
}

func formatTLV(tlv [][2]byte) string {
	parts := make([]string, 0, len(tlv))
	for _, p := range tlv {
		parts = append(parts, fmt.Sprintf("%02x:%02x", p[0], p[1]))
	}
	return strings.Join(parts, ",")
}

func (s *Server) SendCommand(command string, value int) error {
	tlv, err := commandTLV(command, value)
	if err != nil {
		return err
	}
	return s.SendRtCtrl(tlv, 1, 1)
}

func (s *Server) SendCommands(spec string) error {
	for _, item := range strings.Split(spec, ",") {
		fields := strings.Fields(strings.TrimSpace(item))
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		value := 1
		if len(fields) > 1 {
			v, err := strconv.Atoi(fields[1])
			if err != nil {
				return fmt.Errorf("bad value for %s: %w", name, err)
			}
			value = v
		}
		if err := s.SendCommand(name, value); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) SendCondQuery(payload []byte) error {
	if payload == nil {
		payload = condBaseQuery
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.authToken) != 5 {
		return errNotAuthenticated
	}
	p, err := encodeCommandPayload(nil, s.authToken, 1, 1, payload)
	if err != nil {
		return err
	}
	if err := s.sendLocked(aidCond, midCondInquiryCmdDown, p, s.encryptDown); err != nil {
		return err
	}
	s.log.Info("CondInquiryCmdDown sent", "payload", hex.EncodeToString(payload))
	return nil
}

func (s *Server) SendCondBaseQuery() error { return s.SendCondQuery(condBaseQuery) }

func (s *Server) SendRtSet(pairs [][2]byte) error {
	payload, err := encodeRtSetPairs(pairs)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.authToken) != 5 {
		return errNotAuthenticated
	}
	p, err := encodeCommandPayload(nil, s.authToken, 1, 1, payload)
	if err != nil {
		return err
	}
	if err := s.sendLocked(aidRtSet, midRtSetCmdDown, p, s.encryptDown); err != nil {
		return err
	}
	s.log.Info("RtSetCmdDown sent", "payload", hex.EncodeToString(payload))
	return nil
}

func (s *Server) SendLocationQuery(payload []byte) error {
	if len(payload) == 0 {
		payload = defaultLocationQuery
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.authToken) != 5 {
		return errNotAuthenticated
	}
	p, err := encodeCommandPayload(nil, s.authToken, 1, 1, payload)
	if err != nil {
		return err
	}
	if err := s.sendLocked(aidLocation, midLocationCmdDown, p, s.encryptDown); err != nil {
		return err
	}
	s.log.Info("LocationCmdDown sent", "payload", hex.EncodeToString(payload))
	return nil
}

func (s *Server) SendDiagRequest(payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.authToken) != 5 {
		return errNotAuthenticated
	}
	p, err := encodeCommandPayload(nil, s.authToken, 1, 1, payload)
	if err != nil {
		return err
	}
	if err := s.sendLocked(aidDiag, midDiagRequestDown, p, s.encryptDown); err != nil {
		return err
	}
	s.log.Info("DiagRequestDown sent", "payload", hex.EncodeToString(payload))
	return nil
}

func (s *Server) Status() statusView {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := statusView{
		State:         s.state,
		Authenticated: s.state == "authenticated",
		Vehicle:       s.vehicle,
		CertState:     s.certState,
		PKIMode:       s.pkiMode,
		UptimeSeconds: time.Since(s.started).Seconds(),
	}
	view := func(n *notifyUp) *notifyView {
		if n == nil {
			return nil
		}
		return &notifyView{
			Source: int(n.Source), Error: int(n.Error),
			TimestampHex: hex.EncodeToString(n.Timestamp),
			DataHex:      hex.EncodeToString(n.Data),
		}
	}
	st.LastNotify = view(s.lastNotify)
	st.LastCond = view(s.lastCond)
	st.LastRtSet = view(s.lastRtSet)
	st.LastLocation = view(s.lastLocation)
	st.LastDiag = view(s.lastDiag)
	if s.lastHeartbeat != nil {
		st.LastHeartbeat = &heartbeatView{TimestampHex: hex.EncodeToString(s.lastHeartbeat.Timestamp)}
	}
	st.LastEmergency = s.lastEmergency
	st.LastVehCond = s.lastVehCond
	st.LastAlarm = s.lastAlarm
	return st
}

// HTTP control API.
func (s *Server) authorized(r *http.Request) bool {
	if s.cfg.APIKey == "" {
		return true
	}
	key := r.Header.Get("X-API-Key")
	if key == "" {
		if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
			key = strings.TrimSpace(h[len("bearer "):])
		}
	}
	return subtle.ConstantTimeCompare([]byte(key), []byte(s.cfg.APIKey)) == 1
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}

type controlRequest struct {
	TLV         [][]int `json:"tlv"`
	Command     string  `json:"command"`
	Value       *int    `json:"value"`
	Source      *int    `json:"source"`
	ServiceType *int    `json:"serviceType"`
	Cond        *string `json:"cond"`
	RtSet       [][]int `json:"rtset"`
	Location    *string `json:"location"`
	Diag        *string `json:"diag"`
}

func pairsFromInts(vals [][]int, name string) ([][2]byte, error) {
	out := make([][2]byte, 0, len(vals))
	for _, p := range vals {
		if len(p) != 2 {
			return nil, fmt.Errorf("%s pair must have 2 elements", name)
		}
		if p[0] < 0 || p[0] > 255 || p[1] < 0 || p[1] > 255 {
			return nil, fmt.Errorf("%s value out of range 0..255", name)
		}
		out = append(out, [2]byte{byte(p[0]), byte(p[1])})
	}
	return out, nil
}

func (s *Server) handleControl(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	var req controlRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	source := 1
	if req.Source != nil {
		source = *req.Source
	}
	serviceType := 1
	if req.ServiceType != nil {
		serviceType = *req.ServiceType
	}
	if source < 0 || source > 255 || serviceType < 0 || serviceType > 255 {
		writeError(w, http.StatusBadRequest, "source/serviceType out of range 0..255")
		return
	}
	var sendErr error
	switch {
	case req.TLV != nil:
		pairs, err := pairsFromInts(req.TLV, "tlv")
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		sendErr = s.SendRtCtrl(pairs, byte(source), byte(serviceType))
	case req.Command != "":
		value := 1
		if req.Value != nil {
			value = *req.Value
		}
		sendErr = s.SendCommand(req.Command, value)
	case req.Cond != nil:
		var payload []byte
		if *req.Cond == "" || *req.Cond == "base" {
			payload = condBaseQuery
		} else {
			payload, err = hex.DecodeString(*req.Cond)
			if err != nil {
				writeError(w, http.StatusBadRequest, "cond must be 'base' or hex: "+err.Error())
				return
			}
		}
		sendErr = s.SendCondQuery(payload)
	case req.RtSet != nil:
		pairs, err := pairsFromInts(req.RtSet, "rtset")
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		sendErr = s.SendRtSet(pairs)
	case req.Location != nil:
		var payload []byte
		if *req.Location == "" || *req.Location == "base" {
			payload = defaultLocationQuery
		} else {
			payload, err = hex.DecodeString(*req.Location)
			if err != nil {
				writeError(w, http.StatusBadRequest, "location must be 'base' or hex: "+err.Error())
				return
			}
		}
		sendErr = s.SendLocationQuery(payload)
	case req.Diag != nil:
		payload, err := hex.DecodeString(*req.Diag)
		if err != nil {
			writeError(w, http.StatusBadRequest, "diag must be hex: "+err.Error())
			return
		}
		sendErr = s.SendDiagRequest(payload)
	default:
		writeError(w, http.StatusBadRequest, `need {"tlv":[[type,value]]} or {"command":"..."} or {"cond":"base"} or {"rtset":[[type,value]]} or {"location":"..."} or {"diag":"hex"}`)
		return
	}
	if sendErr != nil {
		if errors.Is(sendErr, errNotAuthenticated) {
			writeError(w, http.StatusConflict, "T-Box not authenticated")
			return
		}
		writeError(w, http.StatusBadRequest, sendErr.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) httpHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/healthz":
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		case r.Method == http.MethodGet && r.URL.Path == "/":
			writeJSON(w, http.StatusOK, map[string]any{
				"service":   "tbox-tsp-server",
				"ui":        "/ui/",
				"endpoints": []string{"GET /healthz", "GET /status", "POST /control", "GET /ui/"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/ui":
			http.Redirect(w, r, "/ui/", http.StatusFound)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/ui/"):
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			s.uiHandler().ServeHTTP(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/status":
			if !s.authorized(r) {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			writeJSON(w, http.StatusOK, s.Status())
		case r.Method == http.MethodPost && r.URL.Path == "/control":
			s.handleControl(w, r)
		default:
			writeError(w, http.StatusNotFound, "not found")
		}
	})
}
