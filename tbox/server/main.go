package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const version = "0.1.0"

func envOr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

func newLogger(level, format string) *slog.Logger {
	var lv slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lv = slog.LevelDebug
	case "warn", "warning":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lv}
	var h slog.Handler
	if strings.ToLower(format) == "text" {
		h = slog.NewTextHandler(os.Stdout, opts)
	} else {
		h = slog.NewJSONHandler(os.Stdout, opts)
	}
	return slog.New(h)
}

// loadRootkey implements the rootkey.conf lifecycle:
//   - explicit --rootkey wins;
//   - explicit --aes-key is wrapped into a rootkey.conf value;
//   - otherwise rootkey-file (default ./rootkey.conf) is read, or generated + saved.
func loadRootkey(rootkeyFlag, aesKeyFlag, rootkeyFile string, log *slog.Logger) (hexValue string, aesKey []byte, source string, generated bool, err error) {
	if rootkeyFlag != "" {
		key, err := deriveRootkeyAESKey(rootkeyFlag)
		if err != nil {
			return "", nil, "", false, fmt.Errorf("--rootkey: %w", err)
		}
		return strings.ToLower(strings.TrimSpace(rootkeyFlag)), key, "flag/env ROOTKEY", false, nil
	}
	if aesKeyFlag != "" {
		key, err := hex.DecodeString(strings.TrimSpace(aesKeyFlag))
		if err != nil || len(key) != 16 {
			return "", nil, "", false, errors.New("--aes-key must be 32 hex chars")
		}
		h, err := makeRootkeyHex(key)
		if err != nil {
			return "", nil, "", false, err
		}
		return h, key, "flag/env AES_KEY", false, nil
	}
	if rootkeyFile == "" {
		key, err := randomBytes(16)
		if err != nil {
			return "", nil, "", false, err
		}
		h, err := makeRootkeyHex(key)
		if err != nil {
			return "", nil, "", false, err
		}
		log.Warn("no rootkey source and rootkey file disabled; generating ephemeral rootkey (will change on restart)")
		return h, key, "ephemeral", true, nil
	}
	b, err := os.ReadFile(rootkeyFile)
	if err == nil {
		h := strings.TrimSpace(string(b))
		key, err := deriveRootkeyAESKey(h)
		if err != nil {
			return "", nil, "", false, fmt.Errorf("rootkey file %s: %w", rootkeyFile, err)
		}
		return strings.ToLower(h), key, "file " + rootkeyFile, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", nil, "", false, fmt.Errorf("read rootkey file %s: %w", rootkeyFile, err)
	}
	key, err := randomBytes(16)
	if err != nil {
		return "", nil, "", false, err
	}
	h, err := makeRootkeyHex(key)
	if err != nil {
		return "", nil, "", false, err
	}
	if dir := filepath.Dir(rootkeyFile); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", nil, "", false, fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}
	// T-Box readRootKey requires exactly 64 bytes and no trailing newline.
	if err := os.WriteFile(rootkeyFile, []byte(h), 0o600); err != nil {
		return "", nil, "", false, fmt.Errorf("write rootkey file %s: %w", rootkeyFile, err)
	}
	return h, key, "generated file " + rootkeyFile, true, nil
}

func printHints(ourHost, ourIP, ourPort, rootkeyHex string, rootkeyKey []byte) {
	fmt.Printf("\n=== T-Box configuration hints ===\n")
	fmt.Printf("rootkey.conf (exactly 64 hex chars, no newline): %s\n", rootkeyHex)
	fmt.Printf("rootkey -> AES key: %s\n", hex.EncodeToString(rootkeyKey))
	if ourHost != "" || ourIP != "" {
		port := ourPort
		if port == "" {
			port = "1088"
		}
		fmt.Printf("\n[remote]  (telematics.ini values, encrypted with HSAEYZ20H5000000)\n")
		if ourHost != "" {
			v, err := encryptTelematicsValue(ourHost)
			if err == nil {
				fmt.Printf("server = %s\n", v)
			}
		}
		if ourIP != "" {
			v, err := encryptTelematicsValue(ourIP)
			if err == nil {
				fmt.Printf("ip = %s\n", v)
			}
		}
		if v, err := encryptTelematicsValue(port); err == nil {
			fmt.Printf("port = %s\n", v)
		}
	}
	fmt.Printf("\n")
}

func main() {
	rootkeyFlag := flag.String("rootkey", envOr("ROOTKEY", ""), "T-Box rootkey.conf value (64 hex chars)")
	rootkeyFile := flag.String("rootkey-file", envOr("ROOTKEY_FILE", "rootkey.conf"), "read rootkey.conf from this path; generate + save if missing (empty = ephemeral)")
	aesKeyFlag := flag.String("aes-key", envOr("AES_KEY", ""), "rootkey-derived 16-byte AES key (32 hex chars); alternative to rootkey")
	sessionKeyFlag := flag.String("session-key", envOr("SESSION_KEY", ""), "force 16-byte session key (32 hex chars)")
	tspAddr := flag.String("tsp-addr", envOr("TSP_LISTEN", ":1088"), "T-Box TSP listen address")
	httpAddr := flag.String("http-addr", envOr("HTTP_BIND", "127.0.0.1:8080"), "HTTP control API listen address (empty = disabled)")
	apiKeyFlag := flag.String("api-key", envOr("CONTROL_API_KEY", ""), "optional API key for /status and /control (Bearer or X-API-Key)")
	pkiMode := flag.String("pki", envOr("PKI_MODE", "none"), "PKI certificate flow handling: none|accept|reject")
	encryptDown := flag.Bool("encrypt-downlink", envBool("ENCRYPT_DOWNLINK", false), "encrypt server->T-Box frames after auth")
	autoAckDefault := envBool("AUTO_ACK", true)
	noAutoAck := flag.Bool("no-auto-ack", false, "disable automatic ACK for RtCtrl/notify messages")
	onAuth := flag.String("on-auth", envOr("ON_AUTH", ""), "commands sent after authentication, e.g. lock,ac_on,ac_temp 24")
	ourHost := flag.String("our-host", envOr("OUR_HOST", ""), "print encrypted telematics.ini server= value for this hostname")
	ourIP := flag.String("our-ip", envOr("OUR_IP", ""), "print encrypted telematics.ini ip= value for this IP")
	ourPort := flag.String("our-port", envOr("OUR_PORT", "1088"), "printed telematics.ini port value")
	hintsOnly := flag.Bool("hints-only", false, "print rootkey/telematics hints and exit without starting the server")
	logLevel := flag.String("log-level", envOr("LOG_LEVEL", "info"), "debug|info|warn|error")
	logFormat := flag.String("log-format", envOr("LOG_FORMAT", "json"), "json|text")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("tbox-tsp-server", version)
		return
	}
	log := newLogger(*logLevel, *logFormat)
	slog.SetDefault(log)

	rootkeyHex, rootkeyKey, source, generated, err := loadRootkey(*rootkeyFlag, *aesKeyFlag, *rootkeyFile, log)
	if err != nil {
		log.Error("rootkey setup failed", "err", err)
		os.Exit(1)
	}
	if *rootkeyFlag != "" && *aesKeyFlag != "" {
		log.Warn("both --rootkey and --aes-key set; using --rootkey")
	}
	log.Info("rootkey ready", "source", source, "generated", generated)
	if *hintsOnly {
		printHints(*ourHost, *ourIP, *ourPort, rootkeyHex, rootkeyKey)
		return
	}

	autoAck := autoAckDefault && !*noAutoAck
	cfg := Config{
		TSPAddr:         *tspAddr,
		HTTPAddr:        *httpAddr,
		RootkeyHex:      rootkeyHex,
		RootkeyKey:      rootkeyKey,
		SessionKeyHex:   *sessionKeyFlag,
		EncryptDownlink: *encryptDown,
		AutoAck:         autoAck,
		PKIMode:         *pkiMode,
		APIKey:          *apiKeyFlag,
		OnAuth:          *onAuth,
		Logger:          log,
		OurHost:         *ourHost,
		OurIP:           *ourIP,
		OurPort:         *ourPort,
	}
	srv, err := NewServer(cfg)
	if err != nil {
		log.Error("server init failed", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Start(ctx); err != nil {
		log.Error("server start failed", "err", err)
		os.Exit(1)
	}
	printHints(*ourHost, *ourIP, *ourPort, rootkeyHex, rootkeyKey)
	log.Info("server started", "version", version, "pki_mode", *pkiMode, "auto_ack", autoAck,
		"encrypt_downlink", *encryptDown, "control_api_auth", *apiKeyFlag != "")
	if *apiKeyFlag == "" && *httpAddr != "" && !isLoopbackListen(*httpAddr) {
		log.Warn("control API has no API key and is bound to a non-loopback address; do not expose it publicly")
	}

	<-ctx.Done()
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Stop(shutdownCtx)
	log.Info("stopped")
}

func isLoopbackListen(addr string) bool {
	if strings.HasPrefix(addr, "127.") || strings.HasPrefix(addr, "localhost:") || strings.HasPrefix(addr, "[::1]") {
		return true
	}
	host, _, err := splitHostPortLoose(addr)
	if err != nil {
		return false
	}
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func splitHostPortLoose(addr string) (string, string, error) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return addr, "", nil
	}
	return strings.Trim(addr[:i], "[]"), addr[i+1:], nil
}
