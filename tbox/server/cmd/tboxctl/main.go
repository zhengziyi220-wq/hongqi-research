// tboxctl is a small CLI control client for tbox-tsp-server's HTTP API.
// It does not talk to the T-Box directly; the Go server handles TSP.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const version = "0.1.0"

type notifyResp struct {
	Source       int    `json:"source"`
	Error        int    `json:"error"`
	TimestampHex string `json:"timestampHex"`
	DataHex      string `json:"dataHex"`
}

type tokenDataResp struct {
	MID          int    `json:"mid"`
	TimestampHex string `json:"timestampHex"`
	DataHex      string `json:"dataHex"`
}

type heartbeatResp struct {
	TimestampHex string `json:"timestampHex"`
}

type vehicleResp struct {
	VIN    string `json:"vin"`
	IMEI   string `json:"imei"`
	ICCID  string `json:"iccid"`
	IVISN  string `json:"iviSn"`
	TBoxSN string `json:"tboxSn"`
}

type statusResp struct {
	State         string         `json:"state"`
	Authenticated bool           `json:"authenticated"`
	Vehicle       *vehicleResp   `json:"vehicle"`
	LastNotify    *notifyResp    `json:"lastNotify"`
	LastCond      *notifyResp    `json:"lastCond"`
	LastRtSet     *notifyResp    `json:"lastRtSet"`
	LastLocation  *notifyResp    `json:"lastLocation"`
	LastDiag      *notifyResp    `json:"lastDiag"`
	LastHeartbeat *heartbeatResp `json:"lastHeartbeat"`
	LastEmergency *tokenDataResp `json:"lastEmergency"`
	LastVehCond   *tokenDataResp `json:"lastVehCond"`
	LastAlarm     *tokenDataResp `json:"lastAlarm"`
	CertState     string         `json:"certState"`
	PKIMode       string         `json:"pkiMode"`
	UptimeSeconds float64        `json:"uptimeSeconds"`
}

func envOr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func usage() {
	fmt.Printf(`tboxctl %s — tbox-tsp-server 控制客户端

用法:
  tboxctl [选项] <命令> [参数...]

选项:
  --server <url>      服务端控制 API（默认 %s，或 TBOX_SERVER）
  --api-key <key>     API Key（默认 TBOX_API_KEY / CONTROL_API_KEY）
  --json              status/watch 输出原始 JSON
  --timeout <dur>     单次请求超时（默认 8s）
  --interval <dur>    watch 刷新间隔（默认 2s）

命令:
  status                         查看连接/车辆/最近上行
  watch                          持续轮询状态
  health                         健康检查
  lock | unlock | find           锁车/解锁/寻车
  light [0|1]                    灯光
  trunk [0|1|open|close]         后备箱
  ac on|off | ac_on | ac_off     空调开关
  ac-temp <0..255>               空调温度值
  engine on|off                  发动机
  seat driver|passenger [0|1]    座椅
  tlv <t,v> [t,v ...]            原始 RtCtrl TLV
  cond [base|<hex>]              条件查询
  rtset <t,v> [t,v ...]          远程设置
  location [base|<hex>]          位置查询
  diag <hex>                     诊断请求
  raw '<json>'                   直接 POST /control
  version

示例:
  tboxctl --server http://127.0.0.1:8080 --api-key "$CONTROL_API_KEY" status
  tboxctl lock
  tboxctl ac-temp 24
  tboxctl tlv 1,1 20,1 22,24
`, version, envOr("TBOX_SERVER", "http://127.0.0.1:8080"))
}

type client struct {
	baseURL  string
	apiKey   string
	http     *http.Client
	jsonOut  bool
	interval time.Duration
}

func (c *client) do(method, path string, body any) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.baseURL+path, reader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, b, nil
}

func (c *client) control(body any) error {
	code, b, err := c.do("POST", "/control", body)
	if err != nil {
		return err
	}
	if code == 200 {
		fmt.Println("OK")
		return nil
	}
	return responseError(code, b)
}

func responseError(code int, b []byte) error {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(b, &e)
	msg := strings.TrimSpace(e.Error)
	if msg == "" {
		msg = strings.TrimSpace(string(b))
	}
	switch code {
	case 401:
		return fmt.Errorf("401 unauthorized: %s（请设置 --api-key 或 TBOX_API_KEY）", msg)
	case 409:
		return fmt.Errorf("409 T-Box 未认证: %s", msg)
	default:
		return fmt.Errorf("HTTP %d: %s", code, msg)
	}
}

func (c *client) statusOnce() (statusResp, []byte, error) {
	code, b, err := c.do("GET", "/status", nil)
	if err != nil {
		return statusResp{}, nil, err
	}
	if code != 200 {
		return statusResp{}, b, responseError(code, b)
	}
	var st statusResp
	if err := json.Unmarshal(b, &st); err != nil {
		return statusResp{}, b, fmt.Errorf("status json: %w", err)
	}
	return st, b, nil
}

func fmtNotify(n *notifyResp) string {
	if n == nil {
		return "-"
	}
	parts := []string{fmt.Sprintf("source=%d", n.Source), fmt.Sprintf("error=%d", n.Error)}
	if n.DataHex != "" {
		parts = append(parts, "data="+n.DataHex)
	} else {
		parts = append(parts, "data=(empty)")
	}
	if n.TimestampHex != "" {
		parts = append(parts, "ts="+n.TimestampHex)
	}
	return strings.Join(parts, " ")
}

func fmtUptime(sec float64) string {
	s := int(sec)
	if s < 0 {
		s = 0
	}
	h, m, r := s/3600, (s%3600)/60, s%60
	if h > 0 {
		return fmt.Sprintf("%dh %dm %ds", h, m, r)
	}
	if m > 0 {
		return fmt.Sprintf("%dm %ds", m, r)
	}
	return fmt.Sprintf("%ds", r)
}

func printStatus(st statusResp) {
	fmt.Printf("state:         %s\n", st.State)
	fmt.Printf("authenticated: %v\n", st.Authenticated)
	if st.Vehicle != nil {
		fmt.Printf("vehicle:       VIN=%s IMEI=%s ICCID=%s\n", st.Vehicle.VIN, st.Vehicle.IMEI, st.Vehicle.ICCID)
		fmt.Printf("               IVI_SN=%s TBox_SN=%s\n", st.Vehicle.IVISN, st.Vehicle.TBoxSN)
	}
	fmt.Printf("certState:     %s\n", orDash(st.CertState))
	fmt.Printf("pkiMode:       %s\n", orDash(st.PKIMode))
	fmt.Printf("uptime:        %s\n", fmtUptime(st.UptimeSeconds))
	if st.LastHeartbeat != nil {
		fmt.Printf("lastHeartbeat: %s\n", st.LastHeartbeat.TimestampHex)
	}
	fmt.Printf("lastNotify:    %s\n", fmtNotify(st.LastNotify))
	fmt.Printf("lastCond:      %s\n", fmtNotify(st.LastCond))
	fmt.Printf("lastRtSet:     %s\n", fmtNotify(st.LastRtSet))
	fmt.Printf("lastLocation:  %s\n", fmtNotify(st.LastLocation))
	fmt.Printf("lastDiag:      %s\n", fmtNotify(st.LastDiag))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func printPrettyJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

func parsePairs(args []string) ([][2]int, error) {
	if len(args) == 0 {
		return nil, errors.New("need type,value pairs")
	}
	out := make([][2]int, 0, len(args))
	for _, tok := range args {
		parts := strings.FieldsFunc(tok, func(r rune) bool { return r == ',' || r == ':' })
		if len(parts) != 2 {
			return nil, fmt.Errorf("bad pair %q (want type,value)", tok)
		}
		t, err1 := strconv.Atoi(parts[0])
		v, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || t < 0 || t > 255 || v < 0 || v > 255 {
			return nil, fmt.Errorf("pair %q out of range 0..255", tok)
		}
		out = append(out, [2]int{t, v})
	}
	return out, nil
}

func parseHexArg(s string) (string, error) {
	h := strings.NewReplacer("0x", "", "0X", "", " ", "", ":", "", "_", "", "-", "").Replace(s)
	if h == "" {
		return "", errors.New("empty hex")
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", fmt.Errorf("bad hex: %w", err)
	}
	return strings.ToLower(h), nil
}

func parseOnOff(s string, def int) (int, error) {
	if s == "" {
		return def, nil
	}
	switch strings.ToLower(s) {
	case "1", "on", "open", "true", "yes":
		return 1, nil
	case "0", "off", "close", "false", "no":
		return 0, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 || v > 255 {
		return 0, fmt.Errorf("value %q must be 0/1/on/off/open/close or 0..255", s)
	}
	return v, nil
}

func main() {
	server := flag.String("server", envOr("TBOX_SERVER", "http://127.0.0.1:8080"), "control API base URL")
	apiKey := flag.String("api-key", envOr("TBOX_API_KEY", envOr("CONTROL_API_KEY", "")), "control API key")
	jsonOut := flag.Bool("json", false, "print raw JSON for status/watch")
	timeout := flag.Duration("timeout", 8*time.Second, "request timeout")
	interval := flag.Duration("interval", 2*time.Second, "watch interval")
	flag.Usage = usage
	flag.Parse()
	args := flag.Args()
	// Allow --json after the command as well: `tboxctl status --json`.
	cleaned := args[:0]
	for _, a := range args {
		if a == "--json" || a == "-json" {
			*jsonOut = true
			continue
		}
		cleaned = append(cleaned, a)
	}
	args = cleaned
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage()
		return
	}
	if args[0] == "version" {
		fmt.Println("tboxctl", version)
		return
	}
	c := &client{
		baseURL:  strings.TrimRight(*server, "/"),
		apiKey:   strings.TrimSpace(*apiKey),
		http:     &http.Client{Timeout: *timeout},
		jsonOut:  *jsonOut,
		interval: *interval,
	}
	cmd := args[0]
	rest := args[1:]
	var err error
	switch cmd {
	case "status":
		st, b, e := c.statusOnce()
		if e != nil {
			err = e
			break
		}
		if c.jsonOut {
			err = printPrettyJSON(b)
		} else {
			printStatus(st)
		}
	case "watch":
		for {
			st, b, e := c.statusOnce()
			if e != nil {
				err = e
				break
			}
			if c.jsonOut {
				fmt.Println(string(b))
			} else {
				fmt.Printf("--- %s ---\n", time.Now().Format("15:04:05"))
				printStatus(st)
			}
			time.Sleep(c.interval)
		}
	case "health":
		var code int
		var b []byte
		code, b, err = c.do("GET", "/healthz", nil)
		if err == nil {
			if code != 200 {
				err = responseError(code, b)
			} else {
				fmt.Println("OK")
			}
		}
	case "lock", "unlock", "find":
		err = c.control(map[string]any{"command": cmd, "value": 1})
	case "light", "trunk":
		v := 1
		if len(rest) > 0 {
			v, err = parseOnOff(rest[0], 1)
			if err != nil {
				break
			}
		}
		err = c.control(map[string]any{"command": cmd, "value": v})
	case "ac":
		if len(rest) == 0 {
			err = errors.New("ac needs on|off")
			break
		}
		switch strings.ToLower(rest[0]) {
		case "on":
			err = c.control(map[string]any{"command": "ac_on", "value": 1})
		case "off":
			err = c.control(map[string]any{"command": "ac_off", "value": 0})
		default:
			err = fmt.Errorf("ac needs on|off, got %q", rest[0])
		}
	case "ac_on", "ac_off":
		err = c.control(map[string]any{"command": cmd, "value": 1})
	case "ac-temp":
		if len(rest) == 0 {
			err = errors.New("ac-temp needs a value 0..255")
			break
		}
		v, e := strconv.Atoi(rest[0])
		if e != nil || v < 0 || v > 255 {
			err = errors.New("ac-temp value must be 0..255")
			break
		}
		err = c.control(map[string]any{"command": "ac_temp", "value": v})
	case "engine":
		if len(rest) == 0 {
			err = errors.New("engine needs on|off")
			break
		}
		v, e := parseOnOff(rest[0], 1)
		if e != nil {
			err = e
			break
		}
		name := "engine_off"
		if v == 1 {
			name = "engine_on"
		}
		err = c.control(map[string]any{"command": name, "value": v})
	case "seat":
		if len(rest) == 0 {
			err = errors.New("seat needs driver|passenger [value]")
			break
		}
		seat := strings.ToLower(rest[0])
		if seat != "driver" && seat != "passenger" {
			err = errors.New("seat must be driver|passenger")
			break
		}
		v := 1
		if len(rest) > 1 {
			v, err = parseOnOff(rest[1], 1)
			if err != nil {
				break
			}
		}
		err = c.control(map[string]any{"command": "seat_" + seat, "value": v})
	case "tlv":
		var pairs [][2]int
		pairs, err = parsePairs(rest)
		if err == nil {
			err = c.control(map[string]any{"tlv": pairs})
		}
	case "rtset":
		var pairs [][2]int
		pairs, err = parsePairs(rest)
		if err == nil {
			err = c.control(map[string]any{"rtset": pairs})
		}
	case "cond":
		val := "base"
		if len(rest) > 0 {
			if strings.ToLower(rest[0]) == "base" {
				val = "base"
			} else {
				val, err = parseHexArg(rest[0])
			}
		}
		if err == nil {
			err = c.control(map[string]any{"cond": val})
		}
	case "location":
		val := "base"
		if len(rest) > 0 {
			if strings.ToLower(rest[0]) == "base" {
				val = "base"
			} else {
				val, err = parseHexArg(rest[0])
			}
		}
		if err == nil {
			err = c.control(map[string]any{"location": val})
		}
	case "diag":
		if len(rest) == 0 {
			err = errors.New("diag needs hex payload")
			break
		}
		var h string
		h, err = parseHexArg(rest[0])
		if err == nil {
			err = c.control(map[string]any{"diag": h})
		}
	case "raw":
		if len(rest) == 0 {
			err = errors.New("raw needs JSON argument")
			break
		}
		var body any
		if e := json.Unmarshal([]byte(strings.Join(rest, " ")), &body); e != nil {
			err = fmt.Errorf("bad JSON: %w", e)
			break
		}
		err = c.control(body)
	default:
		err = fmt.Errorf("unknown command %q（用 tboxctl help 查看）", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
