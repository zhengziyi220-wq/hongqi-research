package main

import (
	"reflect"
	"testing"
)

func TestParsePairs(t *testing.T) {
	got, err := parsePairs([]string{"1,1", "20:1", "22,24"})
	if err != nil {
		t.Fatal(err)
	}
	want := [][2]int{{1, 1}, {20, 1}, {22, 24}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for _, bad := range [][]string{{"1"}, {"1,256"}, {"a,b"}, {"1,2,3"}} {
		if _, err := parsePairs(bad); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}
}

func TestParseHexArg(t *testing.T) {
	got, err := parseHexArg("0x01 02:03")
	if err != nil || got != "010203" {
		t.Fatalf("got %q err %v", got, err)
	}
	for _, bad := range []string{"", "0x1", "zz", "123"} {
		if _, err := parseHexArg(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestParseOnOff(t *testing.T) {
	cases := map[string]int{"": 1, "1": 1, "on": 1, "open": 1, "0": 0, "off": 0, "close": 0, "24": 24}
	for in, want := range cases {
		got, err := parseOnOff(in, 1)
		if err != nil || got != want {
			t.Fatalf("parseOnOff(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if _, err := parseOnOff("x", 1); err == nil {
		t.Fatal("expected error")
	}
}

func TestFmtNotify(t *testing.T) {
	if got := fmtNotify(nil); got != "-" {
		t.Fatalf("nil = %q", got)
	}
	got := fmtNotify(&notifyResp{Source: 1, Error: 0, DataHex: "00", TimestampHex: "aa"})
	if got != "source=1 error=0 data=00 ts=aa" {
		t.Fatalf("got %q", got)
	}
}
