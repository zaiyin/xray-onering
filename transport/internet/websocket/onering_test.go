package websocket

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func TestOneRingNames(t *testing.T) {
	origin, cover, enabled, err := parseOneRing("onering:origin.example:cover.example")
	if err != nil || !enabled || origin != "origin.example" || cover != "cover.example" {
		t.Fatalf("unexpected parse: %q %q %v %v", origin, cover, enabled, err)
	}
	if _, _, enabled, err := parseOneRing("ordinary.example"); enabled || err != nil {
		t.Fatal("ordinary TLS must stay unchanged")
	}
	for _, input := range []string{
		"onering:", "onering:origin.example", "onering::cover.example",
		"onering:origin.example:", "onering:origin.example:cover.example:extra",
		"onering:127.0.0.1:cover.example", "onering:-bad.example:cover.example",
		"onering:origin.example:bad/name", "onering:origin.example:bad\r\nname",
		"onering:" + strings.Repeat("a", 64) + ":cover.example",
	} {
		if _, _, enabled, err := parseOneRing(input); !enabled || err == nil {
			t.Errorf("accepted malformed name %q", input)
		}
	}
}

func TestOneRingClientHello(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	cn := utls.UClient(client, &utls.Config{ServerName: "origin.example"}, utls.HelloCustom)
	spec := oneRingSpec("origin.example", "cover.example", &tls.Config{})
	if !reflect.DeepEqual(spec.CipherSuites, []uint16{0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xc030, 0xcca8}) {
		t.Fatal("cipher profile differs from recovered binary")
	}
	if err := cn.ApplyPreset(spec); err != nil {
		t.Fatal(err)
	}
	if err := cn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	// Parse the serialized handshake, not only the in-memory extension objects.
	r := bytes.NewReader(cn.HandshakeState.Hello.Raw)
	skip := func(n int) {
		t.Helper()
		if n < 0 || n > r.Len() {
			t.Fatal("truncated ClientHello")
		}
		r.Seek(int64(n), io.SeekCurrent)
	}
	u8 := func() int {
		t.Helper()
		b, err := r.ReadByte()
		if err != nil {
			t.Fatal(err)
		}
		return int(b)
	}
	u16 := func() int {
		t.Helper()
		var n uint16
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			t.Fatal(err)
		}
		return int(n)
	}
	skip(4 + 2 + 32) // handshake header, legacy version, random
	skip(u8())       // session ID
	skip(u16())      // ciphers
	skip(u8())       // compression
	if length := u16(); length != r.Len() {
		t.Fatal("invalid extension block length")
	}
	var ids []int
	for r.Len() > 0 {
		id, length := u16(), u16()
		data := make([]byte, length)
		if _, err := io.ReadFull(r, data); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		if id == 0xff00 || id == 0 {
			name := "origin.example"
			if id == 0xff00 {
				name = "cover.example"
			}
			if len(data) != 5+len(name) || int(binary.BigEndian.Uint16(data)) != 3+len(name) || data[2] != 0 || int(binary.BigEndian.Uint16(data[3:])) != len(name) || string(data[5:]) != name {
				t.Fatalf("extension %#x has wrong DNS payload: %x", id, data)
			}
		}
	}
	if !reflect.DeepEqual(ids, []int{0xff00, 0, 10, 11, 13, 43, 51, 16, 23, 35}) {
		t.Fatalf("extension order differs from recovered binary: %v", ids)
	}
}

func TestOneRingCertificateVerification(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	name := server.Certificate().DNSNames[0]
	for _, tc := range []struct {
		name      string
		config    *tls.Config
		wantError bool
	}{
		{"trusted", &tls.Config{ServerName: name, RootCAs: pool}, false},
		{"untrusted", &tls.Config{ServerName: name, RootCAs: x509.NewCertPool()}, true},
		{"wrong hostname", &tls.Config{ServerName: "wrong.invalid", RootCAs: pool}, true},
		{"TLS 1.2", &tls.Config{ServerName: name, RootCAs: pool, MaxVersion: tls.VersionTLS12}, false},
		{"TLS 1.3", &tls.Config{ServerName: name, RootCAs: pool, MinVersion: tls.VersionTLS13}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			cn, err := oneRingTLS(ctx, conn, tc.config, "cover.example")
			if (err != nil) != tc.wantError {
				t.Fatalf("handshake error = %v, wantError = %v", err, tc.wantError)
			}
			if cn != nil {
				cn.Close()
			}
		})
	}
}

func TestOneRingRejectsConflictingTLS(t *testing.T) {
	if err := validateOneRingTLS(&tls.Config{}); err != nil {
		t.Fatal(err)
	}
	for _, config := range []*tls.Config{
		{EncryptedClientHelloConfigList: []byte{1}},
		{MaxVersion: tls.VersionTLS11},
		{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS12},
		{CipherSuites: []uint16{0xc02f}},
		{CurvePreferences: []tls.CurveID{tls.X25519}},
	} {
		if err := validateOneRingTLS(config); err == nil {
			t.Errorf("accepted conflicting TLS configuration: %+v", config)
		}
	}
}
