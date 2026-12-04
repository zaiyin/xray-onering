package websocket

import (
	"context"
	stdtls "crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"strings"

	utls "github.com/refraction-networking/utls"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

// OneRing is limited to native WebSocket TLS; other transports stay upstream.
func parseOneRing(name string) (origin, cover string, enabled bool, err error) {
	if !strings.HasPrefix(name, "onering:") {
		return "", "", false, nil
	}
	parts := strings.Split(name, ":")
	if len(parts) != 3 || !oneRingDomain(parts[1]) || !oneRingDomain(parts[2]) {
		return "", "", true, fmt.Errorf("OneRing requires onering:<origin DNS name>:<cover DNS name>")
	}
	return parts[1], parts[2], true, nil
}

func oneRingDomain(name string) bool {
	if len(name) == 0 || len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validateOneRingTLS(config *stdtls.Config) error {
	if len(config.EncryptedClientHelloConfigList) != 0 {
		return fmt.Errorf("OneRing cannot be combined with ECH")
	}
	if config.MinVersion > stdtls.VersionTLS13 || config.MaxVersion != 0 && config.MaxVersion < stdtls.VersionTLS12 {
		return fmt.Errorf("OneRing requires TLS 1.2 or TLS 1.3")
	}
	if config.MaxVersion != 0 && config.MinVersion > config.MaxVersion {
		return fmt.Errorf("OneRing TLS minimum exceeds maximum")
	}
	if len(config.CipherSuites) != 0 || len(config.CurvePreferences) != 0 {
		return fmt.Errorf("OneRing uses a fixed cipher and curve profile; remove custom cipherSuites and curvePreferences")
	}
	return nil
}

// Recovered from the old upgradeTls at 0xfa95e0: SNI-like cover payload in
// private extension 0xff00 precedes the real origin SNI. Neither name is hidden.
func oneRingSpec(origin, cover string, config *stdtls.Config) *utls.ClientHelloSpec {
	payload := make([]byte, 5+len(cover))
	binary.BigEndian.PutUint16(payload, uint16(3+len(cover)))
	payload[2] = 0 // host_name
	binary.BigEndian.PutUint16(payload[3:], uint16(len(cover)))
	copy(payload[5:], cover)
	versions := []uint16{utls.VersionTLS13, utls.VersionTLS12}
	minVersion, maxVersion := uint16(utls.VersionTLS12), uint16(utls.VersionTLS13)
	if config.MinVersion == stdtls.VersionTLS13 {
		minVersion = utls.VersionTLS13
		versions = []uint16{utls.VersionTLS13}
	}
	if config.MaxVersion == stdtls.VersionTLS12 {
		maxVersion = utls.VersionTLS12
		versions = []uint16{utls.VersionTLS12}
	}
	return &utls.ClientHelloSpec{
		TLSVersMin:         minVersion,
		TLSVersMax:         maxVersion,
		CipherSuites:       []uint16{0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xc030, 0xcca8},
		CompressionMethods: []uint8{0},
		Extensions: []utls.TLSExtension{
			&utls.GenericExtension{Id: 0xff00, Data: payload},
			&utls.SNIExtension{ServerName: origin},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256, utls.CurveP384}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501}},
			&utls.SupportedVersionsExtension{Versions: versions},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519}}},
			&utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
			&utls.ExtendedMasterSecretExtension{},
			&utls.SessionTicketExtension{},
		},
	}
}

func oneRingTLS(ctx context.Context, conn net.Conn, config *stdtls.Config, cover string) (net.Conn, error) {
	cn := xraytls.UClient(conn, config, &utls.HelloCustom).(*xraytls.UConn)
	if err := cn.ApplyPreset(oneRingSpec(config.ServerName, cover, config)); err != nil {
		return nil, fmt.Errorf("OneRing ClientHello: %w", err)
	}
	// Unlike the old binary, certificate verification and Xray pinning remain on.
	if err := cn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("OneRing TLS handshake: %w", err)
	}
	return cn, nil
}
