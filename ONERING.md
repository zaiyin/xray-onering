# OneRing (Xray 26.11.9 port)

Port of the OneRing WebSocket method (originally by [dharak36](https://github.com/dharak36/xray-onering)) to Xray-core v26.11.9.

## Usage

Set `serverName`/`sni` to `onering:<origin-domain>:<cover-domain>` with `network: websocket`, e.g.:

```
address: cover-domain
port: 443
host: origin-domain
serverName: onering:origin-domain:cover-domain
```

The TCP connection goes to the configured `address` (the cover domain in this example). Standard SNI extension `0x0000` carries the origin domain; custom extension `0xff00` carries the cover domain. Both names are visible in the ClientHello (this is not ECH).

## Difference from the original build

The original binary silently disabled certificate verification. This port preserves Xray's configured TLS verification policy instead. Keep verification enabled and use a certificate valid for the origin domain; disabling verification removes protection against server impersonation.

## Files

- `transport/internet/websocket/onering.go` — parsing, ClientHello spec, TLS handshake
- `transport/internet/websocket/dialer.go` — dialer integration
- `transport/internet/websocket/onering_test.go` — tests

License: MPL 2.0 (inherited from Xray-core).
