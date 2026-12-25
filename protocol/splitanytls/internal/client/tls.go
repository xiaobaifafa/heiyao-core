package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	FingerprintChrome     = "chrome"
	FingerprintSafari     = "safari"
	FingerprintFirefox    = "firefox"
	FingerprintIOS        = "ios"
	FingerprintEdge       = "edge"
	FingerprintRandomized = "randomized"
	FingerprintGolang     = "golang"
)

type PeerDialerFunc func(ctx context.Context, ep PeerEndpoint, fingerprint string, insecure bool) (net.Conn, error)

func ValidateFingerprint(fingerprint string) error {
	switch strings.ToLower(strings.TrimSpace(fingerprint)) {
	case "", FingerprintChrome, FingerprintSafari, FingerprintFirefox, FingerprintIOS, FingerprintEdge, FingerprintRandomized, FingerprintGolang:
		return nil
	default:
		return fmt.Errorf("client: unsupported tls fingerprint %q", fingerprint)
	}
}

func DialPeerConn(ctx context.Context, ep PeerEndpoint, defaultFP string, defaultInsecure bool, customDialer PeerDialerFunc) (net.Conn, error) {
	fingerprint := strings.TrimSpace(ep.Fingerprint)
	if fingerprint == "" {
		fingerprint = defaultFP
	}
	if fingerprint == "" {
		fingerprint = FingerprintChrome
	}
	if err := ValidateFingerprint(fingerprint); err != nil {
		return nil, err
	}
	insecure := defaultInsecure
	if ep.TLSInsecure != nil {
		insecure = *ep.TLSInsecure
	}
	resolved := ep
	if resolved.ServerName == "" && len(resolved.ServerNames) > 0 {
		resolved.ServerName = resolved.ServerNames[randIntN(len(resolved.ServerNames))]
	}
	if resolved.ShortID == "" && len(resolved.ShortIDs) > 0 {
		resolved.ShortID = resolved.ShortIDs[randIntN(len(resolved.ShortIDs))]
	}
	mode := strings.ToLower(strings.TrimSpace(resolved.SecurityMode))
	if mode == "" {
		mode = "tls"
	}
	switch mode {
	case "reality", "tls":
		if customDialer == nil {
			return nil, errors.New("client: split-anytls requires an injected sing-box peer dialer")
		}
		return customDialer(ctx, resolved, fingerprint, insecure)
	default:
		return nil, fmt.Errorf("client: unsupported security_mode %q", mode)
	}
}
