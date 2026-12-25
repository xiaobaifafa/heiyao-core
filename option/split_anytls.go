package option

import (
	"bytes"
	stdjson "encoding/json"

	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

type SplitAnyTLSOutboundOptions struct {
	DialerOptions
	PeerA             SplitAnyTLSPeerOptions `json:"peer_a"`
	PeerB             SplitAnyTLSPeerOptions `json:"peer_b"`
	PSK               string                 `json:"psk"`
	SNI               string                 `json:"sni,omitempty"`
	Fingerprint       string                 `json:"fingerprint,omitempty"`
	Insecure          bool                   `json:"insecure,omitempty"`
	Policy            stdjson.RawMessage     `json:"policy,omitempty"`
	HandshakeTimeout  badoption.Duration     `json:"handshake_timeout,omitempty"`
	OpenStreamTimeout badoption.Duration     `json:"open_stream_timeout,omitempty"`
}

type SplitAnyTLSPeerOptions struct {
	Addr         string                         `json:"addr,omitempty"`
	Server       string                         `json:"server,omitempty"`
	ServerPort   uint16                         `json:"server_port,omitempty"`
	SecurityMode string                         `json:"security_mode,omitempty"`
	ServerName   string                         `json:"server_name,omitempty"`
	ServerNames  []string                       `json:"server_names,omitempty"`
	Fingerprint  string                         `json:"fingerprint,omitempty"`
	Insecure     *bool                          `json:"insecure,omitempty"`
	ALPN         badoption.Listable[string]     `json:"alpn,omitempty"`
	PublicKey    string                         `json:"public_key,omitempty"`
	ShortID      string                         `json:"short_id,omitempty"`
	ShortIDs     []string                       `json:"short_ids,omitempty"`
	TLS          *SplitAnyTLSPeerTLSOptions     `json:"tls,omitempty"`
	Reality      *SplitAnyTLSPeerRealityOptions `json:"reality,omitempty"`

	legacyAddress string
	legacyString  bool
}

type SplitAnyTLSPeerTLSOptions struct {
	ServerName  string                     `json:"server_name,omitempty"`
	ALPN        badoption.Listable[string] `json:"alpn,omitempty"`
	Fingerprint string                     `json:"fingerprint,omitempty"`
	Insecure    *bool                      `json:"insecure,omitempty"`
}

type SplitAnyTLSPeerRealityOptions struct {
	ServerName  string   `json:"server_name,omitempty"`
	ServerNames []string `json:"server_names,omitempty"`
	PublicKey   string   `json:"public_key,omitempty"`
	ShortID     string   `json:"short_id,omitempty"`
	ShortIDs    []string `json:"short_ids,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
}

func (o *SplitAnyTLSPeerOptions) UnmarshalJSON(content []byte) error {
	content = bytes.TrimSpace(content)
	if len(content) == 0 || bytes.Equal(content, []byte("null")) {
		*o = SplitAnyTLSPeerOptions{}
		return nil
	}
	if content[0] == '"' {
		var address string
		if err := stdjson.Unmarshal(content, &address); err != nil {
			return err
		}
		*o = SplitAnyTLSPeerOptions{legacyAddress: address, legacyString: true}
		return nil
	}
	type rawPeer SplitAnyTLSPeerOptions
	var parsed rawPeer
	if err := json.UnmarshalDisallowUnknownFields(content, &parsed); err != nil {
		return err
	}
	*o = SplitAnyTLSPeerOptions(parsed)
	return nil
}

func (o SplitAnyTLSPeerOptions) MarshalJSON() ([]byte, error) {
	if o.legacyString {
		return stdjson.Marshal(o.legacyAddress)
	}
	type rawPeer SplitAnyTLSPeerOptions
	return stdjson.Marshal(rawPeer(o))
}

func (o SplitAnyTLSPeerOptions) LegacyAddress() string {
	if !o.legacyString {
		return ""
	}
	return o.legacyAddress
}
