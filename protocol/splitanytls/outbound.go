package splitanytls

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/splitanytls/internal/client"
	"github.com/sagernet/sing-box/protocol/splitanytls/internal/protocol"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	defaultPeerDialTimeout     = 5 * time.Second
	defaultTLSHandshakeTimeout = 8 * time.Second
	defaultOpenStreamTimeout   = 3 * time.Second
)

func logDebugContext(logger log.ContextLogger, ctx context.Context, args ...any) {
	logger.DebugContext(ctx, fmt.Sprintf("%v", args))
}

func logInfoContext(logger log.ContextLogger, ctx context.Context, args ...any) {
	logger.InfoContext(ctx, fmt.Sprintf("%v", args))
}

func logErrorContext(logger log.ContextLogger, ctx context.Context, args ...any) {
	logger.ErrorContext(ctx, fmt.Sprintf("%v", args))
}

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.SplitAnyTLSOutboundOptions](registry, C.TypeSplitAnyTLS, NewOutbound)
}

var _ adapter.Outbound = (*Outbound)(nil)

type Outbound struct {
	outbound.Adapter
	ctx              context.Context
	logger           log.ContextLogger
	peerDialer       N.Dialer
	domainResolver   *option.DomainResolveOptions
	handshakeTimeout time.Duration
	clientOptions    client.ClientConfig
	splitClient      *client.SplitClient
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SplitAnyTLSOutboundOptions) (adapter.Outbound, error) {
	if strings.TrimSpace(options.PSK) == "" {
		return nil, E.New("split-anytls requires psk")
	}
	fingerprint := strings.ToLower(strings.TrimSpace(options.Fingerprint))
	if fingerprint == "" {
		fingerprint = client.FingerprintChrome
	}
	if err := client.ValidateFingerprint(fingerprint); err != nil {
		return nil, err
	}

	policy, err := protocol.MergeSplitPolicyJSON(options.Policy, nil)
	if err != nil {
		return nil, E.Cause(err, "invalid split-anytls policy")
	}

	peerA := buildPeerEndpoint(client.PeerA, policy.Peers.PeerA, options.PeerA.LegacyAddress(), options.SNI, fingerprint, options.Insecure)
	peerB := buildPeerEndpoint(client.PeerB, policy.Peers.PeerB, options.PeerB.LegacyAddress(), options.SNI, fingerprint, options.Insecure)
	if err := applyPeerOptions(&peerA, options.PeerA); err != nil {
		return nil, E.Cause(err, "invalid peer_a")
	}
	if err := applyPeerOptions(&peerB, options.PeerB); err != nil {
		return nil, E.Cause(err, "invalid peer_b")
	}
	if peerA.Addr == "" && peerB.Addr == "" {
		return nil, E.New("split-anytls requires at least one peer address")
	}
	if peerA.Addr != "" {
		if _, _, err := parsePeerAddress(peerA.Addr); err != nil {
			return nil, E.Cause(err, "invalid peer_a address")
		}
	}
	if peerB.Addr != "" {
		if _, _, err := parsePeerAddress(peerB.Addr); err != nil {
			return nil, E.Cause(err, "invalid peer_b address")
		}
	}
	copyEndpointToPolicy(policy, peerA)
	copyEndpointToPolicy(policy, peerB)
	if err := policy.ValidateClient(); err != nil {
		return nil, E.Cause(err, "invalid split-anytls client policy")
	}

	dialOptions := options.DialerOptions
	dialTimeout := time.Duration(dialOptions.ConnectTimeout)
	if dialTimeout <= 0 {
		dialTimeout = defaultPeerDialTimeout
		dialOptions.ConnectTimeout = badoption.Duration(dialTimeout)
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        dialOptions,
		RemoteIsDomain: peerAddressIsDomain(peerA.Addr) || peerAddressIsDomain(peerB.Addr),
	})
	if err != nil {
		return nil, err
	}

	handshakeTimeout := time.Duration(options.HandshakeTimeout)
	if handshakeTimeout <= 0 {
		handshakeTimeout = defaultTLSHandshakeTimeout
	}
	openStreamTimeout := time.Duration(options.OpenStreamTimeout)
	if openStreamTimeout <= 0 {
		openStreamTimeout = defaultOpenStreamTimeout
	}

	handler := &Outbound{
		Adapter:          outbound.NewAdapterWithDialerOptions(C.TypeSplitAnyTLS, tag, []string{N.NetworkTCP, N.NetworkUDP}, dialOptions),
		ctx:              ctx,
		logger:           logger,
		peerDialer:       outboundDialer,
		domainResolver:   options.DomainResolver,
		handshakeTimeout: handshakeTimeout,
	}
	handler.clientOptions = client.ClientConfig{
		Logger:            logger,
		PSK:               []byte(options.PSK),
		PeerA:             peerA,
		PeerB:             peerB,
		Fingerprint:       fingerprint,
		TLSInsecure:       options.Insecure,
		Policy:            policy,
		PeerDialer:        handler.dialPeer,
		OpenStreamTimeout: openStreamTimeout,
	}
	return handler, nil
}

func buildPeerEndpoint(id client.PeerID, policyPeer protocol.PeerPolicy, fallbackAddress, fallbackSNI, fallbackFingerprint string, fallbackInsecure bool) client.PeerEndpoint {
	address := strings.TrimSpace(policyPeer.Addr)
	if address == "" {
		address = strings.TrimSpace(fallbackAddress)
	}
	fallbackSNI = strings.TrimSpace(fallbackSNI)
	fallbackFingerprint = strings.TrimSpace(fallbackFingerprint)
	mode := policyPeer.NormalizedSecurityMode()
	endpoint := client.PeerEndpoint{
		ID:           id,
		Addr:         address,
		SecurityMode: mode,
	}
	if mode == "reality" {
		endpoint.ServerNames = append([]string(nil), policyPeer.Reality.ServerNames...)
		if len(endpoint.ServerNames) == 0 && fallbackSNI != "" {
			endpoint.ServerName = fallbackSNI
		}
		endpoint.PublicKey = strings.TrimSpace(policyPeer.Reality.PublicKey)
		endpoint.ShortIDs = append([]string(nil), policyPeer.Reality.ShortIDs...)
		endpoint.Fingerprint = strings.TrimSpace(policyPeer.Reality.Fingerprint)
	} else {
		endpoint.ServerName = strings.TrimSpace(policyPeer.TLS.ServerName)
		if endpoint.ServerName == "" {
			endpoint.ServerName = fallbackSNI
		}
		endpoint.Fingerprint = strings.TrimSpace(policyPeer.TLS.Fingerprint)
		endpoint.ALPN = append([]string(nil), policyPeer.TLS.ALPN...)
		if policyPeer.TLS.Insecure != nil {
			value := *policyPeer.TLS.Insecure
			endpoint.TLSInsecure = &value
		} else {
			value := fallbackInsecure
			endpoint.TLSInsecure = &value
		}
	}
	if endpoint.Fingerprint == "" {
		endpoint.Fingerprint = fallbackFingerprint
	}
	return endpoint
}

func applyPeerOptions(endpoint *client.PeerEndpoint, options option.SplitAnyTLSPeerOptions) error {
	if options.Server != "" && options.Addr != "" {
		return errors.New("server/server_port and addr cannot both be set")
	}
	if options.Server != "" {
		if options.ServerPort == 0 {
			return errors.New("server_port is required with server")
		}
		endpoint.Addr = net.JoinHostPort(options.Server, strconv.Itoa(int(options.ServerPort)))
	} else if options.ServerPort != 0 {
		return errors.New("server is required with server_port")
	} else if options.Addr != "" {
		endpoint.Addr = strings.TrimSpace(options.Addr)
	}
	if options.SecurityMode != "" {
		endpoint.SecurityMode = strings.ToLower(strings.TrimSpace(options.SecurityMode))
	} else if options.Reality != nil || options.PublicKey != "" {
		endpoint.SecurityMode = "reality"
	} else if options.TLS != nil {
		endpoint.SecurityMode = "tls"
	}
	if options.ServerName != "" {
		endpoint.ServerName = strings.TrimSpace(options.ServerName)
	}
	if len(options.ServerNames) > 0 {
		endpoint.ServerNames = append([]string(nil), options.ServerNames...)
	}
	if options.Fingerprint != "" {
		endpoint.Fingerprint = strings.TrimSpace(options.Fingerprint)
	}
	if options.Insecure != nil {
		value := *options.Insecure
		endpoint.TLSInsecure = &value
	}
	if len(options.ALPN) > 0 {
		endpoint.ALPN = append([]string(nil), []string(options.ALPN)...)
	}
	if options.PublicKey != "" {
		endpoint.PublicKey = strings.TrimSpace(options.PublicKey)
	}
	if options.ShortID != "" {
		endpoint.ShortID = strings.TrimSpace(options.ShortID)
	}
	if len(options.ShortIDs) > 0 {
		endpoint.ShortIDs = append([]string(nil), options.ShortIDs...)
	}
	if options.TLS != nil {
		if options.TLS.ServerName != "" {
			endpoint.ServerName = strings.TrimSpace(options.TLS.ServerName)
		}
		if len(options.TLS.ALPN) > 0 {
			endpoint.ALPN = append([]string(nil), []string(options.TLS.ALPN)...)
		}
		if options.TLS.Fingerprint != "" {
			endpoint.Fingerprint = strings.TrimSpace(options.TLS.Fingerprint)
		}
		if options.TLS.Insecure != nil {
			value := *options.TLS.Insecure
			endpoint.TLSInsecure = &value
		}
	}
	if options.Reality != nil {
		if options.Reality.ServerName != "" {
			endpoint.ServerName = strings.TrimSpace(options.Reality.ServerName)
		}
		if len(options.Reality.ServerNames) > 0 {
			endpoint.ServerNames = append([]string(nil), options.Reality.ServerNames...)
		}
		if options.Reality.PublicKey != "" {
			endpoint.PublicKey = strings.TrimSpace(options.Reality.PublicKey)
		}
		if options.Reality.ShortID != "" {
			endpoint.ShortID = strings.TrimSpace(options.Reality.ShortID)
		}
		if len(options.Reality.ShortIDs) > 0 {
			endpoint.ShortIDs = append([]string(nil), options.Reality.ShortIDs...)
		}
		if options.Reality.Fingerprint != "" {
			endpoint.Fingerprint = strings.TrimSpace(options.Reality.Fingerprint)
		}
	}
	return nil
}

func copyEndpointToPolicy(policy *protocol.SplitPolicy, endpoint client.PeerEndpoint) {
	peer, loaded := policy.Peer(uint8(endpoint.ID))
	if !loaded {
		return
	}
	peer.Addr = endpoint.Addr
	peer.SecurityMode = endpoint.SecurityMode
	if endpoint.SecurityMode == "reality" {
		peer.Reality.PublicKey = endpoint.PublicKey
		peer.Reality.ServerNames = append([]string(nil), endpoint.ServerNames...)
		if len(peer.Reality.ServerNames) == 0 && endpoint.ServerName != "" {
			peer.Reality.ServerNames = []string{endpoint.ServerName}
		}
		peer.Reality.ShortIDs = append([]string(nil), endpoint.ShortIDs...)
		if len(peer.Reality.ShortIDs) == 0 && endpoint.ShortID != "" {
			peer.Reality.ShortIDs = []string{endpoint.ShortID}
		}
		peer.Reality.Fingerprint = endpoint.Fingerprint
	} else {
		peer.TLS.ServerName = endpoint.ServerName
		peer.TLS.Fingerprint = endpoint.Fingerprint
		peer.TLS.ALPN = append([]string(nil), endpoint.ALPN...)
		if endpoint.TLSInsecure != nil {
			value := *endpoint.TLSInsecure
			peer.TLS.Insecure = &value
		}
	}
}

func parsePeerAddress(address string) (M.Socksaddr, string, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return M.Socksaddr{}, "", err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return M.Socksaddr{}, "", fmt.Errorf("invalid port %q", portText)
	}
	return M.ParseSocksaddrHostPort(host, uint16(port)), host, nil
}

func peerAddressIsDomain(address string) bool {
	if strings.TrimSpace(address) == "" {
		return false
	}
	host, _, err := net.SplitHostPort(address)
	return err == nil && net.ParseIP(host) == nil
}

func (h *Outbound) dialPeer(ctx context.Context, endpoint client.PeerEndpoint, fingerprint string, insecure bool) (net.Conn, error) {
	serverAddress, host, err := parsePeerAddress(endpoint.Addr)
	if err != nil {
		logErrorContext(h.logger, ctx, "split-anytls: invalid peer address", "peer", endpoint.ID, "address", endpoint.Addr, "error", err)
		return nil, err
	}
	serverName := strings.TrimSpace(endpoint.ServerName)
	if serverName == "" {
		serverName = host
	}
	mode := strings.ToLower(strings.TrimSpace(endpoint.SecurityMode))
	if mode == "" {
		mode = "tls"
	}
	fingerprint = strings.ToLower(strings.TrimSpace(fingerprint))
	if fingerprint == "" {
		fingerprint = client.FingerprintChrome
	}
	tlsOptions := option.OutboundTLSOptions{
		Enabled:          true,
		ServerName:       serverName,
		Insecure:         insecure,
		HandshakeTimeout: badoption.Duration(h.handshakeTimeout),
	}
	if len(endpoint.ALPN) > 0 {
		tlsOptions.ALPN = badoption.Listable[string](append([]string(nil), endpoint.ALPN...))
	}
	switch mode {
	case "reality":
		publicKey, keyErr := protocol.DecodeRealityKey(endpoint.PublicKey)
		if keyErr != nil {
			logErrorContext(h.logger, ctx, "split-anytls: invalid Reality public key", "peer", endpoint.ID, "address", endpoint.Addr, "error", keyErr)
			return nil, E.Cause(keyErr, "invalid Reality public_key")
		}
		if fingerprint == client.FingerprintGolang {
			fingerprint = client.FingerprintChrome
		}
		tlsOptions.UTLS = &option.OutboundUTLSOptions{Enabled: true, Fingerprint: fingerprint}
		tlsOptions.Reality = &option.OutboundRealityOptions{
			Enabled:   true,
			PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
			ShortID:   endpoint.ShortID,
		}
	case "tls":
		if fingerprint != client.FingerprintGolang {
			tlsOptions.UTLS = &option.OutboundUTLSOptions{Enabled: true, Fingerprint: fingerprint}
		}
	default:
		err = fmt.Errorf("unsupported split-anytls peer security mode %q", endpoint.SecurityMode)
		logErrorContext(h.logger, ctx, "split-anytls: unsupported peer security mode", "peer", endpoint.ID, "error", err)
		return nil, err
	}
	logDebugContext(h.logger, ctx, "split-anytls: starting peer TLS handshake", "peer", endpoint.ID, "address", endpoint.Addr, "security_mode", mode, "server_name", serverName, "short_id", endpoint.ShortID, "fingerprint", fingerprint, "insecure", insecure, "alpn", endpoint.ALPN)
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:        h.ctx,
		Logger:         h.logger,
		ServerAddress:  host,
		Options:        tlsOptions,
		DomainResolver: h.domainResolver,
	})
	if err != nil {
		logErrorContext(h.logger, ctx, "split-anytls: create peer TLS client failed", "peer", endpoint.ID, "address", endpoint.Addr, "security_mode", mode, "error", err)
		return nil, err
	}
	conn, err := tls.NewDialer(h.peerDialer, tlsConfig).DialTLSContext(ctx, serverAddress)
	if err != nil {
		logErrorContext(h.logger, ctx, "split-anytls: peer dial or TLS handshake failed", "peer", endpoint.ID, "address", endpoint.Addr, "security_mode", mode, "server_name", serverName, "error", err)
		return nil, err
	}
	logDebugContext(h.logger, ctx, "split-anytls: peer TLS handshake completed", "peer", endpoint.ID, "address", endpoint.Addr, "security_mode", mode, "server_name", serverName)
	return conn, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	if h.splitClient != nil {
		return nil
	}
	splitClient, err := client.NewSplitClient(h.clientOptions)
	if err != nil {
		logErrorContext(h.logger, h.ctx, "split-anytls: initialize client failed", "error", err)
		return err
	}
	h.splitClient = splitClient
	logDebugContext(h.logger, h.ctx, "split-anytls: client initialized",
		"peer_a", h.clientOptions.PeerA.Addr,
		"peer_a_policy_addr", h.clientOptions.Policy.Peers.PeerA.Addr,
		"peer_a_mode", h.clientOptions.PeerA.SecurityMode,
		"peer_a_server_names", h.clientOptions.PeerA.ServerNames,
		"peer_a_public_key_set", h.clientOptions.PeerA.PublicKey != "",
		"peer_a_short_id_count", len(h.clientOptions.PeerA.ShortIDs),
		"peer_a_fingerprint", h.clientOptions.PeerA.Fingerprint,
		"peer_b", h.clientOptions.PeerB.Addr,
		"peer_b_policy_addr", h.clientOptions.Policy.Peers.PeerB.Addr,
		"peer_b_mode", h.clientOptions.PeerB.SecurityMode,
		"peer_b_server_name", h.clientOptions.PeerB.ServerName,
		"peer_b_alpn", h.clientOptions.PeerB.ALPN,
		"peer_b_insecure", h.clientOptions.PeerB.TLSInsecure != nil && *h.clientOptions.PeerB.TLSInsecure,
		"peer_b_fingerprint", h.clientOptions.PeerB.Fingerprint,
		"role_mode", h.clientOptions.Policy.Scheduler.RoleMode,
	)
	scope.Add(func() error {
		splitClient.Close()
		return nil
	})
	return nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if h.splitClient == nil {
		return nil, E.New("split-anytls outbound has not started")
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	host := destination.AddrString()
	remote := net.JoinHostPort(host, strconv.Itoa(int(destination.Port)))
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		logInfoContext(h.logger, ctx, "outbound connection to ", destination)
		stream, _, _, err := h.splitClient.DialStream(ctx, protocol.NetTCP, host, destination.Port)
		if err != nil {
			logErrorContext(h.logger, ctx, "split-anytls: open TCP stream failed", "destination", destination, "error", err)
			return nil, err
		}
		return newStreamConn(ctx, h.logger, stream, N.NetworkTCP, remote), nil
	case N.NetworkUDP:
		logInfoContext(h.logger, ctx, "outbound packet connection to ", destination)
		stream, _, _, err := h.splitClient.DialStream(ctx, protocol.NetUDP, host, destination.Port)
		if err != nil {
			logErrorContext(h.logger, ctx, "split-anytls: open UDP stream failed", "destination", destination, "error", err)
			return nil, err
		}
		return newStreamConn(ctx, h.logger, stream, N.NetworkUDP, remote), nil
	default:
		return nil, os.ErrInvalid
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.splitClient == nil {
		return nil, E.New("split-anytls outbound has not started")
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	host := destination.AddrString()
	remote := net.JoinHostPort(host, strconv.Itoa(int(destination.Port)))
	logInfoContext(h.logger, ctx, "outbound packet connection to ", destination)
	stream, _, _, err := h.splitClient.DialStream(ctx, protocol.NetUDP, host, destination.Port)
	if err != nil {
		logErrorContext(h.logger, ctx, "split-anytls: open packet stream failed", "destination", destination, "error", err)
		return nil, err
	}
	return &streamPacketConn{
		streamConn: newStreamConn(ctx, h.logger, stream, N.NetworkUDP, remote),
		remote:     splitAddress{network: N.NetworkUDP, address: remote},
	}, nil
}

type streamConn struct {
	stream        *client.ClientStream
	remote        net.Addr
	ctx           context.Context
	logger        log.ContextLogger
	mu            sync.RWMutex
	readDeadline  time.Time
	writeDeadline time.Time
	closeOnce     sync.Once
	closeErr      error
}

func newStreamConn(ctx context.Context, logger log.ContextLogger, stream *client.ClientStream, network, remote string) *streamConn {
	return &streamConn{
		stream: stream,
		remote: splitAddress{network: network, address: remote},
		ctx:    ctx,
		logger: logger,
	}
}

func (c *streamConn) Read(buffer []byte) (int, error) {
	c.mu.RLock()
	deadline := c.readDeadline
	c.mu.RUnlock()
	ctx, cancel := deadlineContext(deadline)
	defer cancel()
	n, err := c.stream.ReadContext(ctx, buffer)
	if err != nil && !errors.Is(err, io.EOF) {
		if errors.Is(err, context.DeadlineExceeded) {
			logDebugContext(c.logger, c.ctx, "split-anytls: stream read deadline reached", "remote", c.remote, "error", err)
		} else {
			logErrorContext(c.logger, c.ctx, "split-anytls: stream read failed", "remote", c.remote, "error", err)
		}
	}
	return n, normalizeDeadlineError(err)
}

func (c *streamConn) Write(buffer []byte) (int, error) {
	c.mu.RLock()
	deadline := c.writeDeadline
	c.mu.RUnlock()
	ctx, cancel := deadlineContext(deadline)
	defer cancel()
	n, err := c.stream.WriteContext(ctx, buffer)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			logDebugContext(c.logger, c.ctx, "split-anytls: stream write interrupted", "remote", c.remote, "error", err)
		} else {
			logErrorContext(c.logger, c.ctx, "split-anytls: stream write failed", "remote", c.remote, "error", err)
		}
	}
	return n, normalizeDeadlineError(err)
}

func (c *streamConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.stream.Close()
	})
	return c.closeErr
}

func (c *streamConn) CloseWrite() error {
	err := c.stream.CloseWrite()
	if err != nil {
		logErrorContext(c.logger, c.ctx, "split-anytls: close write side failed", "remote", c.remote, "error", err)
	}
	return err
}

func (c *streamConn) LocalAddr() net.Addr {
	return splitAddress{network: c.remote.Network(), address: "local"}
}

func (c *streamConn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *streamConn) SetDeadline(deadline time.Time) error {
	c.mu.Lock()
	c.readDeadline = deadline
	c.writeDeadline = deadline
	c.mu.Unlock()
	return nil
}

func (c *streamConn) SetReadDeadline(deadline time.Time) error {
	c.mu.Lock()
	c.readDeadline = deadline
	c.mu.Unlock()
	return nil
}

func (c *streamConn) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	c.writeDeadline = deadline
	c.mu.Unlock()
	return nil
}

func deadlineContext(deadline time.Time) (context.Context, context.CancelFunc) {
	if deadline.IsZero() {
		return context.Background(), func() {}
	}
	return context.WithDeadline(context.Background(), deadline)
}

func normalizeDeadlineError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return os.ErrDeadlineExceeded
	}
	return err
}

type streamPacketConn struct {
	*streamConn
	remote net.Addr
}

func (c *streamPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	n, err := c.Read(buffer)
	return n, c.remote, err
}

func (c *streamPacketConn) WriteTo(buffer []byte, address net.Addr) (int, error) {
	if address != nil && address.String() != c.remote.String() {
		return 0, fmt.Errorf("split-anytls packet stream is bound to %s", c.remote)
	}
	return c.Write(buffer)
}

type splitAddress struct {
	network string
	address string
}

func (a splitAddress) Network() string { return a.network }
func (a splitAddress) String() string  { return a.address }
