package client

import (
	"context"
	"errors"

	"github.com/sagernet/sing-box/protocol/splitanytls/internal/protocol"
)

// ReadContext reads a stream while also honoring a per-operation context.
// The caller owns the stream lifetime; canceling this context only interrupts
// this read operation.
func (s *ClientStream) ReadContext(ctx context.Context, p []byte) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()

	if len(s.pending) > 0 {
		n := copy(p, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}

	select {
	case chunk := <-s.readCh:
		n := copy(p, chunk)
		if n < len(chunk) && s.netType != protocol.NetUDP {
			s.pending = chunk[n:]
		}
		return n, nil
	case <-s.doneCh:
		return s.drainOrErr(p)
	case <-s.client.ctx.Done():
		return s.drainOrErr(p)
	case <-ctx.Done():
		return 0, ctx.Err()
	default:
	}

	select {
	case chunk := <-s.readCh:
		n := copy(p, chunk)
		if n < len(chunk) && s.netType != protocol.NetUDP {
			s.pending = chunk[n:]
		}
		return n, nil
	case <-s.doneCh:
		return s.drainOrErr(p)
	case <-s.client.ctx.Done():
		return s.drainOrErr(p)
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// WriteContext writes with a per-operation context while still observing the
// SplitClient lifetime. Cancellation interrupts any in-flight peer socket write.
func (s *ClientStream) WriteContext(ctx context.Context, p []byte) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	opCtx, cancel := context.WithCancel(s.client.ctx)
	stop := context.AfterFunc(ctx, cancel)
	defer func() {
		stop()
		cancel()
	}()

	if s.netType == protocol.NetUDP {
		if len(p) > protocol.MaxPayloadSize {
			return 0, errors.New("client: udp datagram exceeds MaxPayloadSize")
		}
		if err := s.sendWin.Acquire(opCtx, len(p)); err != nil {
			return 0, err
		}
		payload := append([]byte(nil), p...)
		attempted, err := s.client.sendUplink(opCtx, s.uplink, &protocol.Frame{
			Cmd:        protocol.CmdData,
			TargetPeer: uint8(s.egress),
			StreamID:   s.id,
			Payload:    payload,
		}, true)
		if err != nil {
			if !attempted {
				s.sendWin.Add(uint32(len(p)))
			}
			return 0, err
		}
		return len(p), nil
	}

	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 16384 {
			chunk = p[:16384]
		}
		if err := s.sendWin.Acquire(opCtx, len(chunk)); err != nil {
			return written, err
		}
		payload := append([]byte(nil), chunk...)
		attempted, err := s.client.sendUplink(opCtx, s.uplink, &protocol.Frame{
			Cmd:        protocol.CmdData,
			TargetPeer: uint8(s.egress),
			StreamID:   s.id,
			Payload:    payload,
		}, false)
		if err != nil {
			if !attempted {
				s.sendWin.Add(uint32(len(chunk)))
			}
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}
