package noise

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"runtime/debug"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/protocol"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/noise/pb"

	pool "github.com/libp2p/go-buffer-pool"
	"google.golang.org/protobuf/proto"
)

// NewHFS creates a hybrid post-quantum Noise transport implementing
// Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256 per libp2p/specs#727.
//
// Its signature matches noise.New so it can be passed directly to libp2p.Security.
// Registering only NewHFS (without noise.ID) enforces strict PQ mode with no
// classical /noise fallback.
func NewHFS(id protocol.ID, privkey crypto.PrivKey, muxers []tptu.StreamMuxer) (*Transport, error) {
	t, err := New(id, privkey, muxers)
	if err != nil {
		return nil, err
	}
	t.hfs = true
	return t, nil
}

func (s *secureSession) runHFSHandshake(ctx context.Context) (err error) {
	defer func() {
		if rerr := recover(); rerr != nil {
			fmt.Fprintf(os.Stderr, "caught panic: %s\n%s\n", rerr, debug.Stack())
			err = fmt.Errorf("panic in Noise HFS handshake: %s", rerr)
		}
	}()

	kp, err := generateHFSDHKeypair(rand.Reader)
	if err != nil {
		return fmt.Errorf("error generating static keypair: %w", err)
	}
	defer clear(kp.Private[:])

	hs := newHFSHandshakeState(hfsHandshakeConfig{
		Initiator:       s.initiator,
		StaticKeypair:   kp,
		Prologue:        s.prologue,
		StrictEmptyMsgA: true,
	})

	if deadline, ok := ctx.Deadline(); ok {
		if err := s.SetDeadline(deadline); err == nil {
			defer s.SetDeadline(time.Time{})
		}
	}

	hbuf := pool.Get(4 << 10)
	defer pool.Put(hbuf)

	if s.initiator {
		// stage 0: -> e, e1 (empty payload per specs#727)
		if err := s.sendHFSHandshakeMessage(hs, nil, hbuf); err != nil {
			return fmt.Errorf("error sending HFS handshake message A: %w", err)
		}

		// stage 1: <- e, ee, ekem1, s, es + encrypted libp2p payload
		plaintext, err := s.readHFSHandshakeMessage(hs)
		if err != nil {
			return fmt.Errorf("error reading HFS handshake message B: %w", err)
		}
		rcvdEd, err := s.handleRemoteHandshakePayload(plaintext, hs.PeerStatic())
		if err != nil {
			return err
		}
		if s.initiatorEarlyDataHandler != nil {
			if err := s.initiatorEarlyDataHandler.Received(ctx, s.insecureConn, rcvdEd); err != nil {
				return err
			}
		}

		// stage 2: -> s, se + encrypted libp2p payload
		var ed *pb.NoiseExtensions
		if s.initiatorEarlyDataHandler != nil {
			ed = s.initiatorEarlyDataHandler.Send(ctx, s.insecureConn, s.remoteID)
		}
		payload, err := s.generateHFSHandshakePayload(kp.Public[:], ed)
		if err != nil {
			return err
		}
		if err := s.sendHFSHandshakeMessage(hs, payload, hbuf); err != nil {
			return fmt.Errorf("error sending HFS handshake message C: %w", err)
		}
		return nil
	}

	// Responder
	// stage 0: -> e, e1 (empty payload enforced by StrictEmptyMsgA)
	if _, err := s.readHFSHandshakeMessage(hs); err != nil {
		return fmt.Errorf("error reading HFS handshake message A: %w", err)
	}

	// stage 1: <- e, ee, ekem1, s, es + encrypted libp2p payload
	var ed *pb.NoiseExtensions
	if s.responderEarlyDataHandler != nil {
		ed = s.responderEarlyDataHandler.Send(ctx, s.insecureConn, s.remoteID)
	}
	payload, err := s.generateHFSHandshakePayload(kp.Public[:], ed)
	if err != nil {
		return err
	}
	if err := s.sendHFSHandshakeMessage(hs, payload, hbuf); err != nil {
		return fmt.Errorf("error sending HFS handshake message B: %w", err)
	}

	// stage 2: -> s, se + encrypted libp2p payload
	plaintext, err := s.readHFSHandshakeMessage(hs)
	if err != nil {
		return fmt.Errorf("error reading HFS handshake message C: %w", err)
	}
	rcvdEd, err := s.handleRemoteHandshakePayload(plaintext, hs.PeerStatic())
	if err != nil {
		return err
	}
	if s.responderEarlyDataHandler != nil {
		if err := s.responderEarlyDataHandler.Received(ctx, s.insecureConn, rcvdEd); err != nil {
			return err
		}
	}
	return nil
}

func (s *secureSession) sendHFSHandshakeMessage(hs *hfsHandshakeState, payload []byte, hbuf []byte) error {
	bz, cs1, cs2, err := hs.WriteMessage(hbuf[:LengthPrefixLength], payload)
	if err != nil {
		return err
	}
	if len(bz)-LengthPrefixLength > MaxTransportMsgLength {
		return fmt.Errorf("noise hfs: handshake message exceeds 64 KiB frame limit (%d bytes)", len(bz)-LengthPrefixLength)
	}
	binary.BigEndian.PutUint16(bz, uint16(len(bz)-LengthPrefixLength))

	if _, err := s.writeMsgInsecure(bz); err != nil {
		return err
	}
	if cs1 != nil && cs2 != nil {
		s.setCipherStates(cs1, cs2)
	}
	return nil
}

func (s *secureSession) readHFSHandshakeMessage(hs *hfsHandshakeState) ([]byte, error) {
	l, err := s.readNextInsecureMsgLen()
	if err != nil {
		return nil, err
	}
	buf := pool.Get(l)
	defer pool.Put(buf)

	if err := s.readNextMsgInsecure(buf); err != nil {
		return nil, err
	}
	msg, cs1, cs2, err := hs.ReadMessage(nil, buf)
	if err != nil {
		return nil, err
	}
	if cs1 != nil && cs2 != nil {
		s.setCipherStates(cs1, cs2)
	}
	return msg, nil
}

func (s *secureSession) generateHFSHandshakePayload(localStaticPub []byte, ext *pb.NoiseExtensions) ([]byte, error) {
	localKeyRaw, err := crypto.MarshalPublicKey(s.LocalPublicKey())
	if err != nil {
		return nil, fmt.Errorf("error serializing libp2p identity key: %w", err)
	}
	toSign := append([]byte(payloadSigPrefix), localStaticPub...)
	signedPayload, err := s.localKey.Sign(toSign)
	if err != nil {
		return nil, fmt.Errorf("error signing handshake payload: %w", err)
	}
	payloadEnc, err := proto.Marshal(&pb.NoiseHandshakePayload{
		IdentityKey: localKeyRaw,
		IdentitySig: signedPayload,
		Extensions:  ext,
	})
	if err != nil {
		return nil, fmt.Errorf("error marshaling handshake payload: %w", err)
	}
	return payloadEnc, nil
}
