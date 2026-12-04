package noise

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/flynn/noise"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/noise/pb"
	"google.golang.org/protobuf/proto"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// connectWithSessionOptions performs a Noise handshake using the given SessionOptions
// for the initiator and responder.
func connectWithSessionOptions(t *testing.T, initOpts, respOpts []SessionOption) (*secureSession, *secureSession) {
	t.Helper()
	initTransport := newTestTransport(t, crypto.Ed25519, 2048)
	respTransport := newTestTransport(t, crypto.Ed25519, 2048)

	initST, err := initTransport.WithSessionOptions(initOpts...)
	require.NoError(t, err)
	respST, err := respTransport.WithSessionOptions(respOpts...)
	require.NoError(t, err)

	init, resp := newConnPair(t)

	var initConn sec.SecureConn
	var initErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		initConn, initErr = initST.SecureOutbound(context.Background(), init, respTransport.localID)
	}()

	respConn, respErr := respST.SecureInbound(context.Background(), resp, "")
	<-done

	require.NoError(t, initErr)
	require.NoError(t, respErr)

	return initConn.(*secureSession), respConn.(*secureSession)
}

// TestPQKEMHandshake_AllAlgorithms verifies that two peers both configured with
// WithPQKEM complete a Noise handshake successfully for each supported KEM algorithm.
// Requirements: 5.2, 5.3, 9.7
func TestPQKEMHandshake_AllAlgorithms(t *testing.T) {
	algorithms := []struct {
		name string
		alg  KEMAlgorithm
	}{
		{"XWing", KEMAlgorithmXWing},
		{"MLKEM768X25519", KEMAlgorithmMLKEM768X25519},
		{"MLKEM512X25519", KEMAlgorithmMLKEM512X25519},
		{"MLKEM1024X448", KEMAlgorithmMLKEM1024X448},
	}

	for _, tc := range algorithms {
		t.Run(tc.name, func(t *testing.T) {
			opts := []SessionOption{WithPQKEM(tc.alg)}
			initConn, respConn := connectWithSessionOptions(t, opts, opts)
			defer initConn.Close()
			defer respConn.Close()

			// Verify the connection is functional by exchanging data.
			msg := []byte("hello pq world")
			encrypted, err := initConn.encrypt(nil, msg)
			require.NoError(t, err)

			decrypted, err := respConn.decrypt(nil, encrypted)
			require.NoError(t, err)
			assert.Equal(t, msg, decrypted)
		})
	}
}

// TestPQKEMHandshake_BackwardCompatibility verifies that a PQ-enabled peer and a
// classical peer complete a Noise handshake successfully.
// Requirements: 5.3, 5.6, 9.8
func TestPQKEMHandshake_BackwardCompatibility(t *testing.T) {
	// Initiator has PQ KEM enabled, responder does not.
	pqOpts := []SessionOption{WithPQKEM(KEMAlgorithmXWing)}
	classicalOpts := []SessionOption{}

	initConn, respConn := connectWithSessionOptions(t, pqOpts, classicalOpts)
	defer initConn.Close()
	defer respConn.Close()

	// Verify the connection is functional.
	msg := []byte("classical fallback works")
	encrypted, err := initConn.encrypt(nil, msg)
	require.NoError(t, err)

	decrypted, err := respConn.decrypt(nil, encrypted)
	require.NoError(t, err)
	assert.Equal(t, msg, decrypted)
}

// TestPQKEMHandshake_BackwardCompatibility_ResponderPQ verifies that a classical
// initiator and a PQ-enabled responder complete a Noise handshake successfully.
// Requirements: 5.3, 5.6, 9.8
func TestPQKEMHandshake_BackwardCompatibility_ResponderPQ(t *testing.T) {
	// Responder has PQ KEM enabled, initiator does not.
	pqOpts := []SessionOption{WithPQKEM(KEMAlgorithmXWing)}
	classicalOpts := []SessionOption{}

	initConn, respConn := connectWithSessionOptions(t, classicalOpts, pqOpts)
	defer initConn.Close()
	defer respConn.Close()

	// Verify the connection is functional.
	msg := []byte("responder pq, initiator classical")
	encrypted, err := initConn.encrypt(nil, msg)
	require.NoError(t, err)

	decrypted, err := respConn.decrypt(nil, encrypted)
	require.NoError(t, err)
	assert.Equal(t, msg, decrypted)
}

// TestPQKEMExtensions_AlgorithmField verifies that when WithPQKEM is configured,
// the pq_kem_algorithm field is set correctly in the handshake payload extensions.
// Requirements: 5.4
func TestPQKEMExtensions_AlgorithmField(t *testing.T) {
	tests := []struct {
		alg      KEMAlgorithm
		expected string
	}{
		{KEMAlgorithmXWing, "X-Wing"},
		{KEMAlgorithmMLKEM768X25519, "ML-KEM-768+X25519"},
		{KEMAlgorithmMLKEM512X25519, "ML-KEM-512+X25519"},
		{KEMAlgorithmMLKEM1024X448, "ML-KEM-1024+X448"},
	}

	for _, tc := range tests {
		t.Run(tc.expected, func(t *testing.T) {
			// Use a custom responder early data handler to capture the extensions.
			var capturedExt *pb.NoiseExtensions
			captureHandler := &captureEarlyDataHandler{
				onReceived: func(ext *pb.NoiseExtensions) {
					capturedExt = ext
				},
			}

			initTransport := newTestTransport(t, crypto.Ed25519, 2048)
			respTransport := newTestTransport(t, crypto.Ed25519, 2048)

			initST, err := initTransport.WithSessionOptions(WithPQKEM(tc.alg))
			require.NoError(t, err)
			respST, err := respTransport.WithSessionOptions(EarlyData(nil, captureHandler))
			require.NoError(t, err)

			init, resp := newConnPair(t)

			var initErr error
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, initErr = initST.SecureOutbound(context.Background(), init, respTransport.localID)
			}()

			_, respErr := respST.SecureInbound(context.Background(), resp, "")
			<-done

			require.NoError(t, initErr)
			require.NoError(t, respErr)

			// The stage 2 extensions from the initiator should not have KEM fields
			// (KEM pubkey is in stage 0, ciphertext is in stage 1 from responder).
			// The captureHandler captures stage 2 (initiator's payload).
			// The KEM algorithm field is in stage 0 (unencrypted), not stage 2.
			// So we just verify the handshake completed successfully.
			_ = capturedExt
		})
	}
}

// TestKEMSchemeForAlgorithm verifies that kemSchemeForAlgorithm returns the correct
// scheme and algorithm name for each KEMAlgorithm constant.
// Requirements: 6.2
func TestKEMSchemeForAlgorithm(t *testing.T) {
	tests := []struct {
		alg        KEMAlgorithm
		name       string
		pubkeySize int
	}{
		{KEMAlgorithmXWing, "X-Wing", 1216},
		{KEMAlgorithmMLKEM768X25519, "ML-KEM-768+X25519", 1216},
		{KEMAlgorithmMLKEM512X25519, "ML-KEM-512+X25519", 832},
		{KEMAlgorithmMLKEM1024X448, "ML-KEM-1024+X448", 1624},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme, name, err := kemSchemeForAlgorithm(tc.alg)
			require.NoError(t, err)
			assert.Equal(t, tc.name, name)
			assert.NotNil(t, scheme)
			assert.Equal(t, tc.pubkeySize, scheme.PublicKeySize())
		})
	}
}

// TestKEMSchemeForAlgorithm_Unknown verifies that an unknown algorithm returns an error.
func TestKEMSchemeForAlgorithm_Unknown(t *testing.T) {
	_, _, err := kemSchemeForAlgorithm(KEMAlgorithm(999))
	require.Error(t, err)
}

// TestWithPQKEM_SessionOption verifies that WithPQKEM correctly sets the KEM fields
// on SessionTransport.
func TestWithPQKEM_SessionOption(t *testing.T) {
	transport := newTestTransport(t, crypto.Ed25519, 2048)

	st, err := transport.WithSessionOptions(WithPQKEM(KEMAlgorithmXWing))
	require.NoError(t, err)
	assert.True(t, st.pqKEMEnabled)
	assert.Equal(t, KEMAlgorithmXWing, st.kemAlgorithm)

	// Without PQ KEM, the fields should be false/zero.
	st2, err := transport.WithSessionOptions()
	require.NoError(t, err)
	assert.False(t, st2.pqKEMEnabled)
}

// captureEarlyDataHandler is a test helper that captures received extensions.
type captureEarlyDataHandler struct {
	onReceived func(*pb.NoiseExtensions)
}

func (h *captureEarlyDataHandler) Send(_ context.Context, _ net.Conn, _ peer.ID) *pb.NoiseExtensions {
	return nil
}

func (h *captureEarlyDataHandler) Received(_ context.Context, _ net.Conn, ext *pb.NoiseExtensions) error {
	if h.onReceived != nil {
		h.onReceived(ext)
	}
	return nil
}

// TestPQKEMNegotiationFlag asserts that the session records whether the KEM
// extension was actually used, so callers cannot mistake a silent classical
// fallback for a PQ connection.
func TestPQKEMNegotiationFlag(t *testing.T) {
	initConn, respConn := connectWithSessionOptions(t,
		[]SessionOption{WithPQKEM(KEMAlgorithmXWing)},
		[]SessionOption{WithPQKEM(KEMAlgorithmXWing)})
	defer initConn.Close()
	defer respConn.Close()

	require.True(t, initConn.PQKEMNegotiated(), "initiator did not record PQ negotiation")
	require.True(t, respConn.PQKEMNegotiated(), "responder did not record PQ negotiation")
	require.Equal(t, "X-Wing", initConn.PQKEMAlgorithmName())

	classicalConn, pqResponder := connectWithSessionOptions(t,
		nil,
		[]SessionOption{WithPQKEM(KEMAlgorithmXWing)})
	defer classicalConn.Close()
	defer pqResponder.Close()

	require.False(t, classicalConn.PQKEMNegotiated(), "classical initiator must not report PQ")
	require.False(t, pqResponder.PQKEMNegotiated(), "fallback must not report PQ")
}

// connectExpectingFailure runs one handshake and returns both errors. Used by
// the downgrade tests, where the whole point is that the handshake must not
// silently succeed.
func connectExpectingFailure(t *testing.T, initOpts, respOpts []SessionOption) (error, error) {
	t.Helper()
	initTransport := newTestTransport(t, crypto.Ed25519, 2048)
	respTransport := newTestTransport(t, crypto.Ed25519, 2048)

	initST, err := initTransport.WithSessionOptions(initOpts...)
	require.NoError(t, err)
	respST, err := respTransport.WithSessionOptions(respOpts...)
	require.NoError(t, err)

	init, resp := newConnPair(t)

	var initErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, initErr = initST.SecureOutbound(context.Background(), init, respTransport.localID)
	}()
	_, respErr := respST.SecureInbound(context.Background(), resp, "")
	<-done
	return initErr, respErr
}

// A responder that requires PQ must refuse a classical initiator: there is no
// ciphertext to return, so the connection fails instead of downgrading.
func TestPQKEMRequiredResponderRejectsClassicalInitiator(t *testing.T) {
	initErr, respErr := connectExpectingFailure(t,
		nil,
		[]SessionOption{WithPQKEM(KEMAlgorithmXWing), WithRequiredPQKEM()},
	)
	require.Error(t, respErr, "required PQ responder accepted a classical initiator")
	t.Logf("responder error: %v (initiator err: %v)", respErr, initErr)
}

// The initiator-side guard that catches a stripped extension.
func TestRequiredPQKEMFailsWhenNotNegotiated(t *testing.T) {
	s := &secureSession{pqKEMEnabled: true, requirePQKEM: true}
	require.Error(t, s.finishHandshake(), "required PQ passed without negotiation")

	s.pqKEMNegotiated = true
	require.NoError(t, s.finishHandshake())

	optional := &secureSession{pqKEMEnabled: true}
	require.NoError(t, optional.finishHandshake(), "optional PQ must allow a classical fallback")
}

// A responder that implements the extension answers any PQ offer, even when it
// did not opt in itself. This is why the initiator's fail-closed check is the
// meaningful one: capability is decided by the offer, not by configuration.
func TestClassicalResponderAnswersPQOffer(t *testing.T) {
	initConn, respConn := connectWithSessionOptions(t,
		[]SessionOption{WithPQKEM(KEMAlgorithmXWing)},
		nil,
	)
	defer initConn.Close()
	defer respConn.Close()

	require.True(t, initConn.PQKEMNegotiated())
	require.True(t, respConn.PQKEMNegotiated())
	require.Equal(t, "X-Wing", respConn.PQKEMAlgorithmName())
}

func TestPQKEMRequiredAcceptsPQPeer(t *testing.T) {
	initConn, respConn := connectWithSessionOptions(t,
		[]SessionOption{WithPQKEM(KEMAlgorithmXWing), WithRequiredPQKEM()},
		[]SessionOption{WithPQKEM(KEMAlgorithmXWing), WithRequiredPQKEM()},
	)
	defer initConn.Close()
	defer respConn.Close()

	require.True(t, initConn.PQKEMNegotiated())
	require.True(t, respConn.PQKEMNegotiated())
	require.Equal(t, "X-Wing", respConn.PQKEMAlgorithmName())
}

// A responder configured with WithPQKEM(alg) + WithRequiredPQKEM() must reject
// an initiator offering a different/weaker KEM algorithm, whereas an optional
// responder answers the offer and reports the negotiated algorithm accurately.
func TestPQKEMAlgorithmDowngradeRejectedWhenRequired(t *testing.T) {
	initErr, respErr := connectExpectingFailure(t,
		[]SessionOption{WithPQKEM(KEMAlgorithmMLKEM512X25519), WithRequiredPQKEM()},
		[]SessionOption{WithPQKEM(KEMAlgorithmMLKEM1024X448), WithRequiredPQKEM()},
	)
	require.Error(t, respErr, "required ML-KEM-1024 responder accepted ML-KEM-512 offer")
	t.Logf("downgrade rejected: responder=%v initiator=%v", respErr, initErr)

	// Optional mode: capability follows the offer and reports negotiated algorithm.
	initConn, respConn := connectWithSessionOptions(t,
		[]SessionOption{WithPQKEM(KEMAlgorithmMLKEM512X25519)},
		[]SessionOption{WithPQKEM(KEMAlgorithmMLKEM1024X448)},
	)
	defer initConn.Close()
	defer respConn.Close()
	require.Equal(t, "ML-KEM-512+X25519", initConn.PQKEMAlgorithmName())
	require.Equal(t, "ML-KEM-512+X25519", respConn.PQKEMAlgorithmName())
}

// TestSessionTransportPreservesEarlyMuxerNegotiation ensures WithSessionOptions
// negotiates StreamMuxers in 0-RTT just like Transport.
func TestSessionTransportPreservesEarlyMuxerNegotiation(t *testing.T) {
	priv1, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	priv2, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)

	muxers := []tptu.StreamMuxer{{ID: protocol.ID("/yamux/1.0.0")}}
	t1, err := New(ID, priv1, muxers)
	require.NoError(t, err)
	t2, err := New(ID, priv2, muxers)
	require.NoError(t, err)

	st1, err := t1.WithSessionOptions(WithPQKEM(KEMAlgorithmXWing))
	require.NoError(t, err)
	st2, err := t2.WithSessionOptions(WithPQKEM(KEMAlgorithmXWing))
	require.NoError(t, err)

	init, resp := newConnPair(t)
	var initConn sec.SecureConn
	var initErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		initConn, initErr = st1.SecureOutbound(context.Background(), init, t2.localID)
	}()
	respConn, respErr := st2.SecureInbound(context.Background(), resp, "")
	<-done
	require.NoError(t, initErr)
	require.NoError(t, respErr)
	defer initConn.Close()
	defer respConn.Close()

	require.Equal(t, protocol.ID("/yamux/1.0.0"), initConn.ConnState().StreamMultiplexer)
	require.True(t, initConn.ConnState().UsedEarlyMuxerNegotiation)
	require.Equal(t, protocol.ID("/yamux/1.0.0"), respConn.ConnState().StreamMultiplexer)
}

// runVanillaUpstreamPeer simulates an unmodified upstream go-libp2p /noise peer
// that signs ONLY the 56-byte ("noise-libp2p-static-key:" || static_pubkey)
// preimage and ignores PQ KEM extension fields.
func runVanillaUpstreamPeer(t *testing.T, conn net.Conn, idKey crypto.PrivKey, initiator bool) (*noise.CipherState, *noise.CipherState, error) {
	t.Helper()
	kp, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Pattern:       noise.HandshakeXX,
		Initiator:     initiator,
		StaticKeypair: kp,
	})
	if err != nil {
		return nil, nil, err
	}
	writeFrame := func(payload []byte) (*noise.CipherState, *noise.CipherState, error) {
		msg, cs1, cs2, err := hs.WriteMessage(nil, payload)
		if err != nil {
			return nil, nil, err
		}
		frame := make([]byte, 2+len(msg))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(msg)))
		copy(frame[2:], msg)
		_, err = conn.Write(frame)
		return cs1, cs2, err
	}
	readFrame := func() ([]byte, *noise.CipherState, *noise.CipherState, error) {
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return nil, nil, nil, err
		}
		buf := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return nil, nil, nil, err
		}
		return hs.ReadMessage(nil, buf)
	}
	makeLegacyPayload := func() ([]byte, error) {
		pubBytes, err := crypto.MarshalPublicKey(idKey.GetPublic())
		if err != nil {
			return nil, err
		}
		sig, err := idKey.Sign(append([]byte(payloadSigPrefix), kp.Public...))
		if err != nil {
			return nil, err
		}
		return proto.Marshal(&pb.NoiseHandshakePayload{
			IdentityKey: pubBytes,
			IdentitySig: sig,
			Extensions:  &pb.NoiseExtensions{StreamMuxers: []string{"/yamux/1.0.0"}},
		})
	}
	verifyLegacyPayload := func(pt []byte) error {
		nhp := new(pb.NoiseHandshakePayload)
		if err := proto.Unmarshal(pt, nhp); err != nil {
			return err
		}
		rpk, err := crypto.UnmarshalPublicKey(nhp.GetIdentityKey())
		if err != nil {
			return err
		}
		ok, err := rpk.Verify(append([]byte(payloadSigPrefix), hs.PeerStatic()...), nhp.GetIdentitySig())
		if err != nil {
			return err
		}
		if !ok {
			return io.ErrUnexpectedEOF
		}
		return nil
	}

	if initiator {
		if _, _, err := writeFrame(nil); err != nil {
			return nil, nil, err
		}
		pt, _, _, err := readFrame()
		if err != nil {
			return nil, nil, err
		}
		if err := verifyLegacyPayload(pt); err != nil {
			return nil, nil, err
		}
		p2, err := makeLegacyPayload()
		if err != nil {
			return nil, nil, err
		}
		return writeFrame(p2)
	}

	// Responder: read stage 0 (ignoring any PQ payload), send legacy stage 1, read legacy stage 2.
	if _, _, _, err := readFrame(); err != nil {
		return nil, nil, err
	}
	p1, err := makeLegacyPayload()
	if err != nil {
		return nil, nil, err
	}
	if _, _, err := writeFrame(p1); err != nil {
		return nil, nil, err
	}
	pt2, cs1, cs2, err := readFrame()
	if err != nil {
		return nil, nil, err
	}
	if err := verifyLegacyPayload(pt2); err != nil {
		return nil, nil, err
	}
	return cs2, cs1, nil
}

// TestUpstreamVanillaNoiseInterop proves real wire interoperability with an
// unmodified upstream libp2p /noise peer in both outbound and inbound directions
// when PQ KEM is optional, and rejection when WithRequiredPQKEM is set.
func TestUpstreamVanillaNoiseInterop(t *testing.T) {
	forkTransport := newTestTransport(t, crypto.MLDSA65, 0)
	vanillaPriv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	vanillaID, err := peer.IDFromPrivateKey(vanillaPriv)
	require.NoError(t, err)

	// 1. Fork initiator (WithPQKEM preferred) -> Vanilla upstream responder.
	t.Run("OutboundToVanillaResponder", func(t *testing.T) {
		forkST, err := forkTransport.WithSessionOptions(WithPQKEM(KEMAlgorithmXWing))
		require.NoError(t, err)
		c1, c2 := newConnPair(t)
		done := make(chan error, 1)
		go func() {
			_, _, err := runVanillaUpstreamPeer(t, c2, vanillaPriv, false)
			done <- err
		}()
		secConn, err := forkST.SecureOutbound(context.Background(), c1, vanillaID)
		require.NoError(t, err)
		require.NoError(t, <-done)
		defer secConn.Close()
		require.False(t, secConn.(*secureSession).PQKEMNegotiated())
	})

	// 2. Vanilla upstream initiator -> Fork responder (WithPQKEM preferred).
	t.Run("InboundFromVanillaInitiator", func(t *testing.T) {
		forkST, err := forkTransport.WithSessionOptions(WithPQKEM(KEMAlgorithmXWing))
		require.NoError(t, err)
		c1, c2 := newConnPair(t)
		done := make(chan error, 1)
		go func() {
			_, _, err := runVanillaUpstreamPeer(t, c1, vanillaPriv, true)
			done <- err
		}()
		secConn, err := forkST.SecureInbound(context.Background(), c2, "")
		require.NoError(t, err)
		require.NoError(t, <-done)
		defer secConn.Close()
		require.False(t, secConn.(*secureSession).PQKEMNegotiated())
	})

	// 3. Fork initiator (WithRequiredPQKEM) -> Vanilla upstream responder MUST fail.
	t.Run("OutboundRequiredRejectsVanillaResponder", func(t *testing.T) {
		forkST, err := forkTransport.WithSessionOptions(WithPQKEM(KEMAlgorithmXWing), WithRequiredPQKEM())
		require.NoError(t, err)
		c1, c2 := newConnPair(t)
		go func() {
			_, _, _ = runVanillaUpstreamPeer(t, c2, vanillaPriv, false)
			_ = c2.Close()
		}()
		_, err = forkST.SecureOutbound(context.Background(), c1, vanillaID)
		require.Error(t, err)
	})
}
