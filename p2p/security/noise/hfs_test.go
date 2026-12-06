package noise

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/multiformats/go-multistream"
	"github.com/stretchr/testify/require"
)

type pqcVectorFile struct {
	Protocol string `json:"protocol"`
	Vectors  []struct {
		VectorIndex         int    `json:"vector_index"`
		Description         string `json:"description"`
		StaticIPublic       string `json:"static_i_public"`
		StaticIPrivate      string `json:"static_i_private"`
		StaticRPublic       string `json:"static_r_public"`
		StaticRPrivate      string `json:"static_r_private"`
		EphemeralDHIPublic  string `json:"ephemeral_dh_i_public"`
		EphemeralDHIPrivate string `json:"ephemeral_dh_i_private"`
		EphemeralDHRPublic  string `json:"ephemeral_dh_r_public"`
		EphemeralDHRPrivate string `json:"ephemeral_dh_r_private"`
		EphemeralKEMIPublic string `json:"ephemeral_kem_i_public"`
		EphemeralKEMISecret string `json:"ephemeral_kem_i_secret"`
		EncapSeedHex        string `json:"encap_seed_hex"`
		Prologue            string `json:"prologue"`
		MsgA                string `json:"msg_a"`
		MsgB                string `json:"msg_b"`
		MsgC                string `json:"msg_c"`
		MsgABytes           int    `json:"msg_a_bytes"`
		MsgBBytes           int    `json:"msg_b_bytes"`
		MsgCBytes           int    `json:"msg_c_bytes"`
		HandshakeHash       string `json:"handshake_hash"`
		CS1K                string `json:"cs1_k"`
		CS2K                string `json:"cs2_k"`
	} `json:"vectors"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func makeDHKeypair(t *testing.T, privHex, pubHex string) hfsDHKeypair {
	t.Helper()
	priv := mustHex(t, privHex)
	pub := mustHex(t, pubHex)
	require.Len(t, priv, dhKeySize)
	require.Len(t, pub, dhKeySize)
	var kp hfsDHKeypair
	copy(kp.Private[:], priv)
	copy(kp.Public[:], pub)
	return kp
}

func TestHFSCrossLanguageVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "pqc-test-vectors.json"))
	require.NoError(t, err)

	var vf pqcVectorFile
	require.NoError(t, json.Unmarshal(raw, &vf))
	require.Equal(t, HFSProtocolName, vf.Protocol)
	require.Len(t, vf.Vectors, 5)

	for _, vec := range vf.Vectors {
		t.Run(vec.Description, func(t *testing.T) {
			sInit := makeDHKeypair(t, vec.StaticIPrivate, vec.StaticIPublic)
			sResp := makeDHKeypair(t, vec.StaticRPrivate, vec.StaticRPublic)
			eInit := makeDHKeypair(t, vec.EphemeralDHIPrivate, vec.EphemeralDHIPublic)
			eResp := makeDHKeypair(t, vec.EphemeralDHRPrivate, vec.EphemeralDHRPublic)

			kemPub := new(mlkem768.PublicKey)
			require.NoError(t, kemPub.Unpack(mustHex(t, vec.EphemeralKEMIPublic)))
			kemPriv := new(mlkem768.PrivateKey)
			require.NoError(t, kemPriv.Unpack(mustHex(t, vec.EphemeralKEMISecret)))
			encapSeed := mustHex(t, vec.EncapSeedHex)
			prologue := mustHex(t, vec.Prologue)

			initiator := newHFSHandshakeState(hfsHandshakeConfig{
				Initiator:        true,
				StaticKeypair:    sInit,
				Prologue:         prologue,
				StrictEmptyMsgA:  true,
				fixedEphemeralDH: &eInit,
				fixedKEMPub:      kemPub,
				fixedKEMPriv:     kemPriv,
			})
			responder := newHFSHandshakeState(hfsHandshakeConfig{
				Initiator:        false,
				StaticKeypair:    sResp,
				Prologue:         prologue,
				StrictEmptyMsgA:  true,
				fixedEphemeralDH: &eResp,
				fixedEncapSeed:   encapSeed,
			})

			msgA, _, _, err := initiator.WriteMessage(nil, nil)
			require.NoError(t, err)
			require.Len(t, msgA, vec.MsgABytes)
			require.Equal(t, vec.MsgA, hex.EncodeToString(msgA))

			ptA, _, _, err := responder.ReadMessage(nil, msgA)
			require.NoError(t, err)
			require.Empty(t, ptA)

			msgB, _, _, err := responder.WriteMessage(nil, nil)
			require.NoError(t, err)
			require.Len(t, msgB, vec.MsgBBytes)
			require.Equal(t, vec.MsgB, hex.EncodeToString(msgB))

			ptB, _, _, err := initiator.ReadMessage(nil, msgB)
			require.NoError(t, err)
			require.Empty(t, ptB)

			msgC, cs1Init, cs2Init, err := initiator.WriteMessage(nil, nil)
			require.NoError(t, err)
			require.Len(t, msgC, vec.MsgCBytes)
			require.Equal(t, vec.MsgC, hex.EncodeToString(msgC))

			ptC, cs1Resp, cs2Resp, err := responder.ReadMessage(nil, msgC)
			require.NoError(t, err)
			require.Empty(t, ptC)

			require.Equal(t, vec.HandshakeHash, hex.EncodeToString(initiator.HandshakeHash()))
			require.Equal(t, vec.HandshakeHash, hex.EncodeToString(responder.HandshakeHash()))
			require.Equal(t, vec.CS1K, hex.EncodeToString(cs1Init.k[:]))
			require.Equal(t, vec.CS2K, hex.EncodeToString(cs2Init.k[:]))
			require.Equal(t, cs1Init.k, cs1Resp.k)
			require.Equal(t, cs2Init.k, cs2Resp.k)

			// Verify bidirectional transport encryption under split cipher states.
			sample := []byte("cross-language noise-mlkem768-hfs vector verification")
			ct1, err := cs1Init.Encrypt(nil, nil, sample)
			require.NoError(t, err)
			pt1, err := cs1Resp.Decrypt(nil, nil, ct1)
			require.NoError(t, err)
			require.Equal(t, sample, pt1)

			ct2, err := cs2Resp.Encrypt(nil, nil, sample)
			require.NoError(t, err)
			pt2, err := cs2Init.Decrypt(nil, nil, ct2)
			require.NoError(t, err)
			require.Equal(t, sample, pt2)
		})
	}
}

func TestHFSRejectNonEmptyMsgAPayload(t *testing.T) {
	sInit, err := generateHFSDHKeypair(rand.Reader)
	require.NoError(t, err)
	sResp, err := generateHFSDHKeypair(rand.Reader)
	require.NoError(t, err)

	initiator := newHFSHandshakeState(hfsHandshakeConfig{
		Initiator:       true,
		StaticKeypair:   sInit,
		StrictEmptyMsgA: true,
	})
	responder := newHFSHandshakeState(hfsHandshakeConfig{
		Initiator:       false,
		StaticKeypair:   sResp,
		StrictEmptyMsgA: true,
	})

	msgA, _, _, err := initiator.WriteMessage(nil, []byte("unauthenticated-trailing-bytes"))
	require.NoError(t, err)

	_, _, _, err = responder.ReadMessage(nil, msgA)
	require.Error(t, err)
	require.Contains(t, err.Error(), "empty payload")
}

func newTestHFSPeer(t *testing.T, protoID protocol.ID, muxers []tptu.StreamMuxer) (*Transport, crypto.PrivKey, peer.ID) {
	t.Helper()
	priv, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	id, err := peer.IDFromPublicKey(pub)
	require.NoError(t, err)
	tpt, err := NewHFS(protoID, priv, muxers)
	require.NoError(t, err)
	return tpt, priv, id
}

func TestHFSTransportHandshakeAndChunkedStream(t *testing.T) {
	muxers := []tptu.StreamMuxer{{ID: "/yamux/1.0.0"}}
	initTpt, initKey, initID := newTestHFSPeer(t, HFSID, muxers)
	respTpt, respKey, respID := newTestHFSPeer(t, HFSID, muxers)

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type res struct {
		conn sec.SecureConn
		err  error
	}
	srvCh := make(chan res, 1)
	go func() {
		sc, err := respTpt.SecureInbound(ctx, sConn, initID)
		srvCh <- res{conn: sc, err: err}
	}()

	cliConn, err := initTpt.SecureOutbound(ctx, cConn, respID)
	require.NoError(t, err)
	defer cliConn.Close()

	srvRes := <-srvCh
	require.NoError(t, srvRes.err)
	srvConn := srvRes.conn
	defer srvConn.Close()

	require.Equal(t, respID, cliConn.RemotePeer())
	require.Equal(t, initID, srvConn.RemotePeer())
	require.True(t, cliConn.RemotePublicKey().Equals(respKey.GetPublic()))
	require.True(t, srvConn.RemotePublicKey().Equals(initKey.GetPublic()))
	require.True(t, cliConn.ConnState().UsedEarlyMuxerNegotiation)
	require.Equal(t, protocol.ID("/yamux/1.0.0"), cliConn.ConnState().StreamMultiplexer)
	require.Equal(t, protocol.ID("/yamux/1.0.0"), srvConn.ConnState().StreamMultiplexer)

	// Send > 64 KiB payload to verify encrypted Noise chunking across frames.
	payload := make([]byte, 128*1024+777)
	_, err = io.ReadFull(rand.Reader, payload)
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() {
		_, wErr := cliConn.Write(payload)
		errCh <- wErr
	}()

	got := make([]byte, len(payload))
	_, err = io.ReadFull(srvConn, got)
	require.NoError(t, err)
	require.NoError(t, <-errCh)
	require.True(t, bytes.Equal(payload, got))
}

func TestHFSTransportPeerIDMismatch(t *testing.T) {
	initTpt, _, _ := newTestHFSPeer(t, HFSID, nil)
	respTpt, _, _ := newTestHFSPeer(t, HFSID, nil)
	_, _, wrongID := newTestHFSPeer(t, HFSID, nil)

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		_, err := respTpt.SecureInbound(ctx, sConn, "")
		errCh <- err
	}()

	_, cliErr := initTpt.SecureOutbound(ctx, cConn, wrongID)
	require.Error(t, cliErr)
	var mismatch sec.ErrPeerIDMismatch
	require.ErrorAs(t, cliErr, &mismatch)
	<-errCh
}

func TestHFSMultistreamStrictAndFallback(t *testing.T) {
	privA, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	privB, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)

	selectProto := func(offeredA, acceptedB []protocol.ID) (protocol.ID, error) {
		muxB := multistream.NewMultistreamMuxer[protocol.ID]()
		for _, p := range acceptedB {
			muxB.AddHandler(p, func(protocol.ID, io.ReadWriteCloser) error { return nil })
		}
		cA, cB := net.Pipe()
		defer cA.Close()
		defer cB.Close()
		_ = cA.SetDeadline(time.Now().Add(2 * time.Second))
		_ = cB.SetDeadline(time.Now().Add(2 * time.Second))

		srvErr := make(chan error, 1)
		go func() {
			_, _, err := muxB.Negotiate(cB)
			srvErr <- err
		}()
		chosen, err := multistream.SelectOneOf(offeredA, cA)
		_ = cA.Close()
		<-srvErr
		return chosen, err
	}

	hfsTpt, err := NewHFS(HFSID, privA, nil)
	require.NoError(t, err)
	classicalTpt, err := New(ID, privB, nil)
	require.NoError(t, err)

	// Preferred HFS selects HFS when both offer it.
	chosen, err := selectProto([]protocol.ID{hfsTpt.ID(), classicalTpt.ID()}, []protocol.ID{hfsTpt.ID(), classicalTpt.ID()})
	require.NoError(t, err)
	require.Equal(t, protocol.ID(HFSID), chosen)

	// Strict HFS rejects classical-only responder at multistream-select.
	_, err = selectProto([]protocol.ID{hfsTpt.ID()}, []protocol.ID{classicalTpt.ID()})
	require.Error(t, err)

	// Flexible mode falls back cleanly to classical /noise.
	chosen, err = selectProto([]protocol.ID{hfsTpt.ID(), classicalTpt.ID()}, []protocol.ID{classicalTpt.ID()})
	require.NoError(t, err)
	require.Equal(t, protocol.ID(ID), chosen)
}

func BenchmarkNoiseXXHandshake(b *testing.B) {
	initTpt := makeTransport(b)
	respTpt := makeTransport(b)
	ctx := context.Background()

	b.ResetTimer()
	for b.Loop() {
		cConn, sConn := net.Pipe()
		errCh := make(chan error, 1)
		go func() {
			sc, err := respTpt.SecureInbound(ctx, sConn, "")
			if err == nil {
				_ = sc.Close()
			} else {
				_ = sConn.Close()
			}
			errCh <- err
		}()
		cc, err := initTpt.SecureOutbound(ctx, cConn, respTpt.localID)
		if err != nil {
			b.Fatal(err)
		}
		_ = cc.Close()
		if err := <-errCh; err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNoiseXXHFSHandshake(b *testing.B) {
	privA, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	privB, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	initTpt, err := NewHFS(HFSID, privA, nil)
	if err != nil {
		b.Fatal(err)
	}
	respTpt, err := NewHFS(HFSID, privB, nil)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()

	b.ResetTimer()
	for b.Loop() {
		cConn, sConn := net.Pipe()
		errCh := make(chan error, 1)
		go func() {
			sc, err := respTpt.SecureInbound(ctx, sConn, "")
			if err == nil {
				_ = sc.Close()
			} else {
				_ = sConn.Close()
			}
			errCh <- err
		}()
		cc, err := initTpt.SecureOutbound(ctx, cConn, respTpt.localID)
		if err != nil {
			b.Fatal(err)
		}
		_ = cc.Close()
		if err := <-errCh; err != nil {
			b.Fatal(err)
		}
	}
}
