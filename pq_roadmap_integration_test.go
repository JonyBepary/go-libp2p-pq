package libp2p_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/event"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/record"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	"github.com/libp2p/go-libp2p/p2p/protocol/identify/pb"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	sectls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func verifyHostStreamAndIdentify(t *testing.T, ctx context.Context, h1, h2 host.Host) {
	t.Helper()

	sub, err := h1.EventBus().Subscribe(new(event.EvtPeerIdentificationCompleted))
	require.NoError(t, err)
	defer sub.Close()

	const echoProto = "/pq-roadmap/echo/1.0.0"
	h2.SetStreamHandler(echoProto, func(s network.Stream) {
		defer s.Close()
		_, _ = io.Copy(s, s)
	})

	cab2, ok := peerstore.GetCertifiedAddrBook(h2.Peerstore())
	require.True(t, ok)
	require.Eventually(t, func() bool {
		return cab2.GetPeerRecord(h2.ID()) != nil
	}, 30*time.Second, 25*time.Millisecond, "expected h2 to seal its own SignedPeerRecord")

	require.NoError(t, h1.Connect(ctx, peer.AddrInfo{ID: h2.ID(), Addrs: h2.Addrs()}))

	// Wait for EvtPeerIdentificationCompleted carrying h2's verified SignedPeerRecord
	// (either on initial Identify or subsequent IdentifyPush).
	var verifiedEnv *record.Envelope
	deadline := time.After(30 * time.Second)
	for verifiedEnv == nil {
		select {
		case raw := <-sub.Out():
			evt := raw.(event.EvtPeerIdentificationCompleted)
			if evt.Peer == h2.ID() && evt.SignedPeerRecord != nil {
				verifiedEnv = evt.SignedPeerRecord
			}
		case <-deadline:
			t.Fatalf("timed out waiting for Identify with SignedPeerRecord of %s", h2.ID())
		}
	}

	require.NotNil(t, h1.Peerstore().PubKey(h2.ID()), "expected h2 public key in peerstore")
	rec, err := verifiedEnv.Record()
	require.NoError(t, err)
	prec, ok := rec.(*peer.PeerRecord)
	require.True(t, ok)
	require.Equal(t, h2.ID(), prec.PeerID)

	// Verify application stream roundtrip.
	s, err := h1.NewStream(ctx, h2.ID(), echoProto)
	require.NoError(t, err)
	msg := []byte("end-to-end post-quantum libp2p host verification")
	_, err = s.Write(msg)
	require.NoError(t, err)
	require.NoError(t, s.CloseWrite())

	got, err := io.ReadAll(s)
	require.NoError(t, err)
	require.Equal(t, msg, got)
	_ = s.Close()
}

func TestPQRoadmapNoiseHFSAndIdentifyWithPQKeys(t *testing.T) {
	keyAlgos := []struct {
		name string
		gen  func() (crypto.PrivKey, crypto.PubKey, error)
	}{
		{"ML-DSA-44", func() (crypto.PrivKey, crypto.PubKey, error) { return crypto.GenerateMLDSA44Key(rand.Reader) }},
		{"ML-DSA-65", func() (crypto.PrivKey, crypto.PubKey, error) { return crypto.GenerateMLDSA65Key(rand.Reader) }},
		{"ML-DSA-87", func() (crypto.PrivKey, crypto.PubKey, error) { return crypto.GenerateMLDSA87Key(rand.Reader) }},
		{"Hybrid-MLDSA44-Ed25519", func() (crypto.PrivKey, crypto.PubKey, error) {
			return crypto.GenerateHybridMLDSA44Ed25519Key(rand.Reader)
		}},
		{"SLH-DSA-SHAKE-128f", func() (crypto.PrivKey, crypto.PubKey, error) { return crypto.GenerateSLHDSASHAKE128fKey(rand.Reader) }},
		{"SLH-DSA-SHAKE-256f", func() (crypto.PrivKey, crypto.PubKey, error) { return crypto.GenerateSLHDSASHAKE256fKey(rand.Reader) }},
	}

	for _, tc := range keyAlgos {
		t.Run(tc.name, func(t *testing.T) {
			k1, _, err := tc.gen()
			require.NoError(t, err)
			k2, _, err := tc.gen()
			require.NoError(t, err)

			h1, err := libp2p.New(
				libp2p.Identity(k1),
				libp2p.Transport(tcp.NewTCPTransport),
				libp2p.Security(noise.HFSID, noise.NewHFS),
				libp2p.SwarmOpts(swarm.WithDialTimeoutLocal(60*time.Second)),
				libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
			)
			require.NoError(t, err)
			defer h1.Close()

			h2, err := libp2p.New(
				libp2p.Identity(k2),
				libp2p.Transport(tcp.NewTCPTransport),
				libp2p.Security(noise.HFSID, noise.NewHFS),
				libp2p.SwarmOpts(swarm.WithDialTimeoutLocal(60*time.Second)),
				libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
			)
			require.NoError(t, err)
			defer h2.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			verifyHostStreamAndIdentify(t, ctx, h1, h2)
		})
	}
}

func TestPQRoadmapStrictNoiseHFSRejectsClassicalDowngrade(t *testing.T) {
	k1, _, err := crypto.GenerateMLDSA44Key(rand.Reader)
	require.NoError(t, err)
	k2, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)

	strictHFS, err := libp2p.New(
		libp2p.Identity(k1),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Security(noise.HFSID, noise.NewHFS),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
	)
	require.NoError(t, err)
	defer strictHFS.Close()

	classicalOnly, err := libp2p.New(
		libp2p.Identity(k2),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Security(noise.ID, noise.New),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
	)
	require.NoError(t, err)
	defer classicalOnly.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = strictHFS.Connect(ctx, peer.AddrInfo{ID: classicalOnly.ID(), Addrs: classicalOnly.Addrs()})
	require.Error(t, err, "strict Noise HFS peer must reject classical /noise-only peer")

	// Dual-stack host (HFS preferred ahead of classical /noise) falls back cleanly.
	flexHost, err := libp2p.New(
		libp2p.Identity(k1),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Security(noise.HFSID, noise.NewHFS),
		libp2p.Security(noise.ID, noise.New),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
	)
	require.NoError(t, err)
	defer flexHost.Close()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	verifyHostStreamAndIdentify(t, ctx2, flexHost, classicalOnly)
}

func TestPQRoadmapStrictTLSPQKEMWithPQIdentities(t *testing.T) {
	k1, _, err := crypto.GenerateMLDSA65Key(rand.Reader)
	require.NoError(t, err)
	k2, _, err := crypto.GenerateHybridMLDSA44Ed25519Key(rand.Reader)
	require.NoError(t, err)

	pqTLS := sectls.NewWithIdentityOptions(
		sectls.WithPQKEMGroups(sectls.X25519MLKEM768),
		sectls.WithRequirePQKEM(),
	)

	h1, err := libp2p.New(
		libp2p.Identity(k1),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Security(sectls.ID, pqTLS),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
	)
	require.NoError(t, err)
	defer h1.Close()

	h2, err := libp2p.New(
		libp2p.Identity(k2),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Security(sectls.ID, pqTLS),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
	)
	require.NoError(t, err)
	defer h2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	verifyHostStreamAndIdentify(t, ctx, h1, h2)
}

func TestPQRoadmapMeasureIdentifyAndPeerRecordSizes(t *testing.T) {
	addr1, err := ma.NewMultiaddr("/ip4/203.0.113.10/tcp/4001")
	require.NoError(t, err)
	addr2, err := ma.NewMultiaddr("/ip4/203.0.113.10/udp/4001/quic-v1")
	require.NoError(t, err)
	addr3, err := ma.NewMultiaddr("/ip6/2001:db8::10/tcp/4001")
	require.NoError(t, err)
	addr4, err := ma.NewMultiaddr("/ip6/2001:db8::10/udp/4001/quic-v1")
	require.NoError(t, err)

	addrs1 := []ma.Multiaddr{addr1}
	addrs4 := []ma.Multiaddr{addr1, addr2, addr3, addr4}

	protos := []string{
		"/ipfs/id/1.0.0",
		"/ipfs/id/push/1.0.0",
		"/ipfs/ping/1.0.0",
		"/libp2p/circuit/relay/0.2.0/hop",
		"/libp2p/circuit/relay/0.2.0/stop",
		"/libp2p/autonat/1.0.0",
		"/libp2p/autonat/2/dial-back",
		"/libp2p/autonat/2/dial-request",
		"/libp2p/dcutr",
		"/meshsub/1.1.0",
		"/ipfs/kad/1.0.0",
		"/ipfs/bitswap/1.2.0",
		"/noise-mlkem768-hfs/0.2.0",
		"/tls/1.0.0",
		"/yamux/1.0.0",
	}

	algos := []struct {
		name string
		gen  func() (crypto.PrivKey, crypto.PubKey, error)
	}{
		{"Ed25519", func() (crypto.PrivKey, crypto.PubKey, error) { return crypto.GenerateEd25519Key(rand.Reader) }},
		{"ML-DSA-44", func() (crypto.PrivKey, crypto.PubKey, error) { return crypto.GenerateMLDSA44Key(rand.Reader) }},
		{"ML-DSA-65", func() (crypto.PrivKey, crypto.PubKey, error) { return crypto.GenerateMLDSA65Key(rand.Reader) }},
		{"ML-DSA-87", func() (crypto.PrivKey, crypto.PubKey, error) { return crypto.GenerateMLDSA87Key(rand.Reader) }},
		{"Hybrid-MLDSA44-Ed25519", func() (crypto.PrivKey, crypto.PubKey, error) {
			return crypto.GenerateHybridMLDSA44Ed25519Key(rand.Reader)
		}},
		{"SLH-DSA-SHA2-128s", func() (crypto.PrivKey, crypto.PubKey, error) {
			return crypto.GenerateSLHDSAKey(slhdsa.SHA2_128s, rand.Reader)
		}},
		{"SLH-DSA-SHAKE-128f", func() (crypto.PrivKey, crypto.PubKey, error) { return crypto.GenerateSLHDSASHAKE128fKey(rand.Reader) }},
		{"SLH-DSA-SHAKE-256f", func() (crypto.PrivKey, crypto.PubKey, error) { return crypto.GenerateSLHDSASHAKE256fKey(rand.Reader) }},
	}

	for _, tc := range algos {
		priv, pub, err := tc.gen()
		require.NoError(t, err)
		pid, err := peer.IDFromPublicKey(pub)
		require.NoError(t, err)
		pubPB, err := crypto.MarshalPublicKey(pub)
		require.NoError(t, err)
		sig, err := priv.Sign([]byte("sample-payload"))
		require.NoError(t, err)

		rec1 := &peer.PeerRecord{PeerID: pid, Addrs: addrs1, Seq: 1}
		env1, err := record.Seal(rec1, priv)
		require.NoError(t, err)
		env1Bytes, err := env1.Marshal()
		require.NoError(t, err)

		rec4 := &peer.PeerRecord{PeerID: pid, Addrs: addrs4, Seq: 1}
		env4, err := record.Seal(rec4, priv)
		require.NoError(t, err)
		env4Bytes, err := env4.Marshal()
		require.NoError(t, err)

		listenBytes := make([][]byte, 0, len(addrs4))
		for _, a := range addrs4 {
			listenBytes = append(listenBytes, a.Bytes())
		}
		idMsg := &pb.Identify{
			ProtocolVersion:  proto.String("ipfs/0.1.0"),
			AgentVersion:     proto.String("go-libp2p-pq/0.52.0"),
			PublicKey:        pubPB,
			ListenAddrs:      listenBytes,
			ObservedAddr:     addr1.Bytes(),
			Protocols:        protos,
			SignedPeerRecord: env4Bytes,
		}
		idSize := proto.Size(idMsg)

		idChunk2 := &pb.Identify{SignedPeerRecord: env4Bytes}
		chunk2Size := proto.Size(idChunk2)

		t.Logf("%-22s | PubKey=%5d B | Sig=%5d B | SignedPeerRecord(1addr)=%5d B | SignedPeerRecord(4addrs)=%5d B | IdentifyChunk2=%5d B | FullIdentify=%5d B",
			tc.name, len(pubPB), len(sig), len(env1Bytes), len(env4Bytes), chunk2Size, idSize)
		_ = fmt.Sprint(pid)
	}
}
