package libp2ptls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	ci "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/sec"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/stretchr/testify/require"
)

func generateTestPeer(t *testing.T) (ci.PrivKey, peer.ID) {
	t.Helper()
	priv, pub, err := ci.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	id, err := peer.IDFromPublicKey(pub)
	require.NoError(t, err)
	return priv, id
}

func runIdentityTLSHandshake(t *testing.T, clientCfg, serverCfg *tls.Config) (clientState, serverState tls.ConnectionState, clientErr, serverErr error) {
	t.Helper()
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	_ = cConn.SetDeadline(time.Now().Add(5 * time.Second))
	_ = sConn.SetDeadline(time.Now().Add(5 * time.Second))

	type result struct {
		state tls.ConnectionState
		err   error
	}
	serverDone := make(chan result, 1)
	go func() {
		srv := tls.Server(sConn, serverCfg)
		err := srv.Handshake()
		serverDone <- result{state: srv.ConnectionState(), err: err}
		_ = sConn.Close()
	}()

	cli := tls.Client(cConn, clientCfg)
	clientErr = cli.Handshake()
	clientState = cli.ConnectionState()
	_ = cConn.Close()

	srvRes := <-serverDone
	return clientState, srvRes.state, clientErr, srvRes.err
}

func TestPQKEMGroupNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		group tls.CurveID
	}{
		{name: "X25519MLKEM768", group: X25519MLKEM768},
		{name: "SecP256r1MLKEM768", group: SecP256r1MLKEM768},
		{name: "SecP384r1MLKEM1024", group: SecP384r1MLKEM1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientKey, clientID := generateTestPeer(t)
			serverKey, serverID := generateTestPeer(t)

			clientIdent, err := NewIdentity(clientKey, WithPQKEMGroups(tc.group), WithRequirePQKEM())
			require.NoError(t, err)
			serverIdent, err := NewIdentity(serverKey, WithPQKEMGroups(tc.group), WithRequirePQKEM())
			require.NoError(t, err)

			clientCfg, _ := clientIdent.ConfigForPeer(serverID)
			serverCfg, _ := serverIdent.ConfigForPeer(clientID)

			cState, sState, cErr, sErr := runIdentityTLSHandshake(t, clientCfg, serverCfg)
			require.NoError(t, cErr)
			require.NoError(t, sErr)
			require.Equal(t, tc.group, cState.CurveID)
			require.Equal(t, tc.group, sState.CurveID)
			require.True(t, IsPQKEMGroup(cState.CurveID))
		})
	}
}

func TestPQKEMFallbackAndStrictMode(t *testing.T) {
	clientKey, clientID := generateTestPeer(t)
	serverKey, serverID := generateTestPeer(t)

	// Invalid combination: classical-only preferences with WithRequirePQKEM must error.
	_, err := NewIdentity(clientKey, WithPQKEMGroups(tls.X25519), WithRequirePQKEM())
	require.Error(t, err)

	// 1. WithPQKEMGroups (no WithRequirePQKEM) falls back cleanly to X25519 against classical peers.
	pqFlexIdent, err := NewIdentity(clientKey, WithPQKEMGroups())
	require.NoError(t, err)
	classicalIdent, err := NewIdentity(serverKey)
	require.NoError(t, err)

	cCfg, _ := pqFlexIdent.ConfigForPeer(serverID)
	sCfg, _ := classicalIdent.ConfigForPeer(clientID)
	sCfg.CurvePreferences = []tls.CurveID{tls.X25519}

	cState, sState, cErr, sErr := runIdentityTLSHandshake(t, cCfg, sCfg)
	require.NoError(t, cErr)
	require.NoError(t, sErr)
	require.Equal(t, tls.X25519, cState.CurveID)
	require.Equal(t, tls.X25519, sState.CurveID)

	// 2. WithRequirePQKEM fails closed against a classical-only peer.
	pqStrictIdent, err := NewIdentity(clientKey, WithRequirePQKEM())
	require.NoError(t, err)
	cStrictCfg, _ := pqStrictIdent.ConfigForPeer(serverID)
	sClassicalCfg, _ := classicalIdent.ConfigForPeer(clientID)
	sClassicalCfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}

	_, _, cStrictErr, sClassicalErr := runIdentityTLSHandshake(t, cStrictCfg, sClassicalCfg)
	require.True(t, cStrictErr != nil || sClassicalErr != nil, "expected strict PQ TLS handshake to reject classical peer")
}

func TestTransportNewWithIdentityOptions(t *testing.T) {
	clientKey, clientID := generateTestPeer(t)
	serverKey, serverID := generateTestPeer(t)

	ctor := NewWithIdentityOptions(WithPQKEMGroups(X25519MLKEM768), WithRequirePQKEM())
	clientTpt, err := ctor(ID, clientKey, []tptu.StreamMuxer{{ID: "/yamux/1.0.0"}})
	require.NoError(t, err)
	serverTpt, err := ctor(ID, serverKey, []tptu.StreamMuxer{{ID: "/yamux/1.0.0"}})
	require.NoError(t, err)

	cConn, sConn := connect(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type res struct {
		conn sec.SecureConn
		err  error
	}
	srvCh := make(chan res, 1)
	go func() {
		sc, err := serverTpt.SecureInbound(ctx, sConn, clientID)
		srvCh <- res{conn: sc, err: err}
	}()

	cliSecConn, err := clientTpt.SecureOutbound(ctx, cConn, serverID)
	require.NoError(t, err)
	defer cliSecConn.Close()

	msg := []byte("hybrid pq tls transport payload")
	errCh := make(chan error, 1)
	go func() {
		_, wErr := cliSecConn.Write(msg)
		errCh <- wErr
	}()

	srvRes := <-srvCh
	require.NoError(t, srvRes.err)
	defer srvRes.conn.Close()

	buf := make([]byte, len(msg))
	_, err = io.ReadFull(srvRes.conn, buf)
	require.NoError(t, err)
	require.True(t, bytes.Equal(msg, buf))
	require.NoError(t, <-errCh)

	type tlsStater interface {
		ConnectionState() tls.ConnectionState
	}
	cs := cliSecConn.(tlsStater).ConnectionState()
	require.Equal(t, X25519MLKEM768, cs.CurveID)
	require.Equal(t, "/yamux/1.0.0", string(cliSecConn.ConnState().StreamMultiplexer))
}
