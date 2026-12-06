package identify

import (
	"bytes"
	"testing"

	"github.com/libp2p/go-libp2p/p2p/protocol/identify/pb"
	"github.com/libp2p/go-msgio/pbio"
	"github.com/stretchr/testify/require"
)

func TestPQIdentifySizeLimit(t *testing.T) {
	require.Equal(t, 64*1024, signedIDSize)

	// 1. A ~52 KiB SignedPeerRecord (representative of large FIPS 205 SLH-DSA-256f
	// envelopes) must be accepted within the raised 64 KiB cap.
	var buf bytes.Buffer
	w := pbio.NewDelimitedWriter(&buf)
	okMsg := &pb.Identify{
		PublicKey:        bytes.Repeat([]byte{0x01}, 2600),
		SignedPeerRecord: bytes.Repeat([]byte{0x02}, 52*1024),
	}
	require.NoError(t, w.WriteMsg(okMsg))

	r := pbio.NewDelimitedReader(&buf, signedIDSize)
	out := &pb.Identify{}
	require.NoError(t, readAllIDMessages(r, out))
	require.Len(t, out.SignedPeerRecord, 52*1024)

	// 2. An oversized message (> 64 KiB) must still fail closed.
	buf.Reset()
	tooBig := &pb.Identify{
		SignedPeerRecord: bytes.Repeat([]byte{0x03}, signedIDSize+1024),
	}
	require.NoError(t, w.WriteMsg(tooBig))

	rBig := pbio.NewDelimitedReader(&buf, signedIDSize)
	require.Error(t, readAllIDMessages(rBig, &pb.Identify{}))
}
