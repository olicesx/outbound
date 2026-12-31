package grpc

import (
	"context"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type unreachableDialer struct{ _ byte }

func (*unreachableDialer) DialContext(context.Context, string, string) (netproxy.Conn, error) {
	return nil, assert.AnError
}

// TestGrpcClientCacheKeysIncludeTheChainBelowTheHop pins the cache key: two
// nodes that share the grpc destination but dial it through different
// dialers must own separate ClientConns, while the same dialer still shares
// one. grpc.DialContext is lazy, so no server is needed.
func TestGrpcClientCacheKeysIncludeTheChainBelowTheHop(t *testing.T) {
	CleanGlobalClientConnectionCache()
	t.Cleanup(CleanGlobalClientConnectionCache)

	// Pointer dialers, like every dialer in this repository.
	chainA := &unreachableDialer{}
	chainB := &unreachableDialer{}
	ctx := context.Background()
	metaA, cancelA, err := getGrpcClientConn(ctx, chainA, "svc.example", "127.0.0.1:1", false, 0, false)
	require.NoError(t, err)
	defer cancelA()
	metaA2, cancelA2, err := getGrpcClientConn(ctx, chainA, "svc.example", "127.0.0.1:1", false, 0, false)
	require.NoError(t, err)
	defer cancelA2()
	metaB, cancelB, err := getGrpcClientConn(ctx, chainB, "svc.example", "127.0.0.1:1", false, 0, false)
	require.NoError(t, err)
	defer cancelB()

	assert.Same(t, metaA.cc, metaA2.cc, "the same chain must share one ClientConn")
	assert.NotSame(t, metaA.cc, metaB.cc, "a different chain below the grpc hop must not share the ClientConn")
}
