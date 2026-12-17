// SPDX-License-Identifier: AGPL-3.0

package proxy

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/go-openapi/testify/v2/require"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

type fakePeerLister struct {
	peers []api.Peer
}

func (f fakePeerLister) List(context.Context, ...netbird.PeersListOption) ([]api.Peer, error) {
	return slices.Clone(f.peers), nil
}

func TestPeerStoreGetMatchesExactAddress(t *testing.T) {
	t.Parallel()

	ipv6 := "fd00::15"
	lister := fakePeerLister{peers: []api.Peer{
		{Id: "proxy", Ip: "100.64.0.158"},
		{Id: "user", Ip: "100.64.0.15", Ipv6: &ipv6},
	}}

	peer, err := NewPeerStore(lister).Get(t.Context(), "100.64.0.15")
	require.NoError(t, err)
	require.Equal(t, "user", peer.Id)

	peer, err = NewPeerStore(lister).Get(t.Context(), "fd00::15")
	require.NoError(t, err)
	require.Equal(t, "user", peer.Id)

	_, err = NewPeerStore(lister).Get(t.Context(), "100.64.0.1")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestPeerStoreEviction(t *testing.T) {
	t.Parallel()

	peerStore := NewPeerStore(nil)
	peerStore.cache["foo"] = api.Peer{}
	peerStore.lastUpdated["foo"] = time.Now()

	peerStore.evictCache()
	require.Len(t, peerStore.cache, 1)
	require.Len(t, peerStore.lastUpdated, 1)

	for i := range 100 {
		peerStore.cache[fmt.Sprintf("%d", i)] = api.Peer{}
		peerStore.lastUpdated[fmt.Sprintf("%d", i)] = time.Now().Add(-time.Minute)
	}
	require.Len(t, peerStore.cache, 101)
	require.Len(t, peerStore.lastUpdated, 101)

	_, err := peerStore.Get(t.Context(), "foo")
	require.NoError(t, err)
	require.Len(t, peerStore.cache, 1)
	require.Len(t, peerStore.lastUpdated, 1)
}
