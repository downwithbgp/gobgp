// Copyright (C) 2014 Nippon Telegraph and Telephone Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v4/internal/pkg/table"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/zebra"
)

const (
	zapi6NexthopRegister   = 20 // ZEBRA_NEXTHOP_REGISTER
	zapi6NexthopUnregister = 21 // ZEBRA_NEXTHOP_UNREGISTER
	// zapi6NexthopUpdate is ZEBRA_NEXTHOP_UPDATE in the FRR 8.2 ZAPI
	// version 6 command map. It is the common APIType value 22; FRR
	// 7.0/7.1 and earlier used 21, while FRR 7.2 and later use 22.
	zapi6NexthopUpdate = 22
)

type nhtWireNexthop struct {
	typ     uint8
	gate    netip.Addr
	ifindex uint32
}

// nhtWireBody builds the body of a FRR 8.2 NEXTHOP_UPDATE. Field order
// follows zapi_nexthop_update_decode() in frr-8.2.2 lib/zclient.c and
// zebra_send_rnh_update() in frr-8.2.2 zebra/zebra_rnh.c:
// message, safi, match (tracked), resolved route, type, instance,
// distance, metric, nexthop count, nexthops.
func nhtWireBody(tracked, resolved zebra.Prefix, typ uint8, distance uint8, metric uint32, nexthops []nhtWireNexthop) []byte {
	appendPrefix := func(b []byte, p zebra.Prefix) []byte {
		b = binary.BigEndian.AppendUint16(b, uint16(p.Family))
		b = append(b, p.PrefixLen)
		switch p.Family {
		case syscall.AF_INET:
			a := p.Prefix.As4()
			return append(b, a[:]...)
		case syscall.AF_INET6:
			a := p.Prefix.As16()
			return append(b, a[:]...)
		}
		return b
	}

	b := binary.BigEndian.AppendUint32(nil, 0) // message
	b = binary.BigEndian.AppendUint16(b, uint16(zebra.SafiUnicast))
	b = appendPrefix(b, tracked)
	b = appendPrefix(b, resolved)
	b = append(b, typ)
	b = binary.BigEndian.AppendUint16(b, 0) // instance
	b = append(b, distance)
	b = binary.BigEndian.AppendUint32(b, metric)
	b = append(b, byte(len(nexthops)))
	for _, nh := range nexthops {
		b = binary.BigEndian.AppendUint32(b, 0) // vrf_id
		b = append(b, nh.typ)
		b = append(b, 0) // flags
		switch resolved.Family {
		case syscall.AF_INET:
			a := nh.gate.As4()
			b = append(b, a[:]...)
		case syscall.AF_INET6:
			a := nh.gate.As16()
			b = append(b, a[:]...)
		}
		b = binary.BigEndian.AppendUint32(b, nh.ifindex)
	}
	return b
}

type nhtZapiMsg struct {
	command uint16
	body    []byte
}

// nhtFakeZebra is a minimal Zebra peer for the production zclient loop. It
// accepts one ZAPI connection, records client messages, and sends the
// NEXTHOP_UPDATE messages the test builds.
type nhtFakeZebra struct {
	ln        net.Listener
	conn      net.Conn
	ready     chan struct{}
	msgs      chan nhtZapiMsg
	done      chan struct{}
	closeOnce sync.Once
}

func newNHTFakeZebra(t *testing.T) *nhtFakeZebra {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	f := &nhtFakeZebra{
		ln:    ln,
		ready: make(chan struct{}),
		msgs:  make(chan nhtZapiMsg, 256),
		done:  make(chan struct{}),
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		f.conn = conn
		close(f.ready)
		defer conn.Close()
		for {
			hdr := make([]byte, zebra.HeaderSize(6))
			if _, err := io.ReadFull(conn, hdr); err != nil {
				return
			}
			length := binary.BigEndian.Uint16(hdr[0:2])
			command := binary.BigEndian.Uint16(hdr[8:10])
			body := make([]byte, int(length)-int(zebra.HeaderSize(6)))
			if _, err := io.ReadFull(conn, body); err != nil {
				return
			}
			select {
			case f.msgs <- nhtZapiMsg{command: command, body: body}:
			case <-f.done:
				return
			}
		}
	}()
	t.Cleanup(f.close)
	return f
}

func (f *nhtFakeZebra) close() {
	f.closeOnce.Do(func() {
		close(f.done)
		_ = f.ln.Close()
		if f.conn != nil {
			_ = f.conn.Close()
		}
	})
}

func (f *nhtFakeZebra) send(t *testing.T, body []byte) {
	t.Helper()
	hdr := make([]byte, zebra.HeaderSize(6))
	binary.BigEndian.PutUint16(hdr[0:2], uint16(int(zebra.HeaderSize(6))+len(body)))
	hdr[2] = zebra.HeaderMarker(6)
	hdr[3] = 6
	binary.BigEndian.PutUint16(hdr[8:10], zapi6NexthopUpdate)
	_, err := f.conn.Write(append(hdr, body...))
	require.NoError(t, err)
}

// nhtRegisteredPrefixes decodes the nexthop list of a NEXTHOP_REGISTER or
// NEXTHOP_UNREGISTER body. FRR 8.2 writes connected(1), resolveViaDef(1),
// safi(2), family(2), prefix length(1), and the address (4 or 16 bytes).
func nhtRegisteredPrefixes(t *testing.T, body []byte) []netip.Addr {
	t.Helper()
	var prefixes []netip.Addr
	for len(body) > 0 {
		require.GreaterOrEqual(t, len(body), 7)
		family := binary.BigEndian.Uint16(body[4:6])
		addrLen := 0
		switch family {
		case syscall.AF_INET:
			addrLen = 4
		case syscall.AF_INET6:
			addrLen = 16
		default:
			t.Fatalf("unexpected nexthop family %d", family)
		}
		require.GreaterOrEqual(t, len(body), 7+addrLen)
		addr, ok := netip.AddrFromSlice(body[7 : 7+addrLen])
		require.True(t, ok)
		prefixes = append(prefixes, addr)
		body = body[7+addrLen:]
	}
	return prefixes
}

func nhtWaitRegistered(t *testing.T, f *nhtFakeZebra, want ...netip.Addr) {
	t.Helper()
	seen := make(map[netip.Addr]bool)
	deadline := time.After(5 * time.Second)
	for len(seen) < len(want) {
		select {
		case msg := <-f.msgs:
			if msg.command != zapi6NexthopRegister {
				continue
			}
			for _, addr := range nhtRegisteredPrefixes(t, msg.body) {
				for _, w := range want {
					if addr == w {
						seen[addr] = true
					}
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for registrations %v; seen %v", want, seen)
		}
	}
}

func nhtWaitUnregister(t *testing.T, f *nhtFakeZebra, tracked, resolved netip.Addr) {
	t.Helper()
	var seen []netip.Addr
	deadline := time.After(5 * time.Second)
	for {
		select {
		case msg := <-f.msgs:
			if msg.command != zapi6NexthopUnregister {
				continue
			}
			for _, addr := range nhtRegisteredPrefixes(t, msg.body) {
				seen = append(seen, addr)
				if addr == tracked {
					for _, s := range seen {
						require.NotEqual(t, resolved, s,
							"unregistered the resolving prefix instead of the tracked next hop")
					}
					return
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for unregister of %v; seen %v", tracked, seen)
		}
	}
}

func nhtRecvOutgoing(t *testing.T, p *peer, pred func([]*table.Path) bool) []*table.Path {
	t.Helper()
	var got []*table.Path
	deadline := time.After(5 * time.Second)
	for {
		select {
		case o := <-p.fsm.outgoingCh.Out():
			msg, ok := o.(*fsmOutgoingMsg)
			if !ok {
				continue
			}
			got = append(got, msg.Paths...)
			if pred(got) {
				return got
			}
		case <-deadline:
			t.Fatalf("timed out waiting for outbound paths; got %v", got)
		}
	}
}

func nhtHasPath(paths []*table.Path, prefix string, withdraw bool) bool {
	for _, p := range paths {
		if p.GetPrefix() == prefix && p.IsWithdraw == withdraw {
			return true
		}
	}
	return false
}

func nhtTestPath(t *testing.T, source *table.PeerInfo, prefix, nexthop string) *table.Path {
	t.Helper()
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
	require.NoError(t, err)
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr(nexthop))
	require.NoError(t, err)
	aspath := bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{65002}),
	})
	return table.NewPath(bgp.RF_IPv4_UC, source, bgp.PathNLRI{NLRI: nlri}, false,
		[]bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), aspath, nh}, time.Now(), false)
}

// TestNHTProductionLoop drives the production zebraClient loop with the
// FRR 8.2 wire format. It checks the externally observable path lifecycle:
// the observer gets the advertisement, the tracked next hop becomes
// unreachable, the path is withdrawn, an unrelated path is untouched, the
// path is advertised again on recovery, and a tracked next hop with no path
// is unregistered by its own prefix rather than the resolved route prefix.
func TestNHTProductionLoopWithdrawsAndRestoresPath(t *testing.T) {
	s := runNewServer(t, 65001, "1.1.1.1", -1)
	observer := newOutgoingTestPeer(t, s, "127.0.0.2", 65001, nil)
	// The source is not in neighborMap: the post-update watcher would
	// otherwise call toConfig on a peer without an FSM OPEN message.
	sourceInfo := newPeerandInfo(t, 65001, 65002, "10.0.0.2", s.globalRib).peerInfo.Load()
	dependent := nhtTestPath(t, sourceInfo, "10.3.2.0/24", "198.18.9.1")
	unrelated := nhtTestPath(t, sourceInfo, "10.3.3.0/24", "198.18.9.2")
	s.propagateUpdate(nil, []*table.Path{dependent, unrelated})

	advertised := nhtRecvOutgoing(t, observer, func(paths []*table.Path) bool {
		return nhtHasPath(paths, "10.3.2.0/24", false) && nhtHasPath(paths, "10.3.3.0/24", false)
	})
	require.True(t, nhtHasPath(advertised, "10.3.2.0/24", false))
	require.True(t, nhtHasPath(advertised, "10.3.3.0/24", false))

	f := newNHTFakeZebra(t)
	type clientResult struct {
		cli *zebra.Client
		err error
	}
	cliCh := make(chan clientResult, 1)
	go func() {
		cli, err := zebra.NewClient(slog.New(slog.NewTextHandler(io.Discard, nil)), "tcp", f.ln.Addr().String(), zebra.RouteBGP, 6,
			zebra.NewSoftware(6, "frr8.2.2"), 0)
		cliCh <- clientResult{cli: cli, err: err}
	}()
	<-f.ready

	// Handshake: a reachable notification for a next hop with no path.
	f.send(t, nhtWireBody(
		zebra.Prefix{Family: uint8(syscall.AF_INET), PrefixLen: 32, Prefix: netip.MustParseAddr("192.0.2.254")},
		zebra.Prefix{Family: uint8(syscall.AF_INET), PrefixLen: 24, Prefix: netip.MustParseAddr("192.0.2.0")},
		0, 0, 0, nil))

	res := <-cliCh
	require.NoError(t, res.err)
	require.NotNil(t, res.cli)

	z := &zebraClient{
		client:       res.cli,
		server:       s,
		nexthopCache: make(nexthopStateCache),
		dead:         make(chan struct{}),
	}
	go z.loop()
	t.Cleanup(func() {
		close(z.dead)
		f.close()
		// Wake the client's outgoing goroutine after the connection closes.
		res.cli.SendHello()
	})

	// WatchBestPath(true) replays the current best paths when the loop's
	// watcher registers, so both next hops get registered.
	tracked := netip.MustParseAddr("198.18.9.1")
	trackedUnrelated := netip.MustParseAddr("198.18.9.2")
	nhtWaitRegistered(t, f, tracked, trackedUnrelated)

	// Make the tracked next hop reachable first, populating the cache.
	f.send(t, nhtWireBody(
		zebra.Prefix{Family: uint8(syscall.AF_INET), PrefixLen: 32, Prefix: tracked},
		zebra.Prefix{Family: uint8(syscall.AF_INET), PrefixLen: 24, Prefix: netip.MustParseAddr("198.18.9.0")},
		0, 0, 100, []nhtWireNexthop{{typ: 3, gate: netip.MustParseAddr("192.0.2.1"), ifindex: 2}}))

	// The tracked next hop is now unreachable. The resolved /24 must not
	// be used as the cache or RIB lookup key.
	f.send(t, nhtWireBody(
		zebra.Prefix{Family: uint8(syscall.AF_INET), PrefixLen: 32, Prefix: tracked},
		zebra.Prefix{Family: uint8(syscall.AF_INET), PrefixLen: 24, Prefix: netip.MustParseAddr("198.18.9.0")},
		0, 0, 0, nil))

	withdrawn := nhtRecvOutgoing(t, observer, func(paths []*table.Path) bool {
		return nhtHasPath(paths, "10.3.2.0/24", true)
	})
	require.True(t, nhtHasPath(withdrawn, "10.3.2.0/24", true))
	require.False(t, nhtHasPath(withdrawn, "10.3.3.0/24", true))

	// Recovery: the dependent path is advertised again.
	f.send(t, nhtWireBody(
		zebra.Prefix{Family: uint8(syscall.AF_INET), PrefixLen: 32, Prefix: tracked},
		zebra.Prefix{Family: uint8(syscall.AF_INET), PrefixLen: 24, Prefix: netip.MustParseAddr("198.18.9.0")},
		0, 0, 200, []nhtWireNexthop{{typ: 3, gate: netip.MustParseAddr("192.0.2.1"), ifindex: 2}}))
	restored := nhtRecvOutgoing(t, observer, func(paths []*table.Path) bool {
		return nhtHasPath(paths, "10.3.2.0/24", false)
	})
	require.True(t, nhtHasPath(restored, "10.3.2.0/24", false))

	// A tracked next hop with no path must be unregistered by its own
	// prefix, not by the resolved route prefix.
	unusedTracked := netip.MustParseAddr("203.0.113.1")
	unusedResolved := netip.MustParseAddr("203.0.113.0")
	z.cacheLock.Lock()
	z.nexthopCache[unusedTracked] = 20
	z.cacheLock.Unlock()
	f.send(t, nhtWireBody(
		zebra.Prefix{Family: uint8(syscall.AF_INET), PrefixLen: 32, Prefix: unusedTracked},
		zebra.Prefix{Family: uint8(syscall.AF_INET), PrefixLen: 24, Prefix: unusedResolved},
		0, 0, 0, nil))
	nhtWaitUnregister(t, f, unusedTracked, unusedResolved)
}
