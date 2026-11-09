//go:build windows

package dialer

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"

	"golang.org/x/sys/windows"
)

func TestPhysicalDefaultRouteResolution(t *testing.T) {
	// An empty table has no usable default route and must fail closed.
	if _, err := defaultPhysicalRoute(nil, nil); !errors.Is(err, ErrPhysicalUnavailable) {
		t.Fatalf("empty table: %v", err)
	}
	rows := []forwardRow{
		{dest: 0x0a000000, mask: 0xff000000, ifIndex: 3, typ: mibIpRouteTypeDirect, metric1: 1}, // 10.0.0.0/8, not a default
		{dest: 0, mask: 0, ifIndex: 0, typ: mibIpRouteTypeIndirect, metric1: 1},                 // ifIndex 0 is unusable
		{dest: 0, mask: 0, ifIndex: 4, typ: mibIpRouteTypeInvalid, metric1: 1},                  // invalid route type
		{dest: 0, mask: 0, ifIndex: 4, typ: mibIpRouteTypeDirect, metric1: 1},                   // valid, but no physical adapter carries it
	}
	if _, err := defaultPhysicalRoute(rows, nil); !errors.Is(err, ErrPhysicalUnavailable) {
		t.Fatalf("no physical default: %v", err)
	}
}

// The lowest-metric default wins, ties break by interface index, and a
// tunnel-type adapter holding the best metric never binds traffic.
func TestPhysicalDefaultRouteLowestMetric(t *testing.T) {
	ethernet := adapterSnapshot{name: "Ethernet", ifIndex: 5, ifIndex6: 5, operStatus: windows.IfOperStatusUp, ifType: windows.IF_TYPE_ETHERNET_CSMACD}
	wifi := adapterSnapshot{name: "Wi-Fi", ifIndex: 9, ifIndex6: 9, operStatus: windows.IfOperStatusUp, ifType: windows.IF_TYPE_IEEE80211}
	tap := adapterSnapshot{name: "TAP", ifIndex: 7, ifIndex6: 7, operStatus: windows.IfOperStatusUp, ifType: windows.IF_TYPE_TUNNEL}
	snapshots := []adapterSnapshot{ethernet, wifi, tap}
	rows := []forwardRow{
		{dest: 0, mask: 0, ifIndex: 5, typ: mibIpRouteTypeIndirect, metric1: 50},
		{dest: 0, mask: 0, ifIndex: 9, typ: mibIpRouteTypeIndirect, metric1: 25},
	}
	snapshot, err := defaultPhysicalRoute(rows, snapshots)
	if err != nil || snapshot.name != "Wi-Fi" || snapshot.ifIndex != 9 || snapshot.ifIndex6 != 9 {
		t.Fatalf("lowest metric must win: %+v %v", snapshot, err)
	}
	rows = append(rows, forwardRow{dest: 0, mask: 0, ifIndex: 7, typ: mibIpRouteTypeDirect, metric1: 1})
	snapshot, err = defaultPhysicalRoute(rows, snapshots)
	if err != nil || snapshot.name != "Wi-Fi" {
		t.Fatalf("tunnel default must be skipped: %+v %v", snapshot, err)
	}
	// Equal metrics must fall back to a deterministic interface index order.
	rows = []forwardRow{
		{dest: 0, mask: 0, ifIndex: 9, typ: mibIpRouteTypeIndirect, metric1: 25},
		{dest: 0, mask: 0, ifIndex: 5, typ: mibIpRouteTypeIndirect, metric1: 25},
	}
	snapshot, err = defaultPhysicalRoute(rows, snapshots)
	if err != nil || snapshot.name != "Ethernet" {
		t.Fatalf("metric tie must break by lower ifIndex: %+v %v", snapshot, err)
	}
}

func TestParseForwardTable(t *testing.T) {
	buffer := make([]byte, 4+2*mibIpForwardRowSize)
	binary.LittleEndian.PutUint32(buffer[0:4], 2)
	row0 := buffer[4:]
	binary.LittleEndian.PutUint32(row0[16:20], 9)
	binary.LittleEndian.PutUint32(row0[20:24], mibIpRouteTypeIndirect)
	binary.LittleEndian.PutUint32(row0[36:40], 25)
	row1 := buffer[4+mibIpForwardRowSize:]
	binary.LittleEndian.PutUint32(row1[0:4], 0x0a000000)
	binary.LittleEndian.PutUint32(row1[4:8], 0xff000000)
	binary.LittleEndian.PutUint32(row1[16:20], 5)
	binary.LittleEndian.PutUint32(row1[20:24], mibIpRouteTypeDirect)
	binary.LittleEndian.PutUint32(row1[36:40], 1)
	rows := parseForwardTable(buffer)
	if len(rows) != 2 || rows[0].ifIndex != 9 || rows[0].typ != mibIpRouteTypeIndirect || rows[0].metric1 != 25 || rows[1].dest != 0x0a000000 || rows[1].mask != 0xff000000 {
		t.Fatalf("round trip: %+v", rows)
	}
	// A corrupt count larger than the buffer must not run past the end.
	binary.LittleEndian.PutUint32(buffer[0:4], 99)
	rows = parseForwardTable(buffer)
	if len(rows) != 2 {
		t.Fatalf("count must be buffer-bounded: %d", len(rows))
	}
	// A short buffer yields no rows instead of a crash.
	if parseForwardTable(buffer[:3]) != nil {
		t.Fatal("short buffer must yield no rows")
	}
}

// A default-route switch must be followed on the next dial, not error.
func TestPhysicalAutoFollowsRouteSwitch(t *testing.T) {
	wifi := adapterSnapshot{name: "Wi-Fi", ifIndex: 9, ifIndex6: 9, operStatus: windows.IfOperStatusUp, ifType: windows.IF_TYPE_IEEE80211, v4: []net.IP{net.ParseIP("192.0.2.9").To4()}}
	ethernet := adapterSnapshot{name: "Ethernet", ifIndex: 5, ifIndex6: 5, operStatus: windows.IfOperStatusUp, ifType: windows.IF_TYPE_ETHERNET_CSMACD, v4: []net.IP{net.ParseIP("192.0.2.5").To4()}}
	rowsFor := func(ifIndex uint32) []forwardRow {
		return []forwardRow{{dest: 0, mask: 0, ifIndex: ifIndex, typ: mibIpRouteTypeIndirect, metric1: 25}}
	}
	snapshots := []adapterSnapshot{wifi, ethernet}
	var table []forwardRow
	d := &PhysicalDialer{auto: true, name: "Stale", index: 2,
		routeList: func() ([]forwardRow, error) { return table, nil },
		adapters:  func() ([]adapterSnapshot, error) { return snapshots, nil }}
	table = rowsFor(9)
	src, err := d.source(context.Background(), true)
	if err != nil || !src.Equal(wifi.v4[0]) {
		t.Fatalf("wifi source: %v %v", src, err)
	}
	table = rowsFor(5)
	src, err = d.source(context.Background(), true)
	if err != nil || !src.Equal(ethernet.v4[0]) {
		t.Fatalf("ethernet source after switch: %v %v", src, err)
	}
	if d.name != "Ethernet" || d.index != 5 || d.index6 != 5 {
		t.Fatalf("did not follow switch: %q %d %d", d.name, d.index, d.index6)
	}
}

// Auto mode without any route stays fail-closed at dial time and never
// enumerates adapters.
func TestPhysicalAutoFailClosedWithoutRoute(t *testing.T) {
	routeCalled := false
	d := &PhysicalDialer{auto: true,
		routeList: func() ([]forwardRow, error) {
			routeCalled = true
			return nil, nil
		},
		adapters: func() ([]adapterSnapshot, error) {
			t.Fatal("adapter enumeration must not run without a default route")
			return nil, nil
		}}
	if _, err := d.source(context.Background(), true); !errors.Is(err, ErrPhysicalUnavailable) {
		t.Fatalf("empty table must fail closed: %v", err)
	}
	if !routeCalled {
		t.Fatal("route table must be consulted first")
	}
}

// The explicit path keeps the pinned-name contract: same name, same both-family
// indexes, and auto resolution must ignore stale pinned fields entirely.
func TestPhysicalExplicitPathUnchanged(t *testing.T) {
	ethernet := adapterSnapshot{name: "Ethernet", ifIndex: 5, ifIndex6: 5, operStatus: windows.IfOperStatusUp, ifType: windows.IF_TYPE_ETHERNET_CSMACD, v4: []net.IP{net.ParseIP("192.0.2.5").To4()}}
	d := &PhysicalDialer{name: "Ethernet", index: 5, index6: 5,
		adapters: func() ([]adapterSnapshot, error) { return []adapterSnapshot{ethernet}, nil }}
	if _, err := d.source(context.Background(), true); err != nil {
		t.Fatalf("explicit path must keep working: %v", err)
	}
	renumbered := ethernet
	renumbered.ifIndex, renumbered.ifIndex6 = 6, 6
	d.adapters = func() ([]adapterSnapshot, error) { return []adapterSnapshot{renumbered}, nil }
	if _, err := d.source(context.Background(), true); !errors.Is(err, ErrPhysicalUnavailable) {
		t.Fatalf("renumbered interface must fail: %v", err)
	}
	auto := &PhysicalDialer{auto: true,
		routeList: func() ([]forwardRow, error) {
			return []forwardRow{{dest: 0, mask: 0, ifIndex: 9, typ: mibIpRouteTypeIndirect, metric1: 25}}, nil
		},
		adapters: func() ([]adapterSnapshot, error) {
			return []adapterSnapshot{{name: "Wi-Fi", ifIndex: 9, ifIndex6: 9, operStatus: windows.IfOperStatusUp, ifType: windows.IF_TYPE_IEEE80211, v4: []net.IP{net.ParseIP("192.0.2.9").To4()}}}, nil
		}}
	if _, err := auto.source(context.Background(), true); err != nil {
		t.Fatalf("auto must ignore stale pinned fields: %v", err)
	}
}

// RED to GREEN: the previous stub rejected every empty pi= with "explicit
// interface required; automatic selection is Linux-only". Construction must
// now succeed on a Windows machine with a live default route. This test needs
// a real Windows host; cross-compile checks here only cover compilation.
func TestPhysicalAutoConstructs(t *testing.T) {
	d, err := NewPhysical(context.Background(), PhysicalOptions{})
	if err != nil {
		t.Fatalf("empty interface must construct on Windows: %v", err)
	}
	if !d.auto {
		t.Fatal("dialer not in auto mode")
	}
	if d.name == "" || d.index == 0 || d.index6 == 0 {
		t.Fatalf("auto-selected adapter incomplete: %q %d %d", d.name, d.index, d.index6)
	}
	if _, err := NewPhysical(context.Background(), PhysicalOptions{Interface: "Definitely-Missing-Adapter"}); !errors.Is(err, ErrPhysicalUnavailable) {
		t.Fatalf("missing explicit adapter must stay rejected: %v", err)
	}
}
