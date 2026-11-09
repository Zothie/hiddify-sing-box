package dialer

import (
	"errors"
	"net/netip"
)

// ErrPhysicalUnavailable means no verified physical path is available.
var ErrPhysicalUnavailable = errors.New("physical path unavailable")

// PhysicalOptions requires an explicit physical interface on Windows and
// other platforms. On Linux an empty Interface selects the current IPv4
// default route (re-resolved per dial). DNS servers must be literal IP:port
// endpoints.
type PhysicalOptions struct {
	Interface  string
	DNSServers []netip.AddrPort
}
