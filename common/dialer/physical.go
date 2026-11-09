package dialer

import (
	"errors"
	"net/netip"
)

// ErrPhysicalUnavailable means no verified physical path is available.
var ErrPhysicalUnavailable = errors.New("physical path unavailable")

// PhysicalOptions requires an explicit physical interface on Windows and
// other platforms, except that an empty Interface selects the current IPv4
// default route on Linux and Windows (re-resolved per dial). DNS servers
// must be literal IP:port endpoints.
type PhysicalOptions struct {
	Interface  string
	DNSServers []netip.AddrPort
}
