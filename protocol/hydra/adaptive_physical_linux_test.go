//go:build linux && !android

package hydra

import (
	"strings"
	"testing"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/option"
)

func TestAdaptivePhysicalDialerRejectsDNSHostnames(t *testing.T) {
	_, err := newAdaptivePhysicalDialer(t.Context(), &option.HydraAdaptiveOptions{
		PhysicalDNSServers: []string{"resolver.example:53"},
	}, option.HydraAdaptiveCandidateOptions{})
	if err == nil || !strings.Contains(err.Error(), "DNS endpoint") {
		t.Fatalf("nonliteral DNS was not rejected before interface lookup: %v", err)
	}
}

func TestAdaptivePhysicalDialerRejectsUnsafePaths(t *testing.T) {
	// Explicit interface still wins; virtual or missing names stay rejected.
	for _, iface := range []string{"lo", "hydra-nonexistent-iface"} {
		_, err := newAdaptivePhysicalDialer(t.Context(), &option.HydraAdaptiveOptions{PhysicalInterface: iface}, option.HydraAdaptiveCandidateOptions{})
		if err == nil {
			t.Fatalf("unsafe physical interface %q accepted", iface)
		}
	}
}

// Subscription case: an adaptive outbound with no physical_interface must
// construct on Linux by binding to the live IPv4 default route. This exact
// configuration failed with "explicit interface required" before.
func TestAdaptivePhysicalDialerAutoSelectsDefaultInterface(t *testing.T) {
	expected, _, err := dialer.DefaultRouteInterface()
	if err != nil {
		t.Skipf("no usable ipv4 default route on this host: %v", err)
	}
	d, err := newAdaptivePhysicalDialer(t.Context(), &option.HydraAdaptiveOptions{}, option.HydraAdaptiveCandidateOptions{})
	if err != nil {
		t.Fatalf("pi-less adaptive outbound must construct on Linux: %v", err)
	}
	pd, ok := d.(*dialer.PhysicalDialer)
	if !ok {
		t.Fatalf("unexpected dialer type %T", d)
	}
	if pd.Interface() != expected {
		t.Fatalf("auto-selected %q, kernel default is %q", pd.Interface(), expected)
	}
}
