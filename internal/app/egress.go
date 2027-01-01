package app

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/iface"
)

// Egress: the interface this node's direct flows leave through, one per
// address family (core/iface).

// dialDirect dials addr ("host:port") from this node through the egress;
// the restrictions carried by ctx apply.
func (a *App) dialDirect(ctx context.Context, network, addr string) (net.Conn, error) {
	if c, ok, err := a.answerExitDNS(ctx, network, addr); ok {
		return c, err
	}
	capture := a.PolicyCaptureStatus()
	mark := capture.Local.Active || capture.Forward.Active
	c, err := a.ifaces.DialWithSystemMark(ctx, network, addr, mark)
	if af := audit.FromContext(ctx); af != nil {
		switch {
		case err == nil:
			audit.MarkDirect(af, c)
		case errors.Is(err, iface.ErrInternalDenied):
			af.Block(err.Error())
		}
	}
	return c, err
}

// egressLookup resolves a name through the egress.
func (a *App) egressLookup(ctx context.Context, name string) ([]net.IP, error) {
	return a.ifaces.Lookup(ctx, name)
}

// egressSelection is the configured selection (none yet: what the system
// routes through now).
func (a *App) egressSelection() EgressConfig { return a.ifaces.Selection() }

// refreshEgress installs the configured selection.
func (a *App) refreshEgress() { a.ifaces.SetEgress(a.store.Get().Egress) }

// ---------------------------------------------------------------- selection

// SetEgress selects the egress interfaces ("" = family not provided).
func (a *App) SetEgress(e EgressConfig) error {
	if e.Mode == "" {
		e.Mode = "system"
		e.IPv4 = ""
		e.IPv6 = ""
	}
	switch e.Mode {
	case "system":
		e.IPv4 = ""
		e.IPv6 = ""
	case "pinned":
	default:
		return fmt.Errorf("unknown egress mode %q", e.Mode)
	}
	view := a.ifaces.View()
	usable := map[string]IfaceView{}
	for _, v := range view.Interfaces {
		usable[v.Name] = v
	}
	for fam, name := range map[string]string{"ipv4": e.IPv4, "ipv6": e.IPv6} {
		if e.Mode == "system" {
			break
		}
		if name == "" {
			continue
		}
		v, ok := usable[name]
		if !ok {
			return fmt.Errorf("no interface %q", name)
		}
		if u := v.EgressUsable[fam]; !u.OK && u.Reason != "no_address" {
			return fmt.Errorf("%s cannot carry %s: %s", name, fam, u.Reason)
		}
	}
	a.store.Update(func(c *Config) { ec := e; c.Egress = &ec })
	a.refreshEgress()
	a.ifaces.pub.KickAll()
	return nil
}

// initEgress migrates a config with no selection to system routing. There is
// deliberately no interface probe or persisted NIC choice: new installations
// and route changes must follow the kernel's current network namespace.
func (a *App) initEgress(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	a.store.Update(func(c *Config) {
		if c.Egress == nil {
			c.Egress = &EgressConfig{Mode: "system"}
		} else if c.Egress.Mode == "" {
			// Upgrade pre-mode egress values. They represented an
			// automatically inferred NIC, not an explicit administrator choice.
			c.Egress = &EgressConfig{Mode: "system"}
		}
	})
	a.refreshEgress()
	a.ifaces.pub.KickAll()
}
