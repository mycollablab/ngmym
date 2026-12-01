package store

import (
	"context"
	"net"
	"strings"
)

// Who may reach the admin interface. By default only this machine and
// private networks: an interface that controls nginx should not be open to
// the internet unless someone decides so.

// PrivateNetworksName is the access list created for that default. It is an
// ordinary access list: it can be edited, and put on proxy hosts that should
// be internal only.
const PrivateNetworksName = "Private networks"

// PrivateNetworks are the address ranges reserved for private use (RFC 1918,
// and their IPv6 counterpart, the unique local addresses of RFC 4193).
var PrivateNetworks = []AccessRule{
	{Action: "allow", CIDR: "10.0.0.0/8"},
	{Action: "allow", CIDR: "172.16.0.0/12"},
	{Action: "allow", CIDR: "192.168.0.0/16"},
	{Action: "allow", CIDR: "fc00::/7"},
}

// EnsurePrivateList returns the id of the "Private networks" access list,
// creating it when there is none.
func (s *Store) EnsurePrivateList(ctx context.Context) (int64, error) {
	lists, err := s.ListAccessLists(ctx)
	if err != nil {
		return 0, err
	}
	for _, l := range lists {
		if l.Name == PrivateNetworksName {
			return l.ID, nil
		}
	}
	saved, err := s.SaveAccessList(ctx, AccessList{Name: PrivateNetworksName, Rules: append([]AccessRule(nil), PrivateNetworks...)})
	return saved.ID, err
}

// EnsureAdminAccess gives the admin interface its default restriction when
// nothing was chosen yet: the "Private networks" list. An interface that
// was explicitly opened, or has a list, is left as it is.
func (s *Store) EnsureAdminAccess(ctx context.Context) error {
	a, ok := s.AdminSite(ctx)
	if !ok || a.Open {
		return nil
	}
	lists, err := s.ListAccessLists(ctx)
	if err != nil {
		return err
	}
	if a.AccessListID != nil {
		for _, l := range lists {
			if l.ID == *a.AccessListID {
				if a.AccessListName == l.Name {
					return nil
				}
				a.AccessListName = l.Name // renamed here
				return s.SetAdminSite(ctx, a)
			}
		}
	}
	id, err := s.EnsurePrivateList(ctx)
	if err != nil {
		return err
	}
	a.AccessListID, a.AccessListName = &id, PrivateNetworksName
	return s.SetAdminSite(ctx, a)
}

// AdminAccessList returns the access list that guards the admin interface.
func (s *Store) AdminAccessList(ctx context.Context) (AccessList, bool) {
	a, ok := s.AdminSite(ctx)
	if !ok || a.Open || a.AccessListID == nil {
		return AccessList{}, false
	}
	lists, _ := s.ListAccessLists(ctx)
	for _, l := range lists {
		if l.ID == *a.AccessListID {
			return l, true
		}
	}
	return AccessList{}, false
}

// ReconcileAdminAccess is for after the access lists were replaced by those
// of a cluster. The admin interface is a setting of this node alone, but
// the list it points at is shared, and an id can mean another list now.
// prev is the list as it was before (see AdminAccessList). The choice
// follows the list by name; a list that kept its id and rules was only
// renamed. Anything else falls back to the private networks, never to a
// list nobody chose. It creates nothing.
func (s *Store) ReconcileAdminAccess(ctx context.Context, prev AccessList, had bool) error {
	a, ok := s.AdminSite(ctx)
	if !ok || a.Open {
		return nil
	}
	lists, err := s.ListAccessLists(ctx)
	if err != nil {
		return err
	}
	wantName := a.AccessListName
	if had {
		wantName = prev.Name
	}
	var sameID, sameName, private *AccessList
	for i := range lists {
		l := &lists[i]
		if a.AccessListID != nil && l.ID == *a.AccessListID {
			sameID = l
		}
		if wantName != "" && l.Name == wantName {
			sameName = l
		}
		if l.Name == PrivateNetworksName {
			private = l
		}
	}
	pick := private
	switch {
	case sameName != nil:
		pick = sameName
	case sameID != nil && had && sameRules(sameID.Rules, prev.Rules):
		pick = sameID
	}
	was := a
	if pick != nil {
		id := pick.ID
		a.AccessListID, a.AccessListName = &id, pick.Name
	} else {
		a.AccessListID, a.AccessListName = nil, "" // the built-in private networks
	}
	if a.AccessListName == was.AccessListName && (a.AccessListID == nil) == (was.AccessListID == nil) &&
		(a.AccessListID == nil || *a.AccessListID == *was.AccessListID) {
		return nil
	}
	return s.SetAdminSite(ctx, a)
}

func sameRules(a, b []AccessRule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// AdminRules returns the address rules that guard the admin interface, or
// nil when it is open to any address. If the chosen list is gone, or holds
// no address rules, the private networks apply: the interface never becomes
// public by accident.
func AdminRules(a AdminSite, lists []AccessList) []AccessRule {
	if a.Open {
		return nil
	}
	rules := PrivateNetworks
	if a.AccessListID != nil {
		for _, l := range lists {
			if l.ID == *a.AccessListID && len(l.Rules) > 0 {
				rules = l.Rules
			}
		}
	}
	out := append([]AccessRule(nil), rules...)
	if out[len(out)-1].CIDR != "all" {
		out = append(out, AccessRule{Action: "deny", CIDR: "all"})
	}
	return out
}

// Allowed reports whether rules let ip through, the way nginx reads them:
// the first rule that matches decides, and no match means no. This machine
// itself (loopback) always may: nginx is told the same.
func Allowed(rules []AccessRule, ip net.IP) bool {
	if rules == nil || ip == nil || ip.IsLoopback() {
		return true
	}
	for _, r := range rules {
		match := r.CIDR == "all"
		if !match {
			cidr := r.CIDR
			if !strings.Contains(cidr, "/") {
				if strings.Contains(cidr, ":") {
					cidr += "/128"
				} else {
					cidr += "/32"
				}
			}
			if _, n, err := net.ParseCIDR(cidr); err == nil {
				match = n.Contains(ip)
			}
		}
		if match {
			return r.Action == "allow"
		}
	}
	return false
}
