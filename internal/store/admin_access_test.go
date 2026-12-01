package store

import (
	"context"
	"net"
	"testing"
)

func TestAdminAccessDefault(t *testing.T) {
	s := open(t)
	ctx := context.Background()

	// Nothing published: nothing to restrict.
	if err := s.EnsureAdminAccess(ctx); err != nil {
		t.Fatal(err)
	}
	if lists, _ := s.ListAccessLists(ctx); len(lists) != 0 {
		t.Fatalf("no admin interface, but %d access lists appeared", len(lists))
	}

	// An interface nobody decided about (an upgrade) gets the private list.
	if err := s.SetAdminSite(ctx, AdminSite{FQDN: "ngmym.test", Port: 8443}); err != nil {
		t.Fatal(err)
	}
	for range 2 { // twice: no second list
		if err := s.EnsureAdminAccess(ctx); err != nil {
			t.Fatal(err)
		}
	}
	lists, _ := s.ListAccessLists(ctx)
	if len(lists) != 1 || lists[0].Name != PrivateNetworksName || len(lists[0].Rules) != len(PrivateNetworks) {
		t.Fatalf("lists = %+v", lists)
	}
	a, _ := s.AdminSite(ctx)
	if a.AccessListID == nil || *a.AccessListID != lists[0].ID || a.AccessListName != PrivateNetworksName || a.Open {
		t.Fatalf("admin site = %+v", a)
	}

	rules := AdminRules(a, lists)
	for addr, want := range map[string]bool{
		"10.1.2.3": true, "172.16.0.1": true, "172.31.255.254": true, "192.168.1.10": true,
		"127.0.0.1": true, "::1": true, "fd12::1": true,
		"172.32.0.1": false, "8.8.8.8": false, "192.169.0.1": false, "100.64.0.1": false, "2001:db8::1": false,
	} {
		if got := Allowed(rules, net.ParseIP(addr)); got != want {
			t.Errorf("Allowed(%s) = %v, want %v", addr, got, want)
		}
	}
	if last := rules[len(rules)-1]; last.Action != "deny" || last.CIDR != "all" {
		t.Errorf("rules do not end in deny all: %+v", rules)
	}

	// Opened on purpose: left alone.
	a.Open, a.AccessListID, a.AccessListName = true, nil, ""
	s.SetAdminSite(ctx, a)
	s.EnsureAdminAccess(ctx)
	if a, _ = s.AdminSite(ctx); !a.Open || a.AccessListID != nil {
		t.Fatalf("an open interface was restricted again: %+v", a)
	}
	if AdminRules(a, lists) != nil || !Allowed(nil, net.ParseIP("8.8.8.8")) {
		t.Error("open should mean no rules")
	}

	// A list that is gone, or has no address rules, never means "public".
	gone := int64(999)
	for _, r := range AdminRules(AdminSite{AccessListID: &gone}, lists)[:len(PrivateNetworks)] {
		if r.Action != "allow" {
			t.Errorf("fallback rule %+v", r)
		}
	}
	if Allowed(AdminRules(AdminSite{AccessListID: &gone}, lists), net.ParseIP("8.8.8.8")) {
		t.Error("a missing list opened the interface")
	}
	// First match decides, as in nginx.
	custom := []AccessRule{{Action: "deny", CIDR: "10.0.0.5"}, {Action: "allow", CIDR: "10.0.0.0/8"}}
	if Allowed(custom, net.ParseIP("10.0.0.5")) || !Allowed(custom, net.ParseIP("10.0.0.6")) {
		t.Error("first matching rule should decide")
	}
}

// After the access lists are replaced by a cluster's, the choice follows
// the list by name and never lands on a list nobody chose.
func TestAdminAccessReconcile(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*Store, AccessList) {
		s := open(t)
		s.SetAdminSite(ctx, AdminSite{FQDN: "ngmym.test", Port: 8443})
		office, err := s.SaveAccessList(ctx, AccessList{Name: "Office", Rules: []AccessRule{{Action: "allow", CIDR: "203.0.113.0/24"}}})
		if err != nil {
			t.Fatal(err)
		}
		a, _ := s.AdminSite(ctx)
		a.AccessListID, a.AccessListName = &office.ID, office.Name
		s.SetAdminSite(ctx, a)
		return s, office
	}
	replace := func(t *testing.T, s *Store, old AccessList, with ...AccessList) map[string]int64 {
		if err := s.DeleteAccessList(ctx, old.ID); err != nil {
			t.Fatal(err)
		}
		ids := map[string]int64{}
		for _, l := range with {
			out, err := s.SaveAccessList(ctx, l)
			if err != nil {
				t.Fatal(err)
			}
			ids[out.Name] = out.ID
		}
		return ids
	}
	wide := []AccessRule{{Action: "allow", CIDR: "0.0.0.0/0"}}

	t.Run("same name, other id", func(t *testing.T) {
		s, office := setup(t)
		ids := replace(t, s, office, AccessList{Name: "Everyone", Rules: wide}, AccessList{Name: "Office", Rules: office.Rules})
		if err := s.ReconcileAdminAccess(ctx, office, true); err != nil {
			t.Fatal(err)
		}
		if a, _ := s.AdminSite(ctx); a.AccessListID == nil || *a.AccessListID != ids["Office"] {
			t.Fatalf("admin site = %+v, want list %d", a, ids["Office"])
		}
	})
	t.Run("renamed", func(t *testing.T) {
		s, office := setup(t)
		office.Name = "HQ"
		if _, err := s.SaveAccessList(ctx, office); err != nil {
			t.Fatal(err)
		}
		office.Name = "Office"
		s.ReconcileAdminAccess(ctx, office, true)
		if a, _ := s.AdminSite(ctx); a.AccessListID == nil || *a.AccessListID != office.ID || a.AccessListName != "HQ" {
			t.Fatalf("admin site = %+v", a)
		}
	})
	t.Run("gone", func(t *testing.T) {
		s, office := setup(t)
		replace(t, s, office, AccessList{Name: "Everyone", Rules: wide})
		s.ReconcileAdminAccess(ctx, office, true)
		a, _ := s.AdminSite(ctx)
		if a.AccessListID != nil || a.Open {
			t.Fatalf("admin site = %+v, want the built-in private networks", a)
		}
		lists, _ := s.ListAccessLists(ctx)
		if Allowed(AdminRules(a, lists), net.ParseIP("8.8.8.8")) {
			t.Error("the interface followed a list nobody chose")
		}
	})
}
