package honeycreds

import (
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

type sliceSink struct {
	events []telemetry.Event
}

func (s *sliceSink) Emit(ev telemetry.Event) {
	s.events = append(s.events, ev)
}

func TestCampaignIDAndIssueDeterminism(t *testing.T) {
	seeder := core.NewSeeder([]byte("current-secret-key"), nil)
	sink := &sliceSink{}
	mgr := New(seeder, sink, nil)

	cid := CampaignID(seeder, "ja4:h2:hdr")
	if len(cid) != 16 {
		t.Fatalf("expected 16 hex chars for CampaignID, got %q (len=%d)", cid, len(cid))
	}
	if cid != CampaignID(seeder, "ja4:h2:hdr") {
		t.Fatal("CampaignID must be deterministic")
	}

	c1 := mgr.Issue("ja4:h2:hdr", "hashA", "http")
	c2 := mgr.Issue("ja4:h2:hdr", "hashA", "http")
	if c1.ID != c2.ID || c1.Username != c2.Username || c1.Password != c2.Password || c1.CampaignID != c2.CampaignID {
		t.Fatalf("Issue must be deterministic: %+v vs %+v", c1, c2)
	}
	if len(c1.ID) != 16 {
		t.Fatalf("expected 16-char cred ID, got %q", c1.ID)
	}
	if !strings.HasPrefix(c1.Username, "svc_") {
		t.Fatalf("expected username starting with svc_, got %q", c1.Username)
	}
	if c1.TTL != DefaultTTL {
		t.Fatalf("expected TTL=%v, got %v", DefaultTTL, c1.TTL)
	}

	var hasUpper, hasLower, hasDigit, hasSpecial bool
	for _, r := range c1.Password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSpecial = true
		}
	}
	if !hasUpper || !hasLower || !hasDigit || !hasSpecial {
		t.Fatalf("password %q missing required char classes", c1.Password)
	}

	if len(sink.events) != 2 || sink.events[0].Type != "cred_issued" {
		t.Fatalf("expected cred_issued events, got %+v", sink.events)
	}
}

func TestVerifyCurrentAndPreviousSecrets(t *testing.T) {
	oldSeeder := core.NewSeeder([]byte("old-secret"), nil)
	oldMgr := New(oldSeeder, nil, nil)
	oldCred := oldMgr.Issue("fp-old", "ip1", "http")

	rotatedSeeder := core.NewSeeder([]byte("new-secret"), []byte("old-secret"))
	rotatedMgr := New(rotatedSeeder, nil, nil)

	// New cred issued with current secret.
	newCred := rotatedMgr.Issue("fp-new", "ip2", "mcp")
	gotNew, ok := rotatedMgr.Verify(newCred.Username, newCred.Password)
	if !ok || gotNew.ID != newCred.ID || gotNew.CampaignID != newCred.CampaignID {
		t.Fatalf("Verify(newCred) failed: ok=%v got=%+v", ok, gotNew)
	}

	// Old cred verified statelessly via previous secret (minimal record when not in cache/store).
	gotOld, ok := rotatedMgr.Verify(oldCred.Username, oldCred.Password)
	if !ok || gotOld.Username != oldCred.Username || gotOld.Password != oldCred.Password {
		t.Fatalf("Verify(oldCred via previous secret) failed: ok=%v got=%+v", ok, gotOld)
	}

	// Wrong password must fail.
	if _, ok := rotatedMgr.Verify(newCred.Username, "wrong-password"); ok {
		t.Fatal("expected Verify to reject wrong password")
	}
}

func TestLookupByPasswordAndRedeemLinkCampaign(t *testing.T) {
	store, err := telemetry.OpenStore(filepath.Join(t.TempDir(), "hc.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	seeder := core.NewSeeder([]byte("secret-xyz"), nil)
	sink := &sliceSink{}
	issuer := New(seeder, sink, store)
	cred := issuer.Issue("fp-cross", "ip-hash-1", "http")

	// Fresh manager with empty cache must resolve from store.
	reader := New(seeder, sink, store)
	found, ok := reader.LookupByPassword(cred.Password)
	if !ok || found.ID != cred.ID || found.CampaignID != cred.CampaignID {
		t.Fatalf("LookupByPassword via store failed: ok=%v found=%+v", ok, found)
	}

	// Redeem from same IP (ip_hop=false) and from different IP (ip_hop=true).
	reader.Redeem(found, "ssh", "ip-hash-1", "sess-same")
	reader.Redeem(found, "redis", "ip-hash-2", "sess-hop")

	var sawSame, sawHop bool
	for _, ev := range sink.events {
		if ev.Type != "cred_redeemed" {
			continue
		}
		if ev.CampaignID != cred.CampaignID {
			t.Fatalf("unexpected campaign_id on cred_redeemed: %s", ev.CampaignID)
		}
		ipHop, _ := ev.Fields["ip_hop"].(bool)
		switch ev.SessionID {
		case "sess-same":
			if ipHop {
				t.Fatal("expected ip_hop=false for matching IP hash")
			}
			sawSame = true
		case "sess-hop":
			if !ipHop {
				t.Fatal("expected ip_hop=true for changed IP hash")
			}
			sawHop = true
		}
	}
	if !sawSame || !sawHop {
		t.Fatalf("expected both redeem events, sawSame=%v sawHop=%v", sawSame, sawHop)
	}

	camps, err := store.ListCampaigns(10)
	if err != nil {
		t.Fatalf("ListCampaigns: %v", err)
	}
	if len(camps) != 1 {
		t.Fatalf("expected 1 campaign, got %d", len(camps))
	}
	if camps[0].KillChainDepth < 2 {
		t.Fatalf("expected kill_chain_depth >= 2, got %d (%v)", camps[0].KillChainDepth, camps[0].ProtocolsTouched)
	}
}
