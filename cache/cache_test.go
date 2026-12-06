package cache

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// Regression: New failed on a fresh install because the config dir didn't
// exist yet.
func TestNewCreatesMissingDirAndRoundTrips(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "does", "not", "exist")
	c, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer c.Close()

	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	ev := &nostr.Event{PubKey: pk, CreatedAt: nostr.Now(), Kind: 1, Tags: nostr.Tags{{"t", "x"}}, Content: "hi"}
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	if err := c.StoreEvent(ev, time.Hour); err != nil {
		t.Fatal(err)
	}
	got, err := c.GetEventsByPubKey("", 1, 10)
	if err != nil || len(got) != 1 || got[0].ID != ev.ID || got[0].Content != "hi" {
		t.Fatalf("GetEventsByPubKey = %+v, %v", got, err)
	}

	if err := c.StoreProfile(pk, "n", "a", "p", "n@x", 1, time.Hour); err != nil {
		t.Fatal(err)
	}
	if p, err := c.GetProfile(pk); err != nil || p == nil || p.Name != "n" {
		t.Fatalf("GetProfile = %+v, %v", p, err)
	}
}

// Regression: expires_at was bound as a time.Time (stored as TEXT), so the
// integer comparisons in queries and CleanupExpired never matched.
func TestExpiredEntriesAreHiddenAndCleaned(t *testing.T) {
	c, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	ev := &nostr.Event{PubKey: pk, CreatedAt: nostr.Now(), Kind: 1, Tags: nostr.Tags{}, Content: "short-lived"}
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	// Store with a real TTL, then force it into the past.
	if err := c.StoreEvent(ev, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := c.db.Exec(`UPDATE events SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Minute).Unix(), ev.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.GetEvent(ev.ID); got != nil {
		t.Fatal("expired event still returned")
	}
	if err := c.CleanupExpired(); err != nil {
		t.Fatal(err)
	}
	var events int64
	if err := c.db.QueryRow("SELECT COUNT(*) FROM events").Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 0 {
		t.Fatalf("events after cleanup = %d", events)
	}

	// A live entry is returned.
	if err := c.StoreEvent(ev, time.Hour); err != nil {
		t.Fatal(err)
	}
	if got, err := c.GetEvent(ev.ID); err != nil || got == nil {
		t.Fatalf("live event missing: %v", err)
	}
}

// Databases created before relay_stats was removed still carry the empty
// table; New drops it so the schema matches what the code actually uses.
func TestNewDropsLegacyRelayStatsTable(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "hoot_cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE relay_stats (
		relay TEXT PRIMARY KEY, success_count INTEGER, failure_count INTEGER, last_used INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "hoot_cache.db")); err != nil {
		t.Fatalf("fixture database missing: %v", err)
	}

	c, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer c.Close()

	var n int
	if err := c.db.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'relay_stats'`,
	).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("relay_stats still present after New")
	}

	// The real tables survive the migration.
	if err := c.StoreEvent(&nostr.Event{ID: "x", PubKey: "p", Sig: "s", Tags: nostr.Tags{}}, time.Hour); err != nil {
		t.Fatalf("StoreEvent after migration: %v", err)
	}
}
