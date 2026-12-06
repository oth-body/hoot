package cache

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/nbd-wtf/go-nostr"
	_ "modernc.org/sqlite"
)

// Cache provides persistent storage for Nostr events and metadata
type Cache struct {
	db      *sql.DB
	dbPath  string
	cleanup context.CancelFunc
}

// Event represents a cached Nostr event with metadata
type Event struct {
	ID        string
	PubKey    string
	CreatedAt int64
	Kind      int
	Content   string
	Sig       string
	Tags      []byte
	CachedAt  time.Time
	ExpiresAt *time.Time
}

// Profile represents cached profile metadata
type Profile struct {
	PubKey    string
	Name      string
	About     string
	Picture   string
	NIP05     string
	UpdatedAt int64
	CachedAt  time.Time
	ExpiresAt *time.Time
}

// expiryUnix returns the expiry time as Unix seconds, or nil (no expiry)
// for ttl <= 0. The schema stores timestamps as INTEGER and every query
// compares expires_at against time.Now().Unix(); previously a *time.Time was
// bound here, which SQLite drivers store as TEXT — and TEXT always compares
// greater than INTEGER, so cached rows never expired and CleanupExpired
// never removed anything.
func expiryUnix(from time.Time, ttl time.Duration) *int64 {
	if ttl <= 0 {
		return nil
	}
	exp := from.Add(ttl).Unix()
	return &exp
}

// New creates a new Cache instance
func New(dataDir string) (*Cache, error) {
	// On a fresh install the config dir doesn't exist yet (main opens the
	// cache before anything else writes there), and SQLite can't create a
	// database file in a missing directory — so the first run silently
	// had no cache.
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create cache directory: %w", err)
	}
	dbPath := filepath.Join(dataDir, "hoot_cache.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open cache database: %w", err)
	}

	// Enable foreign keys and WAL mode for better concurrency
	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		return nil, fmt.Errorf("failed to enable foreign keys: %w", err)
	}
	if _, err := db.Exec("PRAGMA journal_mode = WAL"); err != nil {
		return nil, fmt.Errorf("failed to enable WAL mode: %w", err)
	}

	cache := &Cache{
		db:     db,
		dbPath: dbPath,
	}

	if err := cache.createTables(); err != nil {
		return nil, fmt.Errorf("failed to create cache tables: %w", err)
	}

	// Rows written by older versions stored expires_at as TEXT, which
	// never compares as expired. It's only a cache: drop them.
	for _, tbl := range []string{"events", "profiles"} {
		_, _ = db.Exec("DELETE FROM " + tbl + " WHERE typeof(expires_at) = 'text'")
	}

	// relay_stats was never written by any released version — its only writer
	// was UpdateRelayStats, which nothing ever called — so databases created
	// before it was removed carry an empty table nothing reads. Drop it.
	// Best-effort like the cleanup above: an orphan table is harmless, and a
	// cache must never be the reason startup fails.
	_, _ = db.Exec("DROP TABLE IF EXISTS relay_stats")

	return cache, nil
}

// Close closes the cache database
func (c *Cache) Close() error {
	if c.cleanup != nil {
		c.cleanup()
	}
	return c.db.Close()
}

// createTables creates the necessary database tables
func (c *Cache) createTables() error {
	schema := `
		CREATE TABLE IF NOT EXISTS events (
			id TEXT PRIMARY KEY,
			pubkey TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			kind INTEGER NOT NULL,
			content TEXT,
			sig TEXT NOT NULL,
			tags BLOB,
			cached_at INTEGER NOT NULL,
			expires_at INTEGER
		);

		CREATE INDEX IF NOT EXISTS idx_events_pubkey ON events(pubkey);
		CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);
		CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at);
		CREATE INDEX IF NOT EXISTS idx_events_expires_at ON events(expires_at);

		CREATE TABLE IF NOT EXISTS profiles (
			pubkey TEXT PRIMARY KEY,
			name TEXT,
			about TEXT,
			picture TEXT,
			nip05 TEXT,
			updated_at INTEGER NOT NULL,
			cached_at INTEGER NOT NULL,
			expires_at INTEGER
		);

		CREATE INDEX IF NOT EXISTS idx_profiles_expires_at ON profiles(expires_at);
	`

	_, err := c.db.Exec(schema)
	return err
}

// StoreEvent stores an event in the cache
func (c *Cache) StoreEvent(event *nostr.Event, ttl time.Duration) error {
	tags, err := json.Marshal(event.Tags)
	if err != nil {
		return fmt.Errorf("failed to marshal tags: %w", err)
	}

	cachedAt := time.Now()
	expiresAt := expiryUnix(cachedAt, ttl)

	_, err = c.db.Exec(`
		INSERT OR REPLACE INTO events 
		(id, pubkey, created_at, kind, content, sig, tags, cached_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.ID, event.PubKey, int64(event.CreatedAt), event.Kind,
		event.Content, event.Sig, tags, cachedAt.Unix(), expiresAt,
	)

	return err
}

// GetEvent retrieves an event from the cache
func (c *Cache) GetEvent(id string) (*nostr.Event, error) {
	row := c.db.QueryRow(`
		SELECT id, pubkey, created_at, kind, content, sig, tags
		FROM events
		WHERE id = ? AND (expires_at IS NULL OR expires_at > ?)`,
		id, time.Now().Unix())

	var event nostr.Event
	var tags []byte
	var createdAt int64
	err := row.Scan(&event.ID, &event.PubKey, &createdAt,
		&event.Kind, &event.Content, &event.Sig, &tags)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	event.CreatedAt = nostr.Timestamp(createdAt)

	if err := json.Unmarshal(tags, &event.Tags); err != nil {
		return nil, fmt.Errorf("failed to unmarshal tags: %w", err)
	}

	return &event, nil
}

// GetEventsByPubKey retrieves events for a specific public key
func (c *Cache) GetEventsByPubKey(pubkey string, kind int, limit int) ([]*nostr.Event, error) {
	query := `
		SELECT id, pubkey, created_at, kind, content, sig, tags
		FROM events
		WHERE (expires_at IS NULL OR expires_at > ?)`

	args := []interface{}{time.Now().Unix()}

	if pubkey != "" {
		query += " AND pubkey = ?"
		args = append(args, pubkey)
	}

	if kind >= 0 {
		query += " AND kind = ?"
		args = append(args, kind)
	}

	query += " ORDER BY created_at DESC"

	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}

	rows, err := c.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []*nostr.Event
	for rows.Next() {
		var event nostr.Event
		var tags []byte
		var createdAt int64
		err := rows.Scan(&event.ID, &event.PubKey, &createdAt,
			&event.Kind, &event.Content, &event.Sig, &tags)
		if err != nil {
			return nil, err
		}
		event.CreatedAt = nostr.Timestamp(createdAt)
		if err := json.Unmarshal(tags, &event.Tags); err != nil {
			return nil, fmt.Errorf("failed to unmarshal tags: %w", err)
		}
		events = append(events, &event)
	}

	return events, rows.Err()
}

// StoreProfile stores profile metadata in the cache
func (c *Cache) StoreProfile(pubkey string, name, about, picture, nip05 string, updatedAt int64, ttl time.Duration) error {
	cachedAt := time.Now()
	expiresAt := expiryUnix(cachedAt, ttl)

	_, err := c.db.Exec(`
		INSERT OR REPLACE INTO profiles
		(pubkey, name, about, picture, nip05, updated_at, cached_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		pubkey, name, about, picture, nip05, updatedAt, cachedAt.Unix(), expiresAt,
	)

	return err
}

// GetProfile retrieves a profile from the cache
func (c *Cache) GetProfile(pubkey string) (*Profile, error) {
	row := c.db.QueryRow(`
		SELECT pubkey, name, about, picture, nip05, updated_at, cached_at, expires_at
		FROM profiles
		WHERE pubkey = ? AND (expires_at IS NULL OR expires_at > ?)`,
		pubkey, time.Now().Unix())

	var p Profile
	var cachedAt int64
	var expiresAt sql.NullInt64
	err := row.Scan(&p.PubKey, &p.Name, &p.About, &p.Picture, &p.NIP05,
		&p.UpdatedAt, &cachedAt, &expiresAt)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	p.CachedAt = time.Unix(cachedAt, 0)
	if expiresAt.Valid {
		expTime := time.Unix(expiresAt.Int64, 0)
		p.ExpiresAt = &expTime
	}

	return &p, nil
}

// CleanupExpired removes expired entries from the cache
func (c *Cache) CleanupExpired() error {
	now := time.Now().Unix()

	_, err := c.db.Exec("DELETE FROM events WHERE expires_at IS NOT NULL AND expires_at <= ?", now)
	if err != nil {
		return fmt.Errorf("failed to cleanup expired events: %w", err)
	}

	_, err = c.db.Exec("DELETE FROM profiles WHERE expires_at IS NOT NULL AND expires_at <= ?", now)
	if err != nil {
		return fmt.Errorf("failed to cleanup expired profiles: %w", err)
	}

	return nil
}

// StartCleanup starts the periodic cleanup of expired cache entries
func (c *Cache) StartCleanup(interval time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	c.cleanup = cancel

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				if err := c.CleanupExpired(); err != nil {
					// Log error but don't stop the cleanup routine
					fmt.Printf("Cache cleanup error: %v\n", err)
				}
			case <-ctx.Done():
				return
			}
		}
	}()
}
