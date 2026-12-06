package main_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"hoot/internal/testrelay"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

// cliHome is a throwaway config root for one simulated user, so tests can
// run the real binary as several identities against the same local relay.
type cliHome struct {
	t    *testing.T
	home string
	work string
}

func newCLIHome(t *testing.T, relays ...string) *cliHome {
	t.Helper()
	h := &cliHome{t: t, home: t.TempDir(), work: t.TempDir()}
	cfg := filepath.Join(h.home, "hoot")
	for _, d := range []string{cfg, filepath.Join(h.home, "Library", "Application Support", "hoot")} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "relays.txt"), []byte(strings.Join(relays, "\n")+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h *cliHome) env() []string {
	return append(os.Environ(),
		"HOME="+h.home, "XDG_CONFIG_HOME="+h.home, "APPDATA="+h.home,
		"HOOT_PASSWORD=e2e-pass")
}

func (h *cliHome) run(args ...string) (string, error) {
	h.t.Helper()
	cmd := exec.Command(binaryPath, args...)
	cmd.Dir = h.work
	cmd.Env = h.env()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (h *cliHome) mustRun(args ...string) string {
	h.t.Helper()
	out, err := h.run(args...)
	if err != nil {
		h.t.Fatalf("hoot %v: %v\n%s", args, err, out)
	}
	return out
}

// storeKey creates a profile for sk and returns its npub.
func (h *cliHome) storeKey(sk string) string {
	h.t.Helper()
	nsec, _ := nip19.EncodePrivateKey(sk)
	h.mustRun("-s", "-k", nsec)
	pk, _ := nostr.GetPublicKey(sk)
	npub, _ := nip19.EncodePublicKey(pk)
	return npub
}

// -r overrides the saved relay list for a post: the note must land on the
// override relay and not on the one in relays.txt.
func TestCLIRelayOverride(t *testing.T) {
	saved := testrelay.Start()
	override := testrelay.Start()
	defer saved.Close()
	defer override.Close()

	me := newCLIHome(t, saved.URL)
	me.storeKey(nostr.GeneratePrivateKey())

	out := me.mustRun("-m", "posted via -r", "-r", override.URL)
	if !strings.Contains(out, "Successfully published") {
		t.Fatalf("-m -r output:\n%s", out)
	}
	if evs := override.Events(); len(evs) != 1 || evs[0].Content != "posted via -r" {
		t.Fatalf("override relay events = %d", len(evs))
	}
	if evs := saved.Events(); len(evs) != 0 {
		t.Fatalf("saved relay should not have been used, got %d events", len(evs))
	}
}

// Alice sends a DM from the CLI; Bob reads it with `-dms` under his own
// config dir. This is the whole documented CLI DM round trip.
func TestCLIDMSendAndRead(t *testing.T) {
	relay := testrelay.Start()
	defer relay.Close()

	alice := newCLIHome(t, relay.URL)
	aliceSK := nostr.GeneratePrivateKey()
	alicePK, _ := nostr.GetPublicKey(aliceSK)
	alice.storeKey(aliceSK)

	bob := newCLIHome(t, relay.URL)
	bobSK := nostr.GeneratePrivateKey()
	bobNpub := bob.storeKey(bobSK)

	out := alice.mustRun("-dm", bobNpub, "-m", "top secret hello")
	if !strings.Contains(out, "DM sent.") {
		t.Fatalf("-dm output:\n%s", out)
	}

	// The gift wrap must not leak the message or the sender's pubkey.
	for _, ev := range relay.Events() {
		if ev.Kind == 1059 && strings.Contains(ev.Content, "top secret hello") {
			t.Fatal("gift wrap leaks the message content")
		}
		if ev.Kind == 1059 && ev.PubKey == alicePK {
			t.Fatal("gift wrap exposes Alice's pubkey as author")
		}
	}

	bobOut := bob.mustRun("-dms")
	if !strings.Contains(bobOut, "top secret hello") {
		t.Fatalf("bob -dms output:\n%s", bobOut)
	}

	aliceOut := alice.mustRun("-dms")
	if !strings.Contains(aliceOut, "[DM to ") || !strings.Contains(aliceOut, "top secret hello") {
		t.Fatalf("alice -dms output:\n%s", aliceOut)
	}
}

// `-replies <id>` lists both kind-1 replies and kind-7 reactions tagged with
// the note, resolving note1… ids to hex.
func TestCLIRepliesAndReactions(t *testing.T) {
	relay := testrelay.Start()
	defer relay.Close()

	me := newCLIHome(t, relay.URL)
	meSK := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(meSK)
	me.storeKey(meSK)

	note := &nostr.Event{PubKey: pk, CreatedAt: nostr.Now(), Kind: 1, Content: "original", Tags: nostr.Tags{}}
	if err := note.Sign(meSK); err != nil {
		t.Fatal(err)
	}
	relay.Add(note)

	friend := nostr.GeneratePrivateKey()
	friendPK, _ := nostr.GetPublicKey(friend)
	reply := &nostr.Event{
		PubKey: friendPK, CreatedAt: nostr.Now(), Kind: 1, Content: "a written reply",
		Tags: nostr.Tags{{"e", note.ID}, {"p", pk}},
	}
	if err := reply.Sign(friend); err != nil {
		t.Fatal(err)
	}
	relay.Add(reply)

	reaction := &nostr.Event{
		PubKey: friendPK, CreatedAt: nostr.Now(), Kind: 7, Content: "🤙",
		Tags: nostr.Tags{{"e", note.ID}, {"p", pk}},
	}
	if err := reaction.Sign(friend); err != nil {
		t.Fatal(err)
	}
	relay.Add(reaction)

	noteID, _ := nip19.EncodeNote(note.ID)
	out := me.mustRun("-replies", noteID)
	if !strings.Contains(out, "a written reply") {
		t.Fatalf("-replies missing the reply:\n%s", out)
	}
	if !strings.Contains(out, "[Reacted: 🤙]") {
		t.Fatalf("-replies missing the reaction:\n%s", out)
	}
}

// An invalid -replies id fails with a clear message instead of querying.
func TestCLIRepliesRejectsBadID(t *testing.T) {
	me := newCLIHome(t, "ws://127.0.0.1:1")
	me.storeKey(nostr.GeneratePrivateKey())

	out, err := me.run("-replies", "not-an-id")
	if err == nil {
		t.Fatalf("-replies accepted an invalid id:\n%s", out)
	}
	if !strings.Contains(out, "not an event ID") {
		t.Fatalf("error message = %s", out)
	}
}
