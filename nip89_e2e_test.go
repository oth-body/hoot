package main

import (
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

// NIP-89 handler registration publishes a kind 31990 whose shape matches the
// spec: a "d" tag, one "k" tag per supported kind, and one [platform, url]
// tag per platform. (Previously platform URLs used a "p" tag, which the spec
// reserves for pubkeys, so no client could find the handler's URL.)
func TestE2ENIP89HandlerRegistrationShape(t *testing.T) {
	r := startRelay(t)
	isolate(t, r.URL)
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)

	err := registerAsHandler(sk, pk, []int{1, 30023}, map[string]string{
		"web": "https://hoot.example/e/<bech32>",
		"ios": "hoot://e/<bech32>",
	})
	if err != nil {
		t.Fatal(err)
	}

	var ev *nostr.Event
	for _, e := range r.Events() {
		if e.Kind == 31990 {
			ev = e
		}
	}
	if ev == nil {
		t.Fatal("no kind 31990 published")
	}
	if ok, msg := ev.CheckSignature(); !ok {
		t.Fatalf("bad signature: %s", msg)
	}

	if d := ev.Tags.GetFirst([]string{"d"}); d == nil || (*d)[1] == "" {
		t.Fatalf("missing d tag: %v", ev.Tags)
	}

	var ks []string
	for _, tag := range ev.Tags {
		if tag[0] == "k" {
			ks = append(ks, tag[1])
		}
		if tag[0] == "p" {
			t.Errorf(`platform URL must not use a "p" tag: %v`, tag)
		}
	}
	if strings.Join(ks, ",") != "1,30023" {
		t.Fatalf("k tags = %v", ks)
	}

	web := ev.Tags.GetFirst([]string{"web"})
	if web == nil || (*web)[1] != "https://hoot.example/e/<bech32>" {
		t.Fatalf("web tag = %v", web)
	}
	ios := ev.Tags.GetFirst([]string{"ios"})
	if ios == nil || (*ios)[1] != "hoot://e/<bech32>" {
		t.Fatalf("ios tag = %v", ios)
	}
}

// A NIP-89 recommendation is kind 31989 with a "d" tag naming the supported
// kind and an "a" tag of the form 31990:<handler-pubkey>:<d-identifier>
// (plus optional relay hint and platform). It used to be published as
// kind 1985 with a malformed "a" tag, so no client ever saw it.
func TestE2ENIP89RecommendationShape(t *testing.T) {
	r := startRelay(t)
	isolate(t, r.URL)
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	handlerPK, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())

	err := recommendApp(sk, pk, handlerPK, "hoot-app", 30023, "wss://relay.example", "web")
	if err != nil {
		t.Fatal(err)
	}

	var ev *nostr.Event
	for _, e := range r.Events() {
		if e.Kind == 31989 {
			ev = e
		}
		if e.Kind == 1985 {
			t.Fatalf("published legacy kind 1985 instead of 31989: %v", e.Tags)
		}
	}
	if ev == nil {
		t.Fatal("no kind 31989 published")
	}

	if d := ev.Tags.GetFirst([]string{"d"}); d == nil || (*d)[1] != "30023" {
		t.Fatalf("d tag = %v, want 30023", ev.Tags.GetFirst([]string{"d"}))
	}
	a := ev.Tags.GetFirst([]string{"a"})
	if a == nil {
		t.Fatalf("missing a tag: %v", ev.Tags)
	}
	wantAddr := "31990:" + handlerPK + ":hoot-app"
	if (*a)[1] != wantAddr {
		t.Fatalf("a tag address = %q, want %q", (*a)[1], wantAddr)
	}
	if len(*a) < 3 || (*a)[2] != "wss://relay.example" {
		t.Fatalf("a tag missing relay hint: %v", *a)
	}
	if len(*a) < 4 || (*a)[3] != "web" {
		t.Fatalf("a tag missing platform: %v", *a)
	}
}

// findHandlers discovers a registered handler by its "k" tag and parses the
// platform URLs out of [platform, url] tags.
func TestE2ENIP89FindHandlers(t *testing.T) {
	r := startRelay(t)
	isolate(t, r.URL)
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)

	if err := registerAsHandler(sk, pk, []int{30023}, map[string]string{
		"web": "https://hoot.example/e/<bech32>",
	}); err != nil {
		t.Fatal(err)
	}

	handlers, err := findHandlers(30023)
	if err != nil {
		t.Fatal(err)
	}
	if len(handlers) != 1 {
		t.Fatalf("got %d handlers, want 1", len(handlers))
	}
	h := handlers[0]
	if h.PubKey != pk {
		t.Fatalf("handler pubkey = %s, want %s", h.PubKey, pk)
	}
	if len(h.SupportedKinds) != 1 || h.SupportedKinds[0] != 30023 {
		t.Fatalf("supported kinds = %v", h.SupportedKinds)
	}
	if h.Platforms["web"] != "https://hoot.example/e/<bech32>" {
		t.Fatalf("platforms = %v", h.Platforms)
	}

	if got, _ := findHandlers(1); len(got) != 0 {
		t.Fatalf("findHandlers(1) returned %d, want 0", len(got))
	}
}

// The `-dm <npub> -m text` CLI path sends a gift-wrapped NIP-17 message.
// This exercises the full flag-to-relay path (parse npub, sign, publish).
func TestE2ECLIDMFlag(t *testing.T) {
	inbox := startRelay(t)
	isolate(t, inbox.URL)
	alice := nostr.GeneratePrivateKey()
	alicePK, _ := nostr.GetPublicKey(alice)
	nsec, _ := nip19.EncodePrivateKey(alice)
	if _, err := AddProfile("alice", nsec, "pw"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOOT_PASSWORD", "pw")

	bob := nostr.GeneratePrivateKey()
	bobPK, _ := nostr.GetPublicKey(bob)
	bobNpub, _ := nip19.EncodePublicKey(bobPK)
	inbox.Add(dmRelayList(t, bob, inbox.URL))

	out := runMainCapture(t, "-dm", bobNpub, "-m", "hello via cli")
	if !strings.Contains(out, "DM sent.") {
		t.Fatalf("-dm output:\n%s", out)
	}

	var wraps []*nostr.Event
	for _, ev := range inbox.Events() {
		if ev.Kind == 1059 && ev.PubKey != alicePK {
			wraps = append(wraps, ev)
		}
	}
	if len(wraps) == 0 {
		t.Fatalf("no gift wrap delivered to Bob's inbox; events=%d", len(inbox.Events()))
	}
}
