package main

import (
	"context"
	"fmt"
	"hoot/internal/relay"
	"strconv"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// registerAsHandler registers the app as a handler for specific kinds.
// Publishes a NIP-89 kind 31990 "handler information" event.
//
// Spec shape (https://github.com/nostr-protocol/nips/blob/master/89.md):
//
//	["d", <random-id>]
//	["k", <supported-kind>]          // one per kind
//	[<platform>, <url>]              // e.g. ["web", "https://…/e/<bech32>"]
func registerAsHandler(privateKey, publicKey string, kinds []int, platforms map[string]string) error {
	event := nostr.Event{
		PubKey:    publicKey,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Kind:      31990,
		Tags:      nostr.Tags{{"d", "hoot"}},
		Content:   "",
	}

	// Add tags for supported kinds and platforms. Platform URLs are
	// [platform, url] tags; the platform name is the tag name, not "p".
	for _, kind := range kinds {
		event.Tags = append(event.Tags, nostr.Tag{"k", fmt.Sprintf("%d", kind)})
	}
	for platform, url := range platforms {
		event.Tags = append(event.Tags, nostr.Tag{platform, url})
	}

	// Sign the event
	if err := event.Sign(privateKey); err != nil {
		return fmt.Errorf("failed to sign handler registration event: %w", err)
	}

	return publishAndReport(getRelayList(), event, "handler registration")
}

// recommendApp publishes a NIP-89 kind 31989 recommendation for an app that
// handles `kind`.
//
// Spec shape:
//
//	["d", <supported-kind>]
//	["a", "31990:<app-pubkey>:<d-identifier>", <relay-hint>, <platform>]
func recommendApp(privateKey, publicKey, handlerPubKey, handlerDIdentifier string, kind int, relayHint, platform string) error {
	aTag := nostr.Tag{"a", fmt.Sprintf("31990:%s:%s", handlerPubKey, handlerDIdentifier)}
	if relayHint != "" {
		aTag = append(aTag, relayHint)
	}
	if platform != "" {
		// A relay hint occupies the second slot when present, so pad it.
		if relayHint == "" {
			aTag = append(aTag, "")
		}
		aTag = append(aTag, platform)
	}

	event := nostr.Event{
		PubKey:    publicKey,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Kind:      31989,
		Tags: nostr.Tags{
			{"d", fmt.Sprintf("%d", kind)},
			aTag,
		},
		Content: "",
	}

	// Sign the event
	if err := event.Sign(privateKey); err != nil {
		return fmt.Errorf("failed to sign app recommendation event: %w", err)
	}

	return publishAndReport(getRelayList(), event, "app recommendation")
}

// findHandlers queries relays for NIP-89 handlers of a specific kind.
func findHandlers(kind int) ([]struct {
	PubKey         string
	SupportedKinds []int
	Platforms      map[string]string
}, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	events, _ := relay.QueryAll(ctx, getRelayList(), nostr.Filter{
		Kinds: []int{31990},
		Tags:  nostr.TagMap{"k": []string{fmt.Sprintf("%d", kind)}},
	})

	var handlers []struct {
		PubKey         string
		SupportedKinds []int
		Platforms      map[string]string
	}
	for _, ev := range events {
		handler := struct {
			PubKey         string
			SupportedKinds []int
			Platforms      map[string]string
		}{
			PubKey:    ev.PubKey,
			Platforms: make(map[string]string),
		}
		for _, tag := range ev.Tags {
			if len(tag) < 2 {
				continue
			}
			switch tag[0] {
			case "k":
				if k, err := strconv.Atoi(tag[1]); err == nil {
					handler.SupportedKinds = append(handler.SupportedKinds, k)
				}
			case "d", "latest", "next", "alt", "client", "p", "e", "a", "t":
				// Metadata / addressing tags, not platform handlers.
			default:
				// Any other named tag is a platform handler: [platform, url].
				// Require the value to look like a URL so stray tags are skipped.
				v := tag[1]
				if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") ||
					strings.HasPrefix(v, "ws://") || strings.HasPrefix(v, "wss://") ||
					strings.HasPrefix(v, "/") || strings.Contains(v, "://") {
					handler.Platforms[tag[0]] = v
				}
			}
		}
		handlers = append(handlers, handler)
	}
	return handlers, nil
}
