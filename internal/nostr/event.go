package nostr

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// NIP-01 event model, wire-compatible with nostr-tools finalizeEvent /
// verifyEvent (packages/core/src/nip35.ts, relay.ts).

// Event is a Nostr event as it travels on the wire (NIP-01).
type Event struct {
	ID        string     `json:"id"`
	Pubkey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
	Sig       string     `json:"sig"`
}

var hex64StringRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// serializeEventTemplate produces the exact bytes hashed for the event id:
// the JSON array [0, pubkey, created_at, kind, tags, content], compact and
// without HTML escaping (matching JSON.stringify in nostr-tools).
func serializeEventTemplate(pubkey string, createdAt int64, kind int, tags [][]string, content string) ([]byte, error) {
	v := []any{0, pubkey, createdAt, kind, tags, content}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// EventID computes the NIP-01 event id (sha256 of the serialized template).
func EventID(pubkey string, createdAt int64, kind int, tags [][]string, content string) (string, error) {
	serialized, err := serializeEventTemplate(pubkey, createdAt, kind, tags, content)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(serialized)
	return hex.EncodeToString(sum[:]), nil
}

// EventTemplate is an unsigned event awaiting signing.
type EventTemplate struct {
	Kind      int
	CreatedAt int64
	Tags      [][]string
	Content   string
}

// SignEvent signs a template with the given 32-byte secret key (BIP-340
// Schnorr), returning the full event with id and sig populated (lowercase hex).
func SignEvent(template EventTemplate, pubkey string, secretKey []byte) (*Event, error) {
	if !hex64StringRe.MatchString(pubkey) {
		return nil, errors.New("signEvent: pubkey must be 64-char lowercase hex")
	}
	id, err := EventID(pubkey, template.CreatedAt, template.Kind, template.Tags, template.Content)
	if err != nil {
		return nil, err
	}
	idBytes, _ := hex.DecodeString(id)
	sig, err := Sign(secretKey, idBytes)
	if err != nil {
		return nil, err
	}
	tags := template.Tags
	if tags == nil {
		tags = [][]string{}
	}
	return &Event{
		ID:        id,
		Pubkey:    pubkey,
		CreatedAt: template.CreatedAt,
		Kind:      template.Kind,
		Tags:      tags,
		Content:   template.Content,
		Sig:       hex.EncodeToString(sig),
	}, nil
}

// VerifyEvent performs the NIP-01 checks nostr-tools verifyEvent applies:
// field sanity, id equals sha256 of the serialized event, and the Schnorr
// signature over that id verifies under the claimed public key.
func VerifyEvent(ev *Event) bool {
	if ev == nil {
		return false
	}
	if !hex64StringRe.MatchString(ev.ID) || !hex64StringRe.MatchString(ev.Pubkey) {
		return false
	}
	if len(ev.Sig) != 128 {
		return false
	}
	if ev.Kind < 0 {
		return false
	}
	for _, t := range ev.Tags {
		if len(t) == 0 {
			return false
		}
	}
	serialized, err := serializeEventTemplate(ev.Pubkey, ev.CreatedAt, ev.Kind, ev.Tags, ev.Content)
	if err != nil {
		return false
	}
	idBytes, _ := hex.DecodeString(ev.ID)
	sum := sha256.Sum256(serialized)
	if !bytes.Equal(sum[:], idBytes) {
		return false
	}
	pubkey, _ := hex.DecodeString(ev.Pubkey)
	sig, _ := hex.DecodeString(ev.Sig)
	idHash := sha256.Sum256(serialized)
	return Verify(pubkey, idHash[:], sig)
}

// MarshalJSONEvent renders an event for the wire as compact JSON.
func MarshalJSONEvent(ev *Event) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ev); err != nil {
		return nil, fmt.Errorf("nostr: marshal event: %w", err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}