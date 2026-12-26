package cmd

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
)

func init() {
	cli.Hooks["claim"] = runClaim
}

const (
	claimDefaultKeyName = "publisher.key"
	claimHfHost         = "huggingface.co"
	claimNfHost         = "nostrface.co"
)

var validClaimOrgRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
var validClaimSpaceRe = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

type claimOutput struct {
	OK            bool     `json:"ok"`
	Org           string   `json:"org"`
	Space         string   `json:"space,omitempty"`
	LabID         string   `json:"labId"`
	PubkeyHex     string   `json:"pubkeyHex"`
	KeyPath       string   `json:"keyPath"`
	Created       bool     `json:"created"`
	ReadmeBadge   string   `json:"readmeBadge"`
	ReadmeComment string   `json:"readmeComment"`
	VerifyURL     string   `json:"verifyUrl"`
	Verified      *bool    `json:"verified,omitempty"`
	NextSteps     []string `json:"nextSteps"`
}

func resolvePublisherKeyPath(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit), nil
	}
	if cfgDir := strings.TrimSpace(os.Getenv("NF_CONFIG_DIR")); cfgDir != "" {
		return filepath.Join(cfgDir, claimDefaultKeyName), nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "nostrface", claimDefaultKeyName), nil
	}
	home := userHomeDir()
	if home == "" {
		return "", errors.New("claim: could not determine home directory; pass --key-file <path>")
	}
	return filepath.Join(home, ".config", "nostrface", claimDefaultKeyName), nil
}

func loadOrCreatePublisherKey(keyPath string) (sk []byte, created bool, err error) {
	if raw, readErr := os.ReadFile(keyPath); readErr == nil {
		trimmed := strings.TrimSpace(string(raw))
		if trimmed == "" {
			return nil, false, fmt.Errorf("claim: publisher key file %s is empty", keyPath)
		}
		decoded, decErr := nostr.DecodeSecretKey(trimmed)
		if decErr != nil {
			return nil, false, fmt.Errorf("claim: invalid publisher key in %s: %w", keyPath, decErr)
		}
		return decoded, false, nil
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return nil, false, fmt.Errorf("claim: read publisher key %s: %w", keyPath, readErr)
	}

	sk = make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, sk); err != nil {
		return nil, false, fmt.Errorf("claim: generate publisher key: %w", err)
	}
	encoded, err := nostr.EncodeSecretKey(sk)
	if err != nil {
		return nil, false, fmt.Errorf("claim: encode publisher key: %w", err)
	}
	dir := filepath.Dir(keyPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, fmt.Errorf("claim: create config directory %s: %w", dir, err)
	}
	if err := os.WriteFile(keyPath, []byte(encoded+"\n"), 0o600); err != nil {
		return nil, false, fmt.Errorf("claim: write publisher key %s: %w", keyPath, err)
	}
	return sk, true, nil
}

func buildClaimSnippets(org, space, labID string) (badge, comment, verifyURL string) {
	if space != "" {
		verifyURL = "https://" + claimHfHost + "/spaces/" + space + "/raw/main/README.md"
		badge = fmt.Sprintf(
			"[![Verified on NostrFace](https://%s/badge/spaces/%s.svg?npub=%s)](https://%s/spaces)",
			claimNfHost, space, labID, claimNfHost,
		)
	} else {
		verifyURL = "https://" + claimHfHost + "/" + org + "/README/raw/main/README.md"
		badge = fmt.Sprintf(
			"[![Verified on NostrFace](https://%s/badge/org/%s.svg?npub=%s)](https://%s/search?org=%s)",
			claimNfHost, org, labID, claimNfHost, org,
		)
	}
	comment = fmt.Sprintf("<!-- nostrface: %s -->", labID)
	return badge, comment, verifyURL
}

func checkUpstreamClaimReadme(verifyURL, labID string, client *http.Client) (bool, error) {
	if client == nil {
		client = &http.Client{Timeout: 12 * time.Second}
	}
	req, err := http.NewRequest(http.MethodGet, verifyURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", cli.UserAgent())
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("HTTP %d from %s", resp.StatusCode, verifyURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return false, err
	}
	return strings.Contains(strings.ToLower(string(body)), strings.ToLower(labID)), nil
}

func runClaim(args *cli.ParsedArgs) (int, error) {
	return runClaimWithIO(args, os.Stdout, os.Stderr, nil)
}

func runClaimWithIO(args *cli.ParsedArgs, stdout, stderr io.Writer, client *http.Client) (int, error) {
	if len(args.Positional) == 0 || strings.TrimSpace(args.Positional[0]) == "" {
		return 0, errors.New("claim: usage: nf claim <org> [--space <org/space>] [--key-file <path>] [--verify]")
	}
	rawTarget := strings.Trim(strings.TrimSpace(args.Positional[0]), "/")
	org := rawTarget
	space := strings.Trim(strings.TrimSpace(cli.Flag(args, "space")), "/")
	if strings.Contains(rawTarget, "/") && space == "" {
		space = rawTarget
		org = strings.SplitN(rawTarget, "/", 2)[0]
	}
	if !validClaimOrgRe.MatchString(org) {
		return 0, fmt.Errorf("claim: invalid organization name %q", org)
	}
	if space != "" && !validClaimSpaceRe.MatchString(space) {
		return 0, fmt.Errorf("claim: invalid --space %q (expected <org>/<space>)", space)
	}

	keyPath, err := resolvePublisherKeyPath(cli.Flag(args, "key-file"))
	if err != nil {
		return 0, err
	}
	sk, created, err := loadOrCreatePublisherKey(keyPath)
	if err != nil {
		return 0, err
	}
	pk, err := nostr.PublicKey(sk)
	if err != nil {
		return 0, fmt.Errorf("claim: derive Lab ID: %w", err)
	}
	labID, err := nostr.EncodePublicKey(pk)
	if err != nil {
		return 0, fmt.Errorf("claim: encode Lab ID: %w", err)
	}
	pubkeyHex := fmt.Sprintf("%x", pk)

	badge, comment, verifyURL := buildClaimSnippets(org, space, labID)

	var verifiedPtr *bool
	if cli.HasFlag(args, "verify") {
		ok, err := checkUpstreamClaimReadme(verifyURL, labID, client)
		if err != nil {
			return 0, fmt.Errorf("claim: verify failed: %w", err)
		}
		verifiedPtr = &ok
	}

	out := claimOutput{
		OK:            true,
		Org:           org,
		Space:         space,
		LabID:         labID,
		PubkeyHex:     pubkeyHex,
		KeyPath:       keyPath,
		Created:       created,
		ReadmeBadge:   badge,
		ReadmeComment: comment,
		VerifyURL:     verifyURL,
		Verified:      verifiedPtr,
		NextSteps: []string{
			"Paste the readmeBadge (or readmeComment) line into your Hugging Face README.md.",
			fmt.Sprintf("Run `nf claim %s --verify` to confirm NostrFace sees your Lab ID.", org),
		},
	}

	if stderr != nil {
		status := "Loaded existing Publisher Key"
		if created {
			status = "Generated new Publisher Key"
		}
		fmt.Fprintf(stderr, "%s: %s\n", status, keyPath)
		fmt.Fprintf(stderr, "Lab ID: %s\n", labID)
		fmt.Fprintf(stderr, "\nPaste either line into your Hugging Face README.md:\n  %s\n  %s\n", badge, comment)
		if verifiedPtr != nil {
			if *verifiedPtr {
				fmt.Fprintf(stderr, "\nVerified: Lab ID found at %s\n", verifyURL)
			} else {
				fmt.Fprintf(stderr, "\nNot yet verified: Lab ID not found at %s\n", verifyURL)
			}
		}
	}

	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return 0, err
	}
	_, err = fmt.Fprintf(stdout, "%s\n", string(b))
	return 0, err
}
