package nostr

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"lukechampine.com/blake3"
)

// OAPArchive binds a complete file list to a particular swarm. TreeBaseURL
// selects detached mode. The caller must serve the returned tree before publishing.
type OAPArchive struct {
	Title, LogicalItemID, Magnet, TreeBaseURL string
	Files                                     []ModelFile
	CreatedAt                                 int64
}
type OAPRecords struct {
	Keyset, Manifest, Location *Event
	TreeURL, TreeJSON          string
}

type record = map[string]any

const oapMaxInteger = 1<<53 - 1

var itemIDPattern = regexp.MustCompile("^oap-item:[a-z0-9._-]+:[a-zA-Z0-9._/-]+$")

// Only fixed ASCII keys, exact integers and validated UTF-8 strings occur in
// these records. Go sorts map keys. Disable HTML escapes for JCS parity.
func recordJSON(r record) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		panic(err)
	} // internal JSON primitives only
	return strings.TrimSuffix(b.String(), "\n")
}

func signOAPRecord(r record, idKey, prefix, domain string, sk []byte) (string, error) {
	digest := blake3.Sum256([]byte("OAP-" + domain + "-ID-v0.5\x00" + recordJSON(r)))
	id := prefix + ":blake3:" + hex.EncodeToString(digest[:])
	r[idKey] = id
	msg := sha256.Sum256([]byte("OAP-" + domain + "-v0.5\x00" + recordJSON(r)))
	sig, err := Sign(sk, msg[:])
	if err != nil {
		return "", err
	}
	r["signatures"] = []record{{"key_id": "bridge-0", "alg": "secp256k1-schnorr", "sig": hex.EncodeToString(sig)}}
	return id, nil
}

func CreateOAPArchiveEvents(in OAPArchive, sk []byte) (*OAPRecords, error) {
	pk, err := PublicKey(sk)
	if err != nil {
		return nil, err
	}
	pub := hex.EncodeToString(pk)
	cid := ComputeOAPTreeSHA256(in.Files)
	if cid == "" || in.Title == "" || !itemIDPattern.MatchString(in.LogicalItemID) || !strings.HasPrefix(in.Magnet, "magnet:?") || in.CreatedAt < 0 || in.CreatedAt > oapMaxInteger-604800 {
		return nil, errors.New("invalid OAP archive")
	}
	// encoding/json escapes these separators even with HTML escaping disabled.
	valid := func(s string) bool { return utf8.ValidString(s) && !strings.ContainsAny(s, "\u2028\u2029") }
	if !valid(in.Title) || !valid(in.Magnet) || !valid(in.TreeBaseURL) {
		return nil, errors.New("unsupported OAP string")
	}
	files := append([]ModelFile(nil), in.Files...)
	sort.Slice(files, func(i, j int) bool { return CompareOAPPathsComponentWise(files[i].Name, files[j].Name) < 0 })
	entries := make([]record, 0, len(files))
	var size int64
	for _, f := range files {
		if ShouldExcludeOAPPath(f.Name) {
			continue
		}
		if !valid(f.Name) || f.Size > oapMaxInteger-size {
			return nil, errors.New("invalid OAP file")
		}
		size += f.Size
		entries = append(entries, record{"path": f.Name, "size": f.Size, "hash": "sha256:" + strings.ToLower(f.SHA256)})
	}
	genesis := record{"type": "keyset", "oap_version": OAPVersion, "sequence": 0, "policy": "classical_witness", "created_at": 0,
		"keys": []record{{"alg": "secp256k1-schnorr", "key_id": "bridge-0", "pubkey": pub, "usage": []string{"sign_manifest", "sign_event", "sign_location"}}}}
	publisher, err := signOAPRecord(genesis, "publisher_id", "oap-pub", "KEYSET", sk)
	if err != nil {
		return nil, err
	}
	out := new(OAPRecords)
	content := record{"id": cid, "kind": "tree", "hash_alg": "sha256", "total_size": size, "file_count": len(entries)}
	metadata := record{"title": in.Title}
	if in.TreeBaseURL == "" {
		content["tree_mode"] = "inline"
		content["entries"] = entries
	} else {
		base, err := url.Parse(in.TreeBaseURL)
		if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
			return nil, errors.New("invalid public OAP tree URL")
		}
		tree := record{"type": "tree", "oap_version": OAPVersion, "content_id": cid, "hash_alg": "sha256", "total_size": size, "file_count": len(entries), "entries": entries}
		digest := blake3.Sum256([]byte("OAP-TREEOBJ-v0.5\x00" + recordJSON(tree)))
		id := "oap-treeobj:blake3:" + hex.EncodeToString(digest[:])
		tree["tree_object_id"] = id
		out.TreeJSON = recordJSON(tree)
		out.TreeURL = strings.TrimRight(in.TreeBaseURL, "/") + "/" + id + ".json"
		content["tree_mode"] = "detached"
		content["tree_object_id"] = id
		metadata["extensions"] = record{"org.nostrface.tree": record{"url": out.TreeURL}}
	}
	manifest := record{"type": "manifest", "oap_version": OAPVersion, "publisher_id": publisher, "keyset_sequence": 0, "logical_item_id": in.LogicalItemID, "created_at": in.CreatedAt, "metadata": metadata, "content": content}
	mid, err := signOAPRecord(manifest, "manifest_id", "oap-manifest", "MANIFEST", sk)
	if err != nil {
		return nil, err
	}
	expires := in.CreatedAt + 604800
	location := record{"type": "location", "oap_version": OAPVersion, "announcer_id": publisher, "keyset_sequence": 0, "manifest_id": mid, "content_id": cid, "created_at": in.CreatedAt, "expires_at": expires, "endpoints": []record{{"transport": "bittorrent", "magnet": in.Magnet}}}
	if _, err := signOAPRecord(location, "location_id", "oap-loc", "LOCATION", sk); err != nil {
		return nil, err
	}
	wrap := func(kind int, r record, tags ...[]string) (*Event, error) {
		common := [][]string{{"oap", OAPVersion}, {"p_oap", publisher}}
		return SignEvent(EventTemplate{Kind: kind, CreatedAt: in.CreatedAt, Tags: append(common, tags...), Content: recordJSON(r)}, pub, sk)
	}
	out.Keyset, err = wrap(OAPManifestEventKind, genesis, []string{"t_oap", "keyset"}, []string{"m", "inline"}, []string{"x", publisher[len(publisher)-64:]})
	if err != nil {
		return nil, err
	}
	out.Manifest, err = wrap(OAPManifestEventKind, manifest, []string{"c_oap", cid}, []string{"t_oap", "manifest"}, []string{"m", "inline"}, []string{"x", mid[len(mid)-64:]}, []string{"i_oap", in.LogicalItemID}, []string{"t", "ai-models"})
	if err != nil {
		return nil, err
	}
	out.Location, err = wrap(OAPLocationEventKind, location, []string{"c_oap", cid}, []string{"d", cid + ":" + publisher}, []string{"expiration", strconv.FormatInt(expires, 10)})
	if err != nil {
		return nil, err
	}
	return out, nil
}
