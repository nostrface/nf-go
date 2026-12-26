package cmd

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/download"
	hfgo "github.com/nostrface/nf-go/internal/hf"
	"github.com/nostrface/nf-go/internal/nostr"
)

// testHFHTTPClient is an optional test hook overriding outbound Hugging Face
// HTTP calls in unit tests (nil in production).
var testHFHTTPClient *http.Client

// testPublishPoolHook overrides relay pool publishing in offline unit tests when non-nil.
var testPublishPoolHook func(relays []string, ev *nostr.Event) (nostr.PublishResult, error)

func isUpstreamDisabled(a *cli.ParsedArgs) bool {
	if a != nil && cli.HasFlag(a, "no-upstream") {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(os.Getenv("NF_NO_UPSTREAM")))
	return v == "1" || v == "true" || v == "yes"
}

func resolveUpstreamEndpoint(a *cli.ParsedArgs) string {
	if a != nil {
		if u := strings.TrimRight(strings.TrimSpace(cli.Flag(a, "upstream")), "/"); u != "" {
			return u
		}
	}
	if u := strings.TrimRight(strings.TrimSpace(os.Getenv("NF_HF_ENDPOINT")), "/"); u != "" {
		return u
	}
	return hfgo.Endpoint
}

// normalizeHFTarget accepts `org/name`, `datasets/org/name`, `models/org/name`,
// or a full Hugging Face repo URL and returns (repoId, repoType, typeExplicit).
func normalizeHFTarget(raw string, a *cli.ParsedArgs) (string, hfgo.RepoType, bool) {
	s := strings.TrimSpace(raw)
	datasetExplicit := false
	typeExplicit := false
	if a != nil {
		if cli.HasFlag(a, "dataset") {
			datasetExplicit = true
			typeExplicit = true
		}
		switch strings.ToLower(strings.TrimSpace(cli.Flag(a, "type"))) {
		case "dataset":
			datasetExplicit = true
			typeExplicit = true
		case "model":
			datasetExplicit = false
			typeExplicit = true
		}
	}

	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil {
			p := strings.Trim(u.Path, "/")
			segs := strings.Split(p, "/")
			if len(segs) >= 3 && segs[0] == "datasets" {
				return segs[1] + "/" + segs[2], hfgo.DatasetRepo, true
			}
			if len(segs) >= 3 && segs[0] == "models" {
				return segs[1] + "/" + segs[2], hfgo.ModelRepo, true
			}
			if len(segs) >= 2 {
				rt := hfgo.ModelRepo
				if datasetExplicit {
					rt = hfgo.DatasetRepo
				}
				return segs[0] + "/" + segs[1], rt, typeExplicit
			}
		}
	}

	if strings.HasPrefix(s, "datasets/") {
		return strings.TrimPrefix(s, "datasets/"), hfgo.DatasetRepo, true
	}
	if strings.HasPrefix(s, "models/") {
		return strings.TrimPrefix(s, "models/"), hfgo.ModelRepo, true
	}
	if datasetExplicit {
		return s, hfgo.DatasetRepo, true
	}
	return s, hfgo.ModelRepo, typeExplicit
}

func loadHFFixture(fixturePath, fallbackID string, repoType hfgo.RepoType, endpoint string) (*hfgo.Import, error) {
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	repoObj, ok := doc["repo"]
	if !ok {
		return nil, fmt.Errorf("hf fixture missing 'repo' key")
	}
	imp, err := hfgo.ParseRepoAPI(repoObj, repoType, fallbackID, endpoint)
	if err != nil {
		return nil, err
	}
	if treeObj, hasTree := doc["tree"]; hasTree && treeObj != nil {
		files, terr := hfgo.ParseTree(treeObj)
		if terr != nil {
			return nil, terr
		}
		imp = hfgo.MergeTree(imp, files)
	}
	return imp, nil
}

// fetchHFUpstreamRepo fetches repo metadata (+ file tree unless skipTree) from
// NF_HF_FIXTURE or the configured Hugging Face endpoint, automatically probing
// datasets/<id> on 404 when the caller did not pin --type model.
func fetchHFUpstreamRepo(rawTarget, revision string, skipTree bool, a *cli.ParsedArgs) (*hfgo.Import, error) {
	cleanID, repoType, typeExplicit := normalizeHFTarget(rawTarget, a)
	if !hfgo.IsRepoID(cleanID) {
		return nil, fmt.Errorf("invalid Hugging Face repo id %q", rawTarget)
	}
	endpoint := resolveUpstreamEndpoint(a)
	if fx := strings.TrimSpace(os.Getenv("NF_HF_FIXTURE")); fx != "" {
		imp, err := loadHFFixture(fx, cleanID, repoType, endpoint)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(imp.ModelID, cleanID) {
			return nil, fmt.Errorf("not found in fixture: %s", cleanID)
		}
		return imp, nil
	}
	opts := hfgo.FetchOptions{
		Type:       repoType,
		Revision:   revision,
		Endpoint:   endpoint,
		SkipTree:   skipTree,
		HTTPClient: testHFHTTPClient,
	}
	imp, err := hfgo.FetchHfRepo(cleanID, opts)
	if err != nil && !typeExplicit && repoType == hfgo.ModelRepo && strings.Contains(err.Error(), "HTTP 404") {
		opts.Type = hfgo.DatasetRepo
		if dsImp, dsErr := hfgo.FetchHfRepo(cleanID, opts); dsErr == nil {
			return dsImp, nil
		}
	}
	return imp, err
}

func hfSyntheticCacheKey(imp *hfgo.Import) string {
	rev := strings.ToLower(strings.TrimSpace(imp.Revision))
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if rev == "" {
		rev = "main"
	}
	return "hf-" + safeModelFolder(imp.ModelID) + "-" + rev
}

// hfImportToSyntheticEvent converts an upstream Hugging Face Import into a
// synthetic ParsedModelEvent plus a map of fileName -> gitOid for non-LFS files.
func hfImportToSyntheticEvent(imp *hfgo.Import) (*nostr.ParsedModelEvent, map[string]string) {
	modelType := nostr.ModelTypeModel
	if imp.Type == hfgo.DatasetRepo {
		modelType = nostr.ModelTypeDataset
	}
	files := make([]nostr.ParsedModelFile, 0, len(imp.Files))
	gitOids := make(map[string]string)
	var total int64
	for _, f := range imp.Files {
		var sz int64
		if f.Size != nil {
			sz = *f.Size
		}
		total += sz
		files = append(files, nostr.ParsedModelFile{
			Name:   f.Name,
			Size:   sz,
			SHA256: f.SHA256,
		})
		if f.SHA256 == "" && f.GitOid != "" {
			gitOids[f.Name] = strings.ToLower(f.GitOid)
		}
	}
	if imp.TotalSize > total {
		total = imp.TotalSize
	}
	var webSeeds []string
	var webSeedEntries []nostr.WebSeed
	if imp.WebSeed != "" {
		webSeeds = []string{imp.WebSeed}
		webSeedEntries = []nostr.WebSeed{{URL: imp.WebSeed, Flat: true}}
	}
	formats := imp.Formats
	if formats == nil {
		formats = []string{}
	}
	ev := &nostr.ParsedModelEvent{
		Title:          imp.Title,
		ModelID:        imp.ModelID,
		Type:           modelType,
		Revision:       imp.Revision,
		Upstream:       imp.Upstream,
		Formats:        formats,
		TotalSize:      total,
		License:        imp.License,
		Architecture:   imp.Architecture,
		Params:         imp.Params,
		Files:          files,
		WebSeeds:       webSeeds,
		WebSeedEntries: webSeedEntries,
	}
	return ev, gitOids
}

// verifyLocalNonLFSFile checks whether dest already holds exact expectedSize
// and expectedGitOid (`sha1("blob <size>\0" + content)`), returning its SHA-256.
func verifyLocalNonLFSFile(dest string, expectedSize int64, expectedGitOid string) (sha256Hex string, ok bool) {
	st, err := os.Stat(dest)
	if err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	if expectedSize >= 0 && st.Size() != expectedSize {
		return "", false
	}
	f, err := os.Open(dest)
	if err != nil {
		return "", false
	}
	defer f.Close()

	gitH := sha1.New()
	fmt.Fprintf(gitH, "blob %d\x00", st.Size())
	shaH := sha256.New()
	n, err := io.Copy(io.MultiWriter(gitH, shaH), f)
	if err != nil || (expectedSize >= 0 && n != expectedSize) {
		return "", false
	}
	if expectedGitOid != "" {
		gotOid := hex.EncodeToString(gitH.Sum(nil))
		if !strings.EqualFold(gotOid, expectedGitOid) {
			return "", false
		}
	}
	return hex.EncodeToString(shaH.Sum(nil)), true
}

// downloadAndVerifyHFNonLFSFile downloads a non-LFS Git-tracked file from
// candidate flat webseeds, verifies its exact byte size and Git blob SHA-1
// (`sha1("blob <size>\0" + content)`), atomically commits it to disk, and
// records its computed SHA-256 in Result.Actual.
func downloadAndVerifyHFNonLFSFile(
	ctx context.Context,
	fileName string,
	expectedSize int64,
	expectedGitOid string,
	seeds []download.WebSeed,
	dirAbs string,
	client *http.Client,
) download.Result {
	dest, ok := download.SafeJoin(dirAbs, fileName)
	if !ok {
		return download.Result{
			Name:     fileName,
			Status:   download.StatusMissing,
			Expected: expectedGitOid,
			Error:    "unsafe path in upstream repo",
		}
	}
	if actualSHA, cachedOK := verifyLocalNonLFSFile(dest, expectedSize, expectedGitOid); cachedOK {
		exp := expectedGitOid
		if exp == "" {
			exp = actualSHA
		}
		return download.Result{
			Name:     fileName,
			Status:   download.StatusVerified,
			Size:     expectedSize,
			Expected: exp,
			Actual:   actualSHA,
			Source:   "cache",
		}
	}

	httpClient := client
	if httpClient == nil {
		httpClient = testHFHTTPClient
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 120 * time.Second}
	}
	token := download.HFTokenFromEnv()

	var candidates []string
	for _, w := range seeds {
		candidates = append(candidates, download.WebSeedFileUrls(w, fileName, "")...)
	}

	partPath := dest + ".part"
	if err := os.MkdirAll(filepath.Dir(partPath), 0o755); err != nil {
		return download.Result{
			Name:     fileName,
			Status:   download.StatusMissing,
			Expected: expectedGitOid,
			Error:    err.Error(),
		}
	}

	var lastErr string
	var lastTamperedURL string
	var lastTamperedSize int64

	for _, rawURL := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		if token != "" {
			if u, uerr := url.Parse(rawURL); uerr == nil && u.User == nil && strings.EqualFold(u.Scheme, "https") {
				h := strings.ToLower(u.Hostname())
				if h == "huggingface.co" || h == "hf.co" {
					req.Header.Set("Authorization", "Bearer "+token)
				}
			}
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			resp.Body.Close()
			lastErr = fmt.Sprintf("HTTP %d for %s", resp.StatusCode, rawURL)
			continue
		}

		out, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			resp.Body.Close()
			lastErr = err.Error()
			continue
		}
		shaH := sha256.New()
		written, cerr := io.Copy(io.MultiWriter(out, shaH), resp.Body)
		resp.Body.Close()
		closeErr := out.Close()
		if cerr != nil || closeErr != nil {
			_ = os.Remove(partPath)
			if cerr != nil {
				lastErr = cerr.Error()
			} else {
				lastErr = closeErr.Error()
			}
			continue
		}

		sizeOK := expectedSize <= 0 || written == expectedSize
		oidOK := true
		if sizeOK && expectedGitOid != "" {
			gotOid, gerr := gitBlobOid(partPath, written)
			if gerr != nil || !strings.EqualFold(gotOid, expectedGitOid) {
				oidOK = false
			}
		}
		if !sizeOK || !oidOK {
			_ = os.Remove(partPath)
			lastTamperedURL = rawURL
			lastTamperedSize = written
			continue
		}

		if rerr := download.AtomicRename(partPath, dest); rerr != nil {
			_ = os.Remove(partPath)
			lastErr = rerr.Error()
			continue
		}
		actualSHA := hex.EncodeToString(shaH.Sum(nil))
		exp := expectedGitOid
		if exp == "" {
			exp = actualSHA
		}
		return download.Result{
			Name:     fileName,
			Status:   download.StatusVerified,
			Size:     written,
			Expected: exp,
			Actual:   actualSHA,
			URL:      rawURL,
			Source:   "http",
		}
	}

	if lastTamperedURL != "" {
		return download.Result{
			Name:     fileName,
			Status:   download.StatusTampered,
			Size:     lastTamperedSize,
			Expected: expectedGitOid,
			URL:      lastTamperedURL,
			Error:    "upstream non-LFS file failed git-blob SHA-1 / size verification",
		}
	}
	return download.Result{
		Name:     fileName,
		Status:   download.StatusMissing,
		Expected: expectedGitOid,
		Error:    lastErr,
	}
}

// resolveAutoArchiveSecretKey resolves an nKey for `nf pull --publish`,
// `nf run --publish`, or `nf seed --publish`:
// explicit --nsec > NF_NSEC/OW_NSEC > saved ~/.config/nostrface/nkey.
func resolveAutoArchiveSecretKey(explicitNsec string) ([]byte, error) {
	if raw := strings.TrimSpace(explicitNsec); raw != "" {
		return nostr.DecodeSecretKey(raw)
	}
	if envVal := strings.TrimSpace(envNsec()); envVal != "" {
		return nostr.DecodeSecretKey(envVal)
	}
	savedPath := filepath.Join(filepath.Dir(pledgeConfigPath()), "nkey")
	if rawBytes, err := os.ReadFile(savedPath); err == nil {
		if sk, derr := nostr.DecodeSecretKey(string(rawBytes)); derr == nil {
			return sk, nil
		}
	}
	return nil, fmt.Errorf("--publish requires a Nostr key (--nsec nsec1..., NF_NSEC env, or generate one in `nf ui`)")
}

func publishModelEventToRelays(relays []string, ev *nostr.Event) (nostr.PublishResult, error) {
	if testPublishPoolHook != nil {
		return testPublishPoolHook(relays, ev)
	}
	pool := nostr.NewRelayPool(relays, nostr.DefaultTimeoutMs)
	if err := pool.Connect(); err != nil {
		return nostr.PublishResult{}, err
	}
	defer pool.Close()
	return pool.Publish(ev)
}

// packAndOptionallyPublishHFDir packs a verified local directory downloaded
// from Hugging Face into a deterministic BEP-47/52 hybrid torrent, writes
// `<dir>/<name>.torrent`, and (when publish is true) signs & publishes a
// pinned `kind:2003` event to configured relays.
func packAndOptionallyPublishHFDir(
	dirAbs string,
	imp *hfgo.Import,
	relays []string,
	extraTrackers []string,
	noDefaultTrackers bool,
	publish bool,
	explicitNsec string,
) (*bt.Torrent, *nostr.Event, any, error) {
	var sk []byte
	if publish {
		var err error
		sk, err = resolveAutoArchiveSecretKey(explicitNsec)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	entries, err := walkFiles(dirAbs)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(entries) == 0 {
		return nil, nil, nil, fmt.Errorf("no verified files in %s to pack", dirAbs)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].rel < entries[j].rel })

	var totalSize int64
	sources := make([]bt.FileSource, 0, len(entries))
	for _, e := range entries {
		totalSize += e.size
		sources = append(sources, bt.FileSource{
			Path:     e.rel,
			FilePath: filepath.Join(dirAbs, e.rel),
			Size:     e.size,
		})
	}

	name := filepath.Base(dirAbs)
	if name == "" || name == "." || name == ".." || name == string(filepath.Separator) || strings.ContainsAny(name, "/\\:\x00") {
		name = safeModelFolder(imp.ModelID)
	}
	trackers := resolveTrackers(extraTrackers, noDefaultTrackers)
	pieceLen := bt.SuggestPieceLength(totalSize)
	tor, err := bt.CreateHybridTorrent(bt.Options{
		Name:        name,
		Files:       sources,
		PieceLength: pieceLen,
		Trackers:    trackers,
		Comment:     "NostrFace archive " + imp.ModelID,
		CreatedBy:   "nf-cli/" + cli.Version,
		SHA256:      true,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	torrentPath := filepath.Join(dirAbs, name+".torrent")
	if err := os.WriteFile(torrentPath, tor.TorrentBytes, 0o644); err != nil {
		return nil, nil, nil, err
	}

	if !publish {
		return tor, nil, nil, nil
	}

	modelType := nostr.ModelTypeModel
	if imp.Type == hfgo.DatasetRepo {
		modelType = nostr.ModelTypeDataset
	}
	pubFiles := make([]nostr.ModelFile, 0, len(tor.Files))
	fileNames := make([]string, 0, len(tor.Files))
	for _, f := range tor.Files {
		pubFiles = append(pubFiles, nostr.ModelFile{
			Name:       f.Path,
			Size:       f.Length,
			SHA256:     f.SHA256,
			PiecesRoot: f.PiecesRoot,
		})
		fileNames = append(fileNames, f.Path)
	}
	formats := imp.Formats
	if len(formats) == 0 {
		formats = hfgo.DetectFormats(fileNames, imp.Type)
	}
	var flatWebSeeds []string
	if imp.WebSeed != "" {
		flatWebSeeds = []string{imp.WebSeed}
	}
	title := imp.Title
	if title == "" {
		title = imp.ModelID
	}
	seeders := int64(1)
	leechers := int64(0)
	ev, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
		Title:         title,
		ModelID:       imp.ModelID,
		InfoHashHex:   tor.InfoHashV1,
		InfoHashV2Hex: tor.InfoHashV2,
		Type:          modelType,
		Revision:      imp.Revision,
		Upstream:      imp.Upstream,
		Formats:       formats,
		TotalSize:     &totalSize,
		Trackers:      trackers,
		License:       imp.License,
		Architecture:  imp.Architecture,
		Params:        imp.Params,
		Files:         pubFiles,
		FlatWebSeeds:  flatWebSeeds,
		Seeders:       &seeders,
		Leechers:      &leechers,
	}, sk)
	if err != nil {
		return tor, nil, nil, err
	}

	var pubOut any = publishSkipped{Skipped: true}
	if len(relays) > 0 {
		res, perr := publishModelEventToRelays(relays, ev)
		if perr != nil {
			return tor, ev, nil, perr
		}
		pubOut = res
	}
	return tor, ev, pubOut, nil
}
