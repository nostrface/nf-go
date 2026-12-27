package bt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/anacrolix/generics"
	anacrolixlog "github.com/anacrolix/log"
	"github.com/anacrolix/torrent"
	"github.com/anacrolix/torrent/metainfo"
	"github.com/anacrolix/torrent/storage"
	"golang.org/x/time/rate"
)

// EngineOptions configures the native Go anacrolix/torrent BitTorrent engine.
type EngineOptions struct {
	ListenPort      int
	UploadLimit     int64 // bytes/sec; <= 0 means unlimited
	DownloadLimit   int64 // bytes/sec; <= 0 means unlimited
	MaxConns        int
	DisableDHT      bool
	DisableTrackers bool
	DisableUTP      bool
}

// EngineStats summarizes live P2P transfer counters for a torrent session.
type EngineStats struct {
	Downloaded    int64
	Total         int64
	Progress      float64
	Uploaded      int64
	Peers         int
	Complete      bool
	MissingPieces int
}

// FetchOptions configures a P2P torrent fetch.
type FetchOptions struct {
	Magnet          string
	TorrentBytes    []byte
	Dir             string
	Trackers        []string
	SelectFiles     []string // optional relative POSIX paths for BEP-47/52 partial-slice fetch
	Seed            bool
	MetadataTimeout time.Duration
	StallTimeout    time.Duration
	InitialPeers    []string // optional direct "host:port" peers (e.g. tests)
}

// FetchResult is returned by Engine.Fetch.
type FetchResult struct {
	InfoHash     string
	Name         string
	Complete     bool
	Reason       string
	Error        string
	TorrentBytes []byte
	Stats        EngineStats
	Session      *SeedSession
}

// SeedSession represents a live seeding torrent inside an Engine.
type SeedSession struct {
	t        *torrent.Torrent
	infoHash string
	total    int64
	complete bool
	missing  int
	once     sync.Once
}

func (s *SeedSession) InfoHash() string { return s.infoHash }
func (s *SeedSession) Complete() bool   { return s.complete }
func (s *SeedSession) Missing() int     { return s.missing }

func (s *SeedSession) Stats() EngineStats {
	st := s.t.Stats()
	total := s.total
	if s.t.Info() != nil {
		total = s.t.Length()
	}
	done := s.t.BytesCompleted()
	prog := 0.0
	if total > 0 {
		prog = float64(done) / float64(total)
	}
	return EngineStats{
		Downloaded:    done,
		Total:         total,
		Progress:      prog,
		Uploaded:      st.BytesWrittenData.Int64(),
		Peers:         st.ActivePeers,
		Complete:      s.complete,
		MissingPieces: s.missing,
	}
}

func (s *SeedSession) Stop() {
	s.once.Do(func() {
		if s.t != nil {
			s.t.Drop()
		}
	})
}

// Engine wraps a shared anacrolix/torrent Client supporting TCP, uTP, DHT, and trackers.
type Engine struct {
	client     *torrent.Client
	transports []string
	closeOnce  sync.Once
}

// NewEngine starts a real native Go BitTorrent client.
func NewEngine(opts EngineOptions) (*Engine, error) {
	cfg := torrent.NewDefaultClientConfig()
	cfg.Seed = true
	cfg.NoDefaultPortForwarding = true
	cfg.DisableIPv6 = false
	cfg.NoDHT = opts.DisableDHT
	cfg.DisableTrackers = opts.DisableTrackers
	cfg.DisableUTP = opts.DisableUTP
	cfg.DisableWebseeds = true // nf serves HTTP webseeds directly with SHA-256 verification
	silentLog := anacrolixlog.NewLogger("nf").WithFilterLevel(anacrolixlog.Never)
	silentLog.SetHandlers(anacrolixlog.DiscardHandler)
	cfg.Logger = silentLog
	if opts.ListenPort > 0 {
		cfg.ListenPort = opts.ListenPort
	} else {
		cfg.ListenPort = 0
	}
	if opts.MaxConns > 0 {
		cfg.EstablishedConnsPerTorrent = opts.MaxConns
	}
	if opts.UploadLimit > 0 {
		burst := int(opts.UploadLimit)
		if burst < 64*1024 {
			burst = 64 * 1024
		}
		if burst > 4*1024*1024 {
			burst = 4 * 1024 * 1024
		}
		cfg.UploadRateLimiter = rate.NewLimiter(rate.Limit(opts.UploadLimit), burst)
	}
	if opts.DownloadLimit > 0 {
		burst := int(opts.DownloadLimit)
		if burst < 64*1024 {
			burst = 64 * 1024
		}
		if burst > 4*1024*1024 {
			burst = 4 * 1024 * 1024
		}
		cfg.DownloadRateLimiter = rate.NewLimiter(rate.Limit(opts.DownloadLimit), burst)
	}

	// Default client storage is overridden per-torrent with dirStorage; use a harmless
	// temp dir for any fallback metadata operations.
	cfg.DataDir = os.TempDir()

	cl, err := torrent.NewClient(cfg)
	if err != nil && isBindConflictError(err) {
		cfg.ListenPort = 0
		for attempt := 0; attempt < 6 && err != nil && isBindConflictError(err); attempt++ {
			cl, err = torrent.NewClient(cfg)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("bt engine: %w", err)
	}
	transports := []string{"tcp"}
	if !opts.DisableUTP {
		transports = append(transports, "utp")
	}
	if !opts.DisableDHT {
		transports = append(transports, "dht")
	}
	if !opts.DisableTrackers {
		transports = append(transports, "trackers")
	}
	return &Engine{client: cl, transports: transports}, nil
}

func isBindConflictError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address already in use") ||
		strings.Contains(msg, "only one usage of each socket address") ||
		strings.Contains(msg, "forbidden by its access permissions") ||
		strings.Contains(msg, "subsequent listen")
}

func (e *Engine) Name() string         { return "anacrolix/torrent" }
func (e *Engine) Transports() []string { return append([]string(nil), e.transports...) }
func (e *Engine) ListenPort() int      { return e.client.LocalPort() }

func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		if e.client != nil {
			e.client.Close()
		}
	})
}

// Seed verifies local data under dir against torrentBytes (treating BEP-47 .pad/*
// files virtually in memory) and begins announcing and serving pieces to peers.
func (e *Engine) Seed(ctx context.Context, torrentBytes []byte, dir string, trackers []string, allowPartial bool) (*SeedSession, error) {
	mi, err := metainfo.Load(bytes.NewReader(torrentBytes))
	if err != nil {
		return nil, fmt.Errorf("bt seed: invalid metainfo: %w", err)
	}
	info, err := mi.UnmarshalInfo()
	if err != nil {
		return nil, fmt.Errorf("bt seed: invalid info dict: %w", err)
	}
	spec := torrent.TorrentSpecFromMetaInfo(mi)
	spec.Storage = newDirStorage(dir, true)
	if len(trackers) > 0 {
		tiers := make([][]string, 0, len(trackers))
		for _, tr := range trackers {
			if tr != "" {
				tiers = append(tiers, []string{tr})
			}
		}
		spec.Trackers = append(spec.Trackers, tiers...)
	}

	t, _, err := e.client.AddTorrentSpec(spec)
	if err != nil {
		return nil, fmt.Errorf("bt seed: add torrent: %w", err)
	}
	select {
	case <-t.GotInfo():
	case <-ctx.Done():
		t.Drop()
		return nil, ctx.Err()
	}

	t.VerifyData()

	numPieces := t.NumPieces()
	have := 0
	for i := 0; i < numPieces; i++ {
		if t.Piece(i).State().Complete {
			have++
		}
	}
	missing := numPieces - have
	complete := numPieces > 0 && missing == 0
	if allowPartial {
		complete = have > 0
	}

	// Never download pieces from peers in Seed mode: only serve verified pieces we hold.
	t.DisallowDataDownload()
	t.AllowDataUpload()

	return &SeedSession{
		t:        t,
		infoHash: mi.HashInfoBytes().HexString(),
		total:    info.TotalLength(),
		complete: complete,
		missing:  missing,
	}, nil
}

// Fetch downloads a torrent (or selected BEP-47/52 slice files) from P2P peers directly into dir.
func (e *Engine) Fetch(ctx context.Context, opts FetchOptions) (*FetchResult, error) {
	metaTimeout := opts.MetadataTimeout
	if metaTimeout <= 0 {
		metaTimeout = 30 * time.Second
	}
	stallTimeout := opts.StallTimeout
	if stallTimeout <= 0 {
		stallTimeout = 60 * time.Second
	}

	var spec *torrent.TorrentSpec
	if len(opts.TorrentBytes) > 0 {
		mi, err := metainfo.Load(bytes.NewReader(opts.TorrentBytes))
		if err != nil {
			return nil, fmt.Errorf("bt fetch: invalid torrent: %w", err)
		}
		spec = torrent.TorrentSpecFromMetaInfo(mi)
	} else {
		var err error
		spec, err = torrent.TorrentSpecFromMagnetUri(opts.Magnet)
		if err != nil {
			return nil, fmt.Errorf("bt fetch: invalid magnet: %w", err)
		}
	}
	spec.Storage = newDirStorage(opts.Dir, false)
	if len(opts.Trackers) > 0 {
		for _, tr := range opts.Trackers {
			if tr != "" {
				spec.Trackers = append(spec.Trackers, []string{tr})
			}
		}
	}

	t, _, err := e.client.AddTorrentSpec(spec)
	if err != nil {
		return nil, fmt.Errorf("bt fetch: add torrent: %w", err)
	}

	if len(opts.InitialPeers) > 0 {
		peers := make([]torrent.PeerInfo, 0, len(opts.InitialPeers))
		for _, p := range opts.InitialPeers {
			if ap, perr := netip.ParseAddrPort(p); perr == nil {
				peers = append(peers, torrent.PeerInfo{
					Id:   [20]byte{},
					Addr: netipAddrPort{ap},
				})
			}
		}
		if len(peers) > 0 {
			t.AddPeers(peers)
		}
	}

	metaTimer := time.NewTimer(metaTimeout)
	select {
	case <-t.GotInfo():
		metaTimer.Stop()
	case <-metaTimer.C:
		res := &FetchResult{
			InfoHash: t.InfoHash().HexString(),
			Complete: false,
			Reason:   "metadata-timeout",
		}
		t.Drop()
		return res, nil
	case <-ctx.Done():
		metaTimer.Stop()
		t.Drop()
		return nil, ctx.Err()
	}

	var selected []*torrent.File
	if len(opts.SelectFiles) > 0 {
		want := map[string]bool{}
		for _, p := range opts.SelectFiles {
			want[strings.TrimPrefix(filepath.ToSlash(p), "/")] = true
		}
		for _, f := range t.Files() {
			rel := fileRelPath(f)
			if want[rel] {
				selected = append(selected, f)
				f.Download()
			}
		}
		if len(selected) == 0 {
			var rawTorrent []byte
			var buf bytes.Buffer
			mi := t.Metainfo()
			if err := mi.Write(&buf); err == nil {
				rawTorrent = buf.Bytes()
			}
			res := &FetchResult{
				InfoHash:     t.InfoHash().HexString(),
				Name:         t.Name(),
				Complete:     false,
				Reason:       "no-matching-files",
				TorrentBytes: rawTorrent,
			}
			t.Drop()
			return res, nil
		}
	} else {
		for _, f := range t.Files() {
			if isPadRelPath(fileRelPath(f)) {
				continue
			}
			selected = append(selected, f)
			f.Download()
		}
	}

	isDone := func() bool {
		if len(selected) == 0 {
			return t.BytesCompleted() >= t.Length()
		}
		for _, f := range selected {
			if f.BytesCompleted() < f.Length() {
				return false
			}
		}
		return true
	}

	lastBytes := t.BytesCompleted()
	lastChange := time.Now()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for !isDone() {
		select {
		case <-ctx.Done():
			t.Drop()
			return nil, ctx.Err()
		case <-ticker.C:
			cur := t.BytesCompleted()
			if cur != lastBytes {
				lastBytes = cur
				lastChange = time.Now()
			} else if time.Since(lastChange) > stallTimeout {
				var rawTorrent []byte
				var buf bytes.Buffer
				mi := t.Metainfo()
				if err := mi.Write(&buf); err == nil {
					rawTorrent = buf.Bytes()
				}
				st := t.Stats()
				res := &FetchResult{
					InfoHash:     t.InfoHash().HexString(),
					Name:         t.Name(),
					Complete:     false,
					Reason:       "stalled",
					TorrentBytes: rawTorrent,
					Stats: EngineStats{
						Downloaded: cur,
						Total:      t.Length(),
						Uploaded:   st.BytesWrittenData.Int64(),
						Peers:      st.ActivePeers,
					},
				}
				t.Drop()
				return res, nil
			}
		}
	}

	var rawTorrent []byte
	var buf bytes.Buffer
	mi := t.Metainfo()
	if err := mi.Write(&buf); err == nil {
		rawTorrent = buf.Bytes()
	}

	st := t.Stats()
	res := &FetchResult{
		InfoHash:     t.InfoHash().HexString(),
		Name:         t.Name(),
		Complete:     true,
		TorrentBytes: rawTorrent,
		Stats: EngineStats{
			Downloaded: t.BytesCompleted(),
			Total:      t.Length(),
			Progress:   1,
			Uploaded:   st.BytesWrittenData.Int64(),
			Peers:      st.ActivePeers,
			Complete:   true,
		},
	}

	if opts.Seed {
		t.DisallowDataDownload()
		t.AllowDataUpload()
		res.Session = &SeedSession{
			t:        t,
			infoHash: t.InfoHash().HexString(),
			total:    t.Length(),
			complete: true,
		}
	} else {
		t.Drop()
	}
	return res, nil
}

type netipAddrPort struct{ ap netip.AddrPort }

func (a netipAddrPort) String() string { return a.ap.String() }

func fileRelPath(f *torrent.File) string {
	fi := f.FileInfo()
	if len(fi.Path) > 0 {
		return strings.Join(fi.Path, "/")
	}
	return f.DisplayPath()
}

func isPadRelPath(rel string) bool {
	return rel == ".pad" || strings.HasPrefix(rel, ".pad/")
}

func isDOSReservedTorrentSegment(seg string) bool {
	trimmed := strings.TrimRight(seg, ". ")
	stem := trimmed
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	}
	return false
}

func isValidTorrentRelPath(rel string, rawParts []string) bool {
	for _, raw := range rawParts {
		if strings.Contains(raw, "/") {
			return false
		}
	}
	if rel == "" || strings.HasPrefix(rel, "/") || strings.HasSuffix(rel, "/") {
		return false
	}
	if strings.ContainsAny(rel, "\x00\\:<>\"|?*") {
		return false
	}
	if filepath.IsAbs(rel) {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
			return false
		}
		if isDOSReservedTorrentSegment(seg) {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Virtual BEP-47 .pad/* direct-directory storage for anacrolix/torrent
// ---------------------------------------------------------------------------

type dirStorageClient struct {
	dir      string
	readOnly bool
}

func newDirStorage(dir string, readOnly bool) storage.ClientImpl {
	return &dirStorageClient{dir: dir, readOnly: readOnly}
}

type mappedFile struct {
	dest   string // empty string => virtual BEP-47 zero pad file
	offset int64
	length int64
}

type dirTorrentStorage struct {
	dir        string
	readOnly   bool
	files      []mappedFile
	completion storage.PieceCompletion
	mu         sync.Mutex
	handles    map[string]*os.File
}

func (c *dirStorageClient) OpenTorrent(_ context.Context, info *metainfo.Info, _ metainfo.Hash) (storage.TorrentImpl, error) {
	absRoot, err := filepath.Abs(c.dir)
	if err != nil {
		return storage.TorrentImpl{}, err
	}
	upverted := info.UpvertedFiles()
	files := make([]mappedFile, 0, len(upverted))
	for _, fi := range upverted {
		rel := strings.Join(fi.Path, "/")
		if rel == "" {
			rel = info.Name
		}
		isPad := fi.Attr == "p" || isPadRelPath(rel)
		dest := ""
		if !isPad {
			rawParts := fi.Path
			if len(rawParts) == 0 {
				rawParts = []string{info.Name}
			}
			if !isValidTorrentRelPath(rel, rawParts) {
				return storage.TorrentImpl{}, fmt.Errorf("bt storage: unsafe torrent path %q", rel)
			}
			joined := filepath.Join(absRoot, filepath.FromSlash(rel))
			clean := filepath.Clean(joined)
			relCheck, rerr := filepath.Rel(absRoot, clean)
			if rerr != nil || relCheck == "" || relCheck == "." || strings.HasPrefix(relCheck, "..") || filepath.IsAbs(relCheck) {
				return storage.TorrentImpl{}, fmt.Errorf("bt storage: unsafe torrent path %q", rel)
			}
			dest = clean
		}
		files = append(files, mappedFile{
			dest:   dest,
			offset: fi.TorrentOffset,
			length: fi.Length,
		})
	}

	ts := &dirTorrentStorage{
		dir:        absRoot,
		readOnly:   c.readOnly,
		files:      files,
		completion: storage.NewMapPieceCompletion(),
		handles:    make(map[string]*os.File),
	}
	return storage.TorrentImpl{
		Piece: func(p metainfo.Piece) storage.PieceImpl {
			return &dirPiece{ts: ts, p: p}
		},
		Close: ts.close,
	}, nil
}

func (ts *dirTorrentStorage) close() error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for k, f := range ts.handles {
		_ = f.Close()
		delete(ts.handles, k)
	}
	return ts.completion.Close()
}

func (ts *dirTorrentStorage) openFile(dest string, write bool) (*os.File, error) {
	key := dest
	if write {
		key += "#w"
	} else {
		key += "#r"
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if f, ok := ts.handles[key]; ok {
		return f, nil
	}
	var f *os.File
	var err error
	if write {
		if ts.readOnly {
			return nil, errors.New("bt storage: read-only")
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return nil, err
		}
		f, err = os.OpenFile(dest, os.O_RDWR|os.O_CREATE, 0o644)
	} else {
		f, err = os.Open(dest)
	}
	if err != nil {
		return nil, err
	}
	ts.handles[key] = f
	return f, nil
}

type dirPiece struct {
	ts *dirTorrentStorage
	p  metainfo.Piece
}

func (dp *dirPiece) pieceKey() metainfo.PieceKey {
	return metainfo.PieceKey{InfoHash: metainfo.Hash{}, Index: dp.p.Index()}
}

func (dp *dirPiece) ReadAt(b []byte, off int64) (int, error) {
	globalStart := dp.p.Offset() + off
	globalEnd := globalStart + int64(len(b))
	// Zero-fill first so BEP-47 pad spans need zero disk I/O.
	clear(b)

	for _, mf := range dp.ts.files {
		fe := mf.offset + mf.length
		if fe <= globalStart || mf.offset >= globalEnd || mf.length == 0 {
			continue
		}
		from := max(globalStart, mf.offset)
		to := min(globalEnd, fe)
		if mf.dest == "" {
			continue // virtual BEP-47 pad file: already zeroed
		}
		f, err := dp.ts.openFile(mf.dest, false)
		if err != nil {
			return 0, err
		}
		bufSlice := b[from-globalStart : to-globalStart]
		n, err := f.ReadAt(bufSlice, from-mf.offset)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if int64(n) < to-from {
			return 0, io.ErrUnexpectedEOF
		}
	}
	return len(b), nil
}

func (dp *dirPiece) WriteAt(b []byte, off int64) (int, error) {
	globalStart := dp.p.Offset() + off
	globalEnd := globalStart + int64(len(b))
	for _, mf := range dp.ts.files {
		fe := mf.offset + mf.length
		if fe <= globalStart || mf.offset >= globalEnd || mf.length == 0 {
			continue
		}
		from := max(globalStart, mf.offset)
		to := min(globalEnd, fe)
		if mf.dest == "" {
			continue // virtual BEP-47 pad file: discard writes
		}
		f, err := dp.ts.openFile(mf.dest, true)
		if err != nil {
			return 0, err
		}
		bufSlice := b[from-globalStart : to-globalStart]
		if _, err := f.WriteAt(bufSlice, from-mf.offset); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

func (dp *dirPiece) MarkComplete() error {
	return dp.ts.completion.Set(dp.pieceKey(), generics.Some(true))
}

func (dp *dirPiece) MarkNotComplete() error {
	return dp.ts.completion.Set(dp.pieceKey(), generics.Some(false))
}

func (dp *dirPiece) Completion() storage.Completion {
	c, err := dp.ts.completion.Get(dp.pieceKey())
	if err != nil {
		return storage.Completion{Complete: false, Ok: false}
	}
	return c
}
