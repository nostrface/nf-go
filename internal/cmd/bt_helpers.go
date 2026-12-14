package cmd

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/cli"
)

func engineOptionsFromArgs(a *cli.ParsedArgs) (bt.EngineOptions, error) {
	opts := bt.EngineOptions{
		DisableDHT: cli.HasFlag(a, "no-dht"),
	}
	if v := cli.Flag(a, "bt-port"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			return opts, errStr("--bt-port must be an integer between 1 and 65535")
		}
		opts.ListenPort = n
	}
	if v := cli.Flag(a, "max-conns"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			return opts, errStr("--max-conns must be an integer between 1 and 500")
		}
		opts.MaxConns = n
	}
	upStr := cli.Flag(a, "upload-limit")
	if upStr == "" {
		upStr = strings.TrimSpace(os.Getenv("NF_UPLOAD_LIMIT"))
	}
	if upStr != "" {
		n, err := cli.ParseByteRate(upStr, "upload-limit")
		if err != nil {
			return opts, err
		}
		opts.UploadLimit = n
	}
	downStr := cli.Flag(a, "download-limit")
	if downStr == "" {
		downStr = strings.TrimSpace(os.Getenv("NF_DOWNLOAD_LIMIT"))
	}
	if downStr != "" {
		n, err := cli.ParseByteRate(downStr, "download-limit")
		if err != nil {
			return opts, err
		}
		opts.DownloadLimit = n
	}
	return opts, nil
}

func seedStopParams(a *cli.ParsedArgs) (float64, time.Duration, error) {
	var ratio float64
	if v := cli.Flag(a, "seed-ratio"); v != "" {
		r, err := strconv.ParseFloat(v, 64)
		if err != nil || r <= 0 {
			return 0, 0, errStr("--seed-ratio must be a positive number")
		}
		ratio = r
	}
	var maxTime time.Duration
	if v := cli.Flag(a, "seed-time"); v != "" {
		ms, err := cli.ParseDuration(v)
		if err != nil {
			return 0, 0, err
		}
		maxTime = time.Duration(ms) * time.Millisecond
	}
	return ratio, maxTime, nil
}

func mergeTrackers(lists ...[]string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, list := range lists {
		for _, tr := range list {
			tr = strings.TrimSpace(tr)
			if tr == "" || seen[tr] {
				continue
			}
			seen[tr] = true
			out = append(out, tr)
		}
	}
	return out
}

func totalUploaded(sessions []*bt.SeedSession) int64 {
	var sum int64
	for _, s := range sessions {
		if s != nil {
			sum += s.Stats().Uploaded
		}
	}
	return sum
}

func waitForSeedSessions(sessions []*bt.SeedSession, ratio float64, maxTime time.Duration, sig <-chan os.Signal) (int64, string) {
	var totalBytes int64
	for _, s := range sessions {
		if s != nil {
			totalBytes += s.Stats().Total
		}
	}
	var timerCh <-chan time.Time
	if maxTime > 0 {
		tm := time.NewTimer(maxTime)
		defer tm.Stop()
		timerCh = tm.C
	}
	var tickerCh <-chan time.Time
	if ratio > 0 && totalBytes > 0 {
		tk := time.NewTicker(500 * time.Millisecond)
		defer tk.Stop()
		tickerCh = tk.C
	}
	for {
		select {
		case <-sig:
			return totalUploaded(sessions), "signal"
		case <-timerCh:
			return totalUploaded(sessions), "seed-time"
		case <-tickerCh:
			up := totalUploaded(sessions)
			if float64(up) >= ratio*float64(totalBytes) {
				return up, "seed-ratio"
			}
		}
	}
}

func defaultPullDir(modelID string) string {
	parts := strings.Split(strings.Trim(modelID, "/"), "/")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || p == "." || p == ".." {
			continue
		}
		p = strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
				return r
			}
			return '_'
		}, p)
		if p != "" {
			clean = append(clean, p)
		}
	}
	if len(clean) == 0 {
		return "."
	}
	return filepath.Join(clean...)
}
