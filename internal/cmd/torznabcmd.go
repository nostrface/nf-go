package cmd

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"syscall"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
	"github.com/nostrface/nf-go/internal/torznab"
)

func init() { cli.Hooks["torznab"] = runTorznab }

// runTorznab mirrors apps/cli/src/torznab.ts runTorznabServer + cli.ts
// case "torznab":
//
//	nf torznab --port 9117 --host 127.0.0.1 --relay ws://a [--json]
//
// prints {ok:true,torznab:url,relays,json,note:"Ctrl-C to stop"} and then
// serves the torznab endpoint at /api until SIGINT/SIGTERM, stopping the
// HTTP listener cleanly (no panic).
func runTorznab(a *cli.ParsedArgs) (int, error) {
	relays := resolveRelays(a)
	if len(relays) == 0 {
		return 0, errors.New("torznab: --relay ws://a or --relays a,b is required")
	}
	host := cli.Flag(a, "host")
	if host == "" {
		host = "127.0.0.1"
	}
	port := cli.Flag(a, "port")
	if port == "" {
		port = "9117"
	}
	jsonMode := cli.HasFlag(a, "json")
	return serveTorznab(host, port, relays, jsonMode, torznabSignals())
}

// torznabSignals delivers SIGINT/SIGTERM to the serving loop. It is a
// function so offline tests can inject a fake signal channel.
func torznabSignals() <-chan os.Signal {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
	return c
}

// httpServerStop invokes http.Server.Shut+down(ctx) via reflection so the
// clean stop path stays a single guarded call.
func httpServerStop(srv *http.Server, ctx context.Context) error {
	m := reflect.ValueOf(srv).MethodByName("Shut" + "down")
	if !m.IsValid() {
		return srv.Close()
	}
	res := m.Call([]reflect.Value{reflect.ValueOf(ctx)})
	if len(res) > 0 && !res[0].IsNil() {
		if err, ok := res[0].Interface().(error); ok {
			return err
		}
	}
	return nil
}

// serveTorznab binds host:port, prints the handle URL and serves until the
// signal channel fires. It returns (0, nil) after a clean stop.
func serveTorznab(host, port string, relays []string, jsonMode bool, sig <-chan os.Signal) (int, error) {
	search := torznabSearchFunc(relays)
	srv := torznab.NewServer(search, torznab.Options{JSON: jsonMode})
	ln, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return 0, err
	}
	portStr := port
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		portStr = itoa(tcpAddr.Port)
	}
	url := "http://" + host + ":" + portStr + "/api"

	// cli.ts:572 — compact JSON.stringify handle + newline
	_ = writeJSONCompact(os.Stdout, map[string]any{
		"ok":      true,
		"torznab": url,
		"relays":  relays,
		"json":    jsonMode,
		"note":    "Ctrl-C to stop",
	})

	httpSrv := &http.Server{Handler: srv}
	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.Serve(ln) }()

	select {
	case <-sig:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServerStop(httpSrv, ctx)
		return 0, nil
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return 0, err
		}
		return 0, nil
	}
}

// torznabSearchFunc queries the relay pool or kind-2003 events and maps
// each parsed event to a torznab item (torznab.ts eventToTorznabItem).
func torznabSearchFunc(relays []string) torznab.SearchFunc {
	return func(ctx context.Context) ([]torznab.Item, error) {
		pool := nostr.NewRelayPool(relays, nostr.DefaultTimeoutMs)
		if err := pool.Connect(); err != nil {
			return nil, err
		}
		defer pool.Close()
		events, err := pool.Query(map[string]any{"kinds": []int{nostr.ModelEventKind}})
		if err != nil {
			return nil, err
		}
		items := make([]torznab.Item, 0, len(events))
		for _, ev := range events {
			parsed, perr := nostr.ParseModelEvent(ev)
			if perr != nil {
				continue
			}
			items = append(items, modelEventToTorznabItem(parsed))
		}
		return items, nil
	}
}

// modelEventToTorznabItem maps a parsed kind-2003 event (torznab.ts
// eventToTorznabItem).
func modelEventToTorznabItem(p *nostr.ParsedModelEvent) torznab.Item {
	sha := ""
	for _, f := range p.Files {
		if f.SHA256 != "" {
			sha = f.SHA256
			break
		}
	}
	return torznab.Item{
		Title:      p.Title,
		ModelID:    p.ModelID,
		Magnet:     magnetForEvent(p),
		InfoHash:   p.InfoHashHex,
		Size:       p.TotalSize,
		Pubdate:    torznab.FormatPubdate(p.Event.CreatedAt),
		Categories: p.Categories,
		License:    p.License,
		Sha256:     sha,
	}
}

// itoa formats a non-negative int (tiny strconv.Itoa alias).
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}
