package scrape

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"time"
)

const udpProtocolID = 0x41727101980

const (
	actionConnect = 0
	actionScrape  = 2
	actionError   = 3
)

// buildConnectPacket builds a 16-byte BEP-15 connect request.
func buildConnectPacket(tid uint32) []byte {
	pkt := make([]byte, 16)
	binary.BigEndian.PutUint64(pkt[0:8], udpProtocolID)
	binary.BigEndian.PutUint32(pkt[8:12], actionConnect)
	binary.BigEndian.PutUint32(pkt[12:16], tid)
	return pkt
}

// parseConnectResponse validates a connect response and extracts the
// 8-byte connection ID.
func parseConnectResponse(pkt []byte) (uint64, error) {
	if len(pkt) < 16 {
		return 0, fmt.Errorf("short udp connect response")
	}
	if binary.BigEndian.Uint32(pkt[0:4]) != actionConnect {
		return 0, fmt.Errorf("unexpected udp action %d", binary.BigEndian.Uint32(pkt[0:4]))
	}
	return binary.BigEndian.Uint64(pkt[8:16]), nil
}

// buildScrapePacket builds a BEP-15 scrape request for the given hashes.
func buildScrapePacket(connectionID uint64, stid uint32, hashes []string) ([]byte, error) {
	pkt := make([]byte, 16+20*len(hashes))
	binary.BigEndian.PutUint64(pkt[0:8], connectionID)
	binary.BigEndian.PutUint32(pkt[8:12], actionScrape)
	binary.BigEndian.PutUint32(pkt[12:16], stid)
	for j, h := range hashes {
		raw, err := hex.DecodeString(h)
		if err != nil || len(raw) != 20 {
			return nil, fmt.Errorf("scrape: invalid v1 infohash %q", h)
		}
		copy(pkt[16+20*j:16+20*(j+1)], raw)
	}
	return pkt, nil
}

// parseScrapeResponse parses a scrape response for the given hashes and
// collects the entries the tracker reported.
func parseScrapeResponse(pkt []byte, hashes []string) (map[string]Counts, error) {
	if len(pkt) < 8 {
		return nil, fmt.Errorf("short udp response")
	}
	if act := binary.BigEndian.Uint32(pkt[0:4]); act != actionScrape {
		if act == actionError {
			msg := ""
			if len(pkt) > 8 {
				msg = string(pkt[8:])
			}
			return nil, fmt.Errorf("tracker: %s", msg)
		}
		return nil, fmt.Errorf("unexpected udp action %d", act)
	}
	if len(pkt) < 16 {
		return nil, fmt.Errorf("short udp scrape response")
	}
	out := map[string]Counts{}
	for j, h := range hashes {
		o := 8 + 12*j
		if len(pkt) < o+12 {
			continue
		}
		out[h] = Counts{
			Seeders:   int64(binary.BigEndian.Uint32(pkt[o : o+4])),
			Completed: int64(binary.BigEndian.Uint32(pkt[o+4 : o+8])),
			Leechers:  int64(binary.BigEndian.Uint32(pkt[o+8 : o+12])),
		}
	}
	return out, nil
}

func randomTID() uint32 {
	var b [4]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

// scrapeUDP scrapes a udp: announce URL via BEP-15 in batches of 70.
func scrapeUDP(announce string, hashes []string, opts Options) *TrackerScrape {
	u, err := parseURL(announce)
	if err != nil || u.Port() == "" {
		return failTracker(announce, "udp tracker URL has no port")
	}
	host := u.Hostname() // brackets already stripped for IPv6
	address := host
	if net.ParseIP(host) == nil {
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return failTracker(announce, "udp tracker DNS lookup failed: "+host)
		}
		address = ips[0].String()
	}
	network := "udp4"
	if net.ParseIP(address) != nil && net.ParseIP(address).To4() == nil {
		network = "udp6"
	}
	timeout := time.Duration(timeoutOr(opts)) * time.Millisecond
	dial := opts.Dial
	if dial == nil {
		dial = func(network, address string) (net.Conn, error) {
			return net.DialTimeout(network, address, timeout)
		}
	}
	conn, err := dial(network, net.JoinHostPort(address, u.Port()))
	if err != nil {
		return failTracker(announce, err.Error())
	}
	defer conn.Close()

	deadline := time.Now().Add(timeout)
	request := func(pkt []byte, tid uint32, action uint32) ([]byte, error) {
		tidBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(tidBytes, tid)
		for {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, fmt.Errorf("timeout")
			}
			next := time.Now().Add(1500 * time.Millisecond)
			if next.After(deadline) {
				next = deadline
			}
			conn.SetDeadline(next)
			if _, err := conn.Write(pkt); err != nil {
				return nil, err
			}
			// UDP is lossy: retransmit every 1500ms until deadline/response.
			buf := make([]byte, 2048)
			for {
				n, err := conn.Read(buf)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						break // retransmit
					}
					return nil, err
				}
				if n < 8 || string(buf[4:8]) != string(tidBytes) {
					continue
				}
				act := binary.BigEndian.Uint32(buf[0:4])
				if act == actionError {
					return nil, fmt.Errorf("tracker: %s", string(buf[8:n]))
				}
				if act != action {
					return nil, fmt.Errorf("unexpected udp action %d", act)
				}
				return buf[:n], nil
			}
		}
	}

	// connect
	tid := randomTID()
	cres, err := request(buildConnectPacket(tid), tid, actionConnect)
	if err != nil {
		return failTracker(announce, err.Error())
	}
	connectionID, err := parseConnectResponse(cres)
	if err != nil {
		return failTracker(announce, err.Error())
	}

	out := map[string]Counts{}
	for _, batch := range chunkStrings(hashes, udpScrapeBatch) {
		stid := randomTID()
		pkt, err := buildScrapePacket(connectionID, stid, batch)
		if err != nil {
			return failTracker(announce, err.Error())
		}
		sres, err := request(pkt, stid, actionScrape)
		if err != nil {
			return failTracker(announce, err.Error())
		}
		counts, err := parseScrapeResponse(sres, batch)
		if err != nil {
			return failTracker(announce, err.Error())
		}
		for h, c := range counts {
			out[h] = c
		}
	}
	return &TrackerScrape{Tracker: announce, OK: true, Counts: out}
}
