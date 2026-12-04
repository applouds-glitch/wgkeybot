// wgkeybot (not upstream).

package dnstun

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// ticketCache is the TLS session cache of requests through the tunnel. With
// a path it is kept in that file, so that the first request after the app
// restarts resumes the last session instead of a full handshake: with
// key.shadowgate.online a full one brings 3775 bytes down the tunnel, eight
// answers of 500 bytes, and a resumed one 369. On 2026-12-03 (Pixel,
// hotspot, the ten best resolvers) a cold session took 3.4 s at the median
// with a full handshake and about 3 s resumed. Caddy's tickets are good for
// 7 days, but it rotates the keys that open them every 12 hours and keeps a
// few, so a ticket a couple of days old is turned down and the handshake is
// simply a full one, which brings the next ticket.
//
// The file holds the session's resumption secret, with which a resumed
// handshake passes as the server: it belongs in the app's private files.
type ticketCache struct {
	path string // "": memory only

	mu      sync.Mutex
	loaded  bool
	entries []ticketEntry // oldest first
}

type ticketEntry struct {
	key     string
	cs      *tls.ClientSessionState
	strikes int
}

// maxTickets bounds the file; the side channel talks to one host.
const maxTickets = 4

// ticketStrikes is how many failures in a row drop a ticket. crypto/tls drops
// it after any handshake that offered it and failed, but through the tunnel a
// handshake fails for want of answers far more often than for a bad ticket
// (a resumed handshake once took 1.8 s, a full one 7.9 s, and Side gives up
// on a request after a minute), and the retry is the one that most needs the
// ticket. A ticket the server really refuses costs one more attempt.
const ticketStrikes = 2

var (
	ticketCachesMu sync.Mutex
	ticketCaches   = map[string]*ticketCache{}
)

// ticketCacheFor is the process's cache for path: every session that names
// the same file shares one cache, and "" shares the memory-only one.
func ticketCacheFor(path string) *ticketCache {
	ticketCachesMu.Lock()
	defer ticketCachesMu.Unlock()
	c := ticketCaches[path]
	if c == nil {
		c = &ticketCache{path: path}
		ticketCaches[path] = c
	}
	return c
}

func (c *ticketCache) Get(key string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.load()
	if i := c.find(key); i >= 0 {
		return c.entries[i].cs, true
	}
	return nil, false
}

func (c *ticketCache) Put(key string, cs *tls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.load()
	i := c.find(key)
	if cs == nil {
		if i < 0 {
			return
		}
		if c.entries[i].strikes++; c.entries[i].strikes < ticketStrikes {
			return
		}
		c.entries = append(c.entries[:i], c.entries[i+1:]...)
		c.save()
		return
	}
	if i >= 0 {
		c.entries = append(c.entries[:i], c.entries[i+1:]...)
	}
	c.entries = append(c.entries, ticketEntry{key: key, cs: cs})
	if n := len(c.entries) - maxTickets; n > 0 {
		c.entries = c.entries[n:]
	}
	c.save()
}

func (c *ticketCache) find(key string) int {
	for i, e := range c.entries {
		if e.key == key {
			return i
		}
	}
	return -1
}

type ticketFile struct {
	Version int          `json:"v"`
	Tickets []ticketItem `json:"tickets"`
}

type ticketItem struct {
	Key    string `json:"key"`
	Ticket []byte `json:"ticket"`
	State  []byte `json:"state"`
}

// load reads the file once; a missing or unreadable file is an empty cache,
// and the next ticket overwrites it. c.mu is held.
func (c *ticketCache) load() {
	if c.loaded {
		return
	}
	c.loaded = true
	if c.path == "" {
		return
	}
	data, err := os.ReadFile(c.path)
	if err != nil {
		return
	}
	var f ticketFile
	if json.Unmarshal(data, &f) != nil || f.Version != 1 {
		return
	}
	for _, it := range f.Tickets {
		st, err := tls.ParseSessionState(it.State)
		if err != nil {
			continue
		}
		cs, err := tls.NewResumptionState(it.Ticket, st)
		if err != nil {
			continue
		}
		c.entries = append(c.entries, ticketEntry{key: it.Key, cs: cs})
	}
	if n := len(c.entries) - maxTickets; n > 0 {
		c.entries = c.entries[n:]
	}
}

// save writes the file whole and renames it into place, so a crash leaves
// the old file or the new one. It is best effort: without the file the next
// start makes a full handshake. c.mu is held.
func (c *ticketCache) save() {
	if c.path == "" {
		return
	}
	f := ticketFile{Version: 1, Tickets: []ticketItem{}}
	for _, e := range c.entries {
		ticket, st, err := e.cs.ResumptionState()
		if err != nil || st == nil {
			continue
		}
		state, err := st.Bytes()
		if err != nil {
			continue
		}
		f.Tickets = append(f.Tickets, ticketItem{Key: e.key, Ticket: ticket, State: state})
	}
	data, err := json.Marshal(f)
	if err != nil {
		return
	}
	_ = writeFileAtomic(c.path, data)
}

// writeFileAtomic writes through a temporary file, which CreateTemp makes 0600.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}
