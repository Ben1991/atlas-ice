package main

// The read-only token: a few numbers for another program, such as a bridge to Home
// Assistant or a small display. It opens the two addresses below and nothing else.
// Only counters go in: no address, and nothing an attacker wrote.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
)

// readToken guards h with the token made by `atlas-ice token new`. The dashboard password
// does not open it: whoever has that does not need it. Without a token it does not exist.
func (b *brain) readToken(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		want, err := hex.DecodeString(b.cfg.ReadTokenHash)
		if err != nil || len(want) != sha256.Size {
			http.NotFound(w, r)
			return
		}
		t, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		got := sha256.Sum256([]byte(t))
		if subtle.ConstantTimeCompare(got[:], want) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ATLAS ICE"`)
			http.Error(w, "Access denied", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "Read only", http.StatusMethodNotAllowed)
			return
		}
		h(w, r)
	}
}

func (b *brain) bridgeRoutes(mux *http.ServeMux) {
	send := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/api/bridge/v1/state", b.readToken(func(w http.ResponseWriter, r *http.Request) {
		type hits struct {
			Hits int `json:"hits"`
		}
		b.mu.Lock()
		decoys := make(map[string]hits, len(b.S.Decoys))
		for id, d := range b.S.Decoys {
			decoys[id] = hits{d.Hits}
		}
		out := map[string]any{"now": b.nowOpen(), "seconds": b.S.Seconds, "bans": b.S.Bans, "ai": b.S.AI,
			"community": b.S.Community, "stages": b.S.Stages, "decoys": decoys}
		b.mu.Unlock()
		send(w, out)
	}))
	mux.HandleFunc("/api/bridge/v1/timelapse", b.readToken(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.tlTrim()
		n := len(b.tl)
		b.mu.Unlock()
		send(w, map[string]int{"attacks_7d": n})
	}))
}
