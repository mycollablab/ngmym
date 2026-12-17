package api

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/upgrade"
)

// Upgrading ngmym itself from the web interface. The service only asks
// GitHub what is on offer and starts the helper; the helper (root, in a unit
// of its own) does the work. See package upgrade.

type updateOffer struct {
	Version   string `json:"version,omitempty"`
	Published int64  `json:"published,omitempty"`
	URL       string `json:"url,omitempty"`
	Newer     bool   `json:"newer"`
	Error     string `json:"error,omitempty"`
}

type updateView struct {
	Current   string `json:"current"`
	Build     string `json:"build"`   // full or lite
	Channel   string `json:"channel"` // the channel the installed build came from
	Supported bool   `json:"supported"`
	// Packaged: installed with apt. Upgrades then go through apt and only
	// numbered releases are on offer.
	Packaged bool   `json:"packaged"`
	Reason   string `json:"reason,omitempty"` // why it cannot be done from here
	// What GitHub offers, per channel; empty until a check was made.
	Offers  map[string]updateOffer `json:"offers"`
	Checked int64                  `json:"checked"`
	// The upgrade in progress, or how the last one went.
	Status *upgrade.Status `json:"status,omitempty"`
}

// updates remembers what GitHub offered, so that opening the page does not
// ask GitHub every time (it limits anonymous requests per address).
type updates struct {
	mu      sync.Mutex
	offers  map[string]updateOffer
	checked time.Time
}

func (u *updates) get(ctx context.Context, current string, force bool, now time.Time) (map[string]updateOffer, time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.offers != nil && !force && now.Sub(u.checked) < time.Hour {
		return u.offers, u.checked
	}
	offers := map[string]updateOffer{}
	for _, ch := range []string{upgrade.Stable, upgrade.Edge} {
		rel, err := upgrade.Latest(ctx, ch)
		if err != nil {
			offers[ch] = updateOffer{Error: err.Error()}
			continue
		}
		offers[ch] = updateOffer{Version: rel.Version, Published: rel.Published, URL: rel.URL, Newer: upgrade.Newer(current, rel)}
	}
	u.offers, u.checked = offers, now
	return offers, now
}

func (s *server) registerUpdate() {
	var cache updates
	view := func(r *http.Request, check, force bool) updateView {
		v := updateView{Current: s.Version, Build: "full", Channel: upgrade.ChannelOf(s.Version), Offers: map[string]updateOffer{}}
		if !analytics.Available {
			v.Build = "lite"
		}
		v.Supported, v.Reason = upgrade.Supported(r.Context())
		v.Packaged = upgrade.Packaged()
		if check {
			var at time.Time
			v.Offers, at = cache.get(r.Context(), s.Version, force, s.Now())
			v.Checked = at.Unix()
		}
		if st, ok := upgrade.ReadStatus(s.DataDir); ok {
			v.Status = &st
		}
		return v
	}

	// What runs here, what is on offer, and how the last upgrade went.
	// ?check=1 asks GitHub (at most once an hour); ?check=now asks again.
	s.mux.Handle("GET /api/v1/system/update", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		c := r.URL.Query().Get("check")
		writeJSON(w, http.StatusOK, view(r, c != "", c == "now"))
	}))

	// Start an upgrade to the newest build of a channel. It answers as soon
	// as the helper is started; the service restarts shortly after. Follow
	// it with the GET above.
	s.mux.Handle("POST /api/v1/system/update", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		var in struct {
			Channel string `json:"channel"`
		}
		if !decode(w, r, &in) {
			return
		}
		if !upgrade.ValidChannel(in.Channel) {
			writeError(w, http.StatusBadRequest, "channel must be stable or edge")
			return
		}
		if upgrade.Packaged() && in.Channel != upgrade.Stable {
			writeError(w, http.StatusConflict, upgrade.ErrPackagedEdge.Error())
			return
		}
		if ok, why := upgrade.Supported(r.Context()); !ok {
			writeError(w, http.StatusConflict, "this server cannot be upgraded from here: "+why)
			return
		}
		if st, ok := upgrade.ReadStatus(s.DataDir); ok && st.State == "running" && s.Now().Unix()-st.Started < 15*60 {
			writeError(w, http.StatusConflict, "an upgrade is already running")
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "upgrade", "system", 0, map[string]string{"channel": in.Channel, "from": s.Version})
		if err := upgrade.Start(r.Context(), in.Channel); err != nil {
			s.Log.Error("starting the upgrade failed", "err", err)
			writeError(w, http.StatusInternalServerError, "the upgrade could not be started: "+err.Error())
			return
		}
		s.Log.Info("upgrade started", "channel", in.Channel, "by", id.User.Email)
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
	}))
}
