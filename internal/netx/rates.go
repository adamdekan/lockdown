package netx

import (
	"sync"

	"golang.org/x/time/rate"
)

// Rates limits attempts per network, so that a stranger can't lock others out.
type Rates struct {
	Every float64 // per second
	Burst int     // at once
	mu    sync.Mutex
	by    map[string]*rate.Limiter
}

const maxRates = 10000

func (r *Rates) Allow(who string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.by[who]
	if l == nil {
		if len(r.by) >= maxRates {
			for k, x := range r.by {
				if x.Tokens() >= float64(r.Burst) {
					delete(r.by, k)
				}
			}
			if len(r.by) >= maxRates {
				return false
			}
		}
		if r.by == nil {
			r.by = map[string]*rate.Limiter{}
		}
		l = rate.NewLimiter(rate.Limit(r.Every), r.Burst)
		r.by[who] = l
	}
	return l.Allow()
}
