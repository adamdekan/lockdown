package policy

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Recordings says how long recordings of sessions are kept. Without it they are
// kept forever. The gateway that made a recording has it deleted when its time
// is over and signs a record of that. Nobody can have it deleted earlier.
type Recordings struct {
	Keep       Days            `json:"keep" yaml:"keep"`
	ByResource map[string]Days `json:"by_resource,omitempty" yaml:"by_resource"`
	Hold       []string        `json:"hold,omitempty" yaml:"hold"` // sessions to keep until they are taken off this list
}

// Days is a Duration that can also be written as "180d".
type Days time.Duration

func (d Days) MarshalJSON() ([]byte, error)  { return Duration(d).MarshalJSON() }
func (d *Days) UnmarshalJSON(b []byte) error { return (*Duration)(d).UnmarshalJSON(b) }
func (d Days) D() time.Duration              { return time.Duration(d) }
func (d *Days) UnmarshalYAML(n *yaml.Node) error {
	if s, ok := strings.CutSuffix(n.Value, "d"); ok {
		v, err := strconv.ParseUint(s, 10, 16)
		*d = Days(time.Duration(v) * 24 * time.Hour)
		return err
	}
	return (*Duration)(d).UnmarshalYAML(n)
}

func (d Days) MarshalYAML() (any, error) {
	if n := d.D() / (24 * time.Hour); n > 0 && d.D()%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", n), nil
	}
	return Duration(d).MarshalYAML()
}

func (r *Recordings) check() error {
	if r.Keep.D() < time.Minute {
		return errors.New("recordings: keep is required, for example 180d")
	}
	for n, k := range r.ByResource {
		if !ValidName(n) {
			return fmt.Errorf("recordings: bad resource name %q", n)
		}
		if k.D() < time.Minute {
			return fmt.Errorf("recordings: %s is kept too short", n)
		}
	}
	for _, h := range r.Hold {
		if len(h) < 16 || strings.ContainsAny(h, " /") {
			return fmt.Errorf("recordings: hold needs the id of a session, not %q", h)
		}
	}
	return nil
}

// KeepRecording returns how long to keep the recording of a session with this
// resource, and false when it is kept without end.
func (d *Doc) KeepRecording(session, resource string) (time.Duration, bool) {
	if d.Recordings == nil || slices.Contains(d.Recordings.Hold, session) {
		return 0, false
	}
	if k, ok := d.Recordings.ByResource[resource]; ok {
		return k.D(), true
	}
	return d.Recordings.Keep.D(), true
}

// KeepAtLeast is how long every recording is kept, whatever it shows.
func (d *Doc) KeepAtLeast() (time.Duration, bool) {
	if d.Recordings == nil {
		return 0, false
	}
	k := d.Recordings.Keep
	for _, x := range d.Recordings.ByResource {
		k = min(k, x)
	}
	return k.D(), true
}
