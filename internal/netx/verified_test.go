package netx

import "testing"

func TestVerified(t *testing.T) {
	for v, want := range map[any]bool{true: true, "true": true, false: false, "false": false, "": false, 1.0: false, nil: false} {
		if Verified(map[string]any{"email_verified": v}) != want {
			t.Error(v)
		}
	}
	if !Verified(map[string]any{}) {
		t.Error("a provider that says nothing")
	}
}
