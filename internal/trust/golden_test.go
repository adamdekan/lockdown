package trust

import "testing"

// The iPhone app computes the same hash, see ios/LockdownKit/Tests.
func TestChallengeForOtherPrograms(t *testing.T) {
	e := &Envelope{Kind: KApproval, Payload: []byte(`{"a":1}`)}
	if c := b64.EncodeToString(e.Challenge("n1")); c != "DsLioq__Ck2ELfhIIqVftU1Bk87rFIulb-M7S-HwU58" {
		t.Error(c)
	}
}
