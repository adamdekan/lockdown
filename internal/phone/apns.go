package phone

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// appToken is how the iPhone app names itself to the push service.
var appToken = regexp.MustCompile(`^apns:[0-9a-f]{64,200}$`)

// apns wakes the iPhone app. Unlike a page on the home screen, an app needs a
// key from its publisher's developer account.
type apns struct {
	KeyFile string `json:"key_file"` // the .p8 file, relative to this one
	KeyID   string `json:"key_id"`
	Team    string `json:"team_id"`
	Topic   string `json:"bundle_id"`
	Sandbox bool   `json:"sandbox"` // for builds that Xcode installs

	key   *ecdsa.PrivateKey
	host  string
	mu    sync.Mutex
	token string
	made  time.Time
}

func newAPNs(file string) (*apns, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	a := &apns{host: "https://api.push.apple.com"}
	if err := json.Unmarshal(b, a); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if a.KeyFile == "" || a.KeyID == "" || a.Team == "" || a.Topic == "" {
		return nil, fmt.Errorf("%s: key_file, key_id, team_id and bundle_id are required", file)
	}
	if a.Sandbox {
		a.host = "https://api.sandbox.push.apple.com"
	}
	if !filepath.IsAbs(a.KeyFile) {
		a.KeyFile = filepath.Join(filepath.Dir(file), a.KeyFile)
	}
	if b, err = os.ReadFile(a.KeyFile); err != nil {
		return nil, err
	}
	bad := errors.New("the key for Apple's push service is not a P-256 key in PKCS #8")
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, bad
	}
	k, err := x509.ParsePKCS8PrivateKey(p.Bytes)
	if err != nil {
		return nil, bad
	}
	var ok bool
	if a.key, ok = k.(*ecdsa.PrivateKey); !ok || a.key.Curve != elliptic.P256() {
		return nil, bad
	}
	return a, nil
}

// message says only that something waits.
func (a *apns) message(ctx context.Context, device string) (*http.Request, error) {
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if now.Sub(a.made) > 40*time.Minute { // Apple wants a new one every 20 to 60 minutes
		t, err := jwt(a.key, map[string]any{"kid": a.KeyID}, map[string]any{"iss": a.Team, "iat": now.Unix()})
		if err != nil {
			return nil, err
		}
		a.token, a.made = t, now
	}
	body := `{"aps":{"alert":{"title":"Lockdown","body":"Something waits for your decision."},"sound":"default"}}`
	req, err := http.NewRequestWithContext(ctx, "POST", a.host+"/3/device/"+device, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Apns-Topic", a.Topic)
	req.Header.Set("Apns-Push-Type", "alert")
	req.Header.Set("Apns-Priority", "10")
	req.Header.Set("Apns-Expiration", strconv.FormatInt(now.Add(30*time.Minute).Unix(), 10))
	return req, nil
}
