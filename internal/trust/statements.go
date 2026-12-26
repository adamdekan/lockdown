package trust

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
)

// Statement kinds. Ephemeral kinds may be deleted by the control server; for
// all others a missing or withheld item never undoes what a node already saw.
const (
	KGenesis    = "genesis"
	KAuthority  = "authority"
	KPolicy     = "policy"
	KDelegation = "delegation"
	KNode       = "node"
	KRevoke     = "revoke"
	KSecret     = "secret"
	KRequest    = "request"
	KApproval   = "approval"
	KTask       = "task"
	KPresence   = "presence"
	KSSO        = "sso"
	KKeyOffer   = "keyoffer"
)

type Admin struct {
	Name      string `json:"name"`
	Key       string `json:"key"`
	Recipient string `json:"recipient"` // break-glass recovery recipient for secrets
	// With security keys, a signature of Key counts only together with one of theirs.
	SecurityKeys []policy.SecurityKey `json:"security_keys,omitempty"`
}

// Authority lists who may sign and how many must agree. Epoch 0 is the genesis;
// each later epoch must be signed by a quorum of the one before it.
type Authority struct {
	Name      string    `json:"name"`
	Epoch     int64     `json:"epoch"`
	Prev      string    `json:"prev,omitempty"`
	Threshold int       `json:"threshold"`
	Admins    []Admin   `json:"admins"`
	Created   time.Time `json:"created"`
	Nonce     string    `json:"nonce,omitempty"`
	Range4    string    `json:"range4,omitempty"` // only the first one counts, see Addrs
	Needs     int       `json:"needs,omitempty"`  // lowest policy.Format that knows all of this
}

func (a *Authority) Keys() []string {
	k := make([]string, len(a.Admins))
	for i := range a.Admins {
		k[i] = a.Admins[i].Key
	}
	return k
}

// Check tells whether nodes would take this authority.
func (a *Authority) Check() error { return a.check() }

func (a *Authority) check() error {
	seen := map[string]bool{}
	for _, ad := range a.Admins {
		if _, err := parsePub(ad.Key); err != nil || seen[ad.Key] {
			return errors.New("bad or duplicate admin key")
		}
		seen[ad.Key] = true
	}
	if a.Threshold < 1 || a.Threshold > len(a.Admins) {
		return errors.New("threshold out of range")
	}
	return a.checkKeys()
}

// Delegation lets the holder of Key enroll nodes, only with these properties.
type Delegation struct {
	ID        string        `json:"id"`
	Key       string        `json:"key"`
	Kind      string        `json:"kind"` // human agent service gateway relay
	User      string        `json:"user,omitempty"`
	Name      string        `json:"name,omitempty"` // exact name or prefix*
	Tags      []string      `json:"tags,omitempty"`
	MaxUses   int           `json:"max_uses"`
	NodeTTL   time.Duration `json:"node_ttl"`
	NotBefore time.Time     `json:"not_before"`
	NotAfter  time.Time     `json:"not_after"`
}

func (d *Delegation) NameOK(n string) bool {
	if d.Name == "" {
		return true
	}
	if p, ok := strings.CutSuffix(d.Name, "*"); ok {
		return strings.HasPrefix(n, p)
	}
	return n == d.Name
}

// Node is a node identity, signed by the delegation key and by its own key.
type Node struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Kind       string     `json:"kind"`
	User       string     `json:"user,omitempty"`
	Tags       []string   `json:"tags,omitempty"`
	SignKey    string     `json:"sign_key"`
	WGKey      string     `json:"wg_key"`
	Recipient  string     `json:"recipient"`
	ApproveKey string     `json:"approve_key,omitempty"` // humans: passphrase protected
	SSHHostKey string     `json:"ssh_host_key,omitempty"`
	IP4        netip.Addr `json:"ip4"`
	IP6        netip.Addr `json:"ip6"`
	Delegation string     `json:"delegation"`
	NotBefore  time.Time  `json:"not_before"`
	NotAfter   time.Time  `json:"not_after"`
}

func (n *Node) HasTag(t string) bool {
	for _, x := range n.Tags {
		if x == t {
			return true
		}
	}
	return false
}

type Revocation struct {
	ID     string    `json:"id"`
	Kind   string    `json:"kind"`          // node delegation user agent task approval login
	Key    string    `json:"key,omitempty"` // the phone key that signs it
	Target string    `json:"target"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// Secret is an encrypted credential version.
type Secret struct {
	Name       string            `json:"name"`
	Version    int64             `json:"version"`
	State      string            `json:"state"` // active or pending (rotation in progress)
	Meta       map[string]string `json:"meta,omitempty"`
	Ciphertext []byte            `json:"ciphertext"`
	Recipients []string          `json:"recipients"`
	By         string            `json:"by"` // node id or admin key
	Created    time.Time         `json:"created"`
}

func (s *Secret) ItemID() string { return SecretID(s.Name, s.Version) }
func SecretID(name string, v int64) string {
	return fmt.Sprintf("%s@%d", name, v)
}

// SecretData is the plaintext. Name and version are repeated inside so that a
// ciphertext cannot be moved to another record.
type SecretData struct {
	Name    string            `json:"name"`
	Version int64             `json:"version"`
	Fields  map[string]string `json:"fields"`
}

type Request struct {
	ID       string        `json:"id"`
	Node     string        `json:"node"`
	Resource string        `json:"resource"`
	Action   string        `json:"action"`
	Op       string        `json:"op,omitempty"`     // digest of the exact operation
	Sealed   []byte        `json:"sealed,omitempty"` // RequestText for approvers and requester only
	Window   time.Duration `json:"window"`
	Created  time.Time     `json:"created"`
	Via      string        `json:"via,omitempty"` // gateway that filed it for the node
}

// RequestText is what an approver reads. It can contain commands or SQL, so it
// is encrypted and the control server never sees it.
type RequestText struct {
	Summary string `json:"summary"`
	Reason  string `json:"reason,omitempty"`
}

type Approval struct {
	ID          string    `json:"id"`
	Request     string    `json:"request"`
	RequestHash string    `json:"request_hash"`
	Approve     bool      `json:"approve"`
	Node        string    `json:"node,omitempty"`
	Key         string    `json:"key,omitempty"` // instead of Node: the phone key that alone signs it
	Comment     string    `json:"comment,omitempty"`
	Created     time.Time `json:"created"`
	NotAfter    time.Time `json:"not_after"`
}

// Task is a purpose and time bound mandate a sponsor gives to an agent.
type Task struct {
	ID        string    `json:"id"`
	Agent     string    `json:"agent"`
	Node      string    `json:"node"` // sponsor's node
	Purpose   string    `json:"purpose"`
	Resources []string  `json:"resources"`
	Created   time.Time `json:"created"`
	NotAfter  time.Time `json:"not_after"`
}

type Presence struct {
	Node      string           `json:"node"`
	Endpoints []netip.AddrPort `json:"endpoints,omitempty"`
	Relay     string           `json:"relay,omitempty"`
	Disco     string           `json:"disco"` // curve25519, per boot
	KEM       []byte           `json:"kem"`   // ML-KEM-768 encapsulation key, rotated
	OS        string           `json:"os,omitempty"`
	Version   string           `json:"version,omitempty"`
	Reads     int              `json:"reads,omitempty"`  // highest policy format, see policy.Format
	Behind    bool             `json:"behind,omitempty"` // can't read the policy and gives no access, others are to be preferred
	At        time.Time        `json:"at"`
}

// SSO carries an OIDC ID token whose nonce commits to the node key.
type SSO struct {
	Node    string    `json:"node"`
	IDToken string    `json:"id_token"`
	At      time.Time `json:"at"`
}

// SSONonce binds an identity provider login to one node.
func SSONonce(net, signKey string) string {
	return NodeID("sso " + net + " " + signKey)
}

func decode[T any](e *Envelope) (*T, error) {
	v := new(T)
	return v, json.Unmarshal(e.Payload, v)
}

// Decode unpacks a payload without verifying it.
func Decode[T any](e *Envelope) (*T, error) { return decode[T](e) }

// ItemID computes the storage id from the payload, so an item can never be
// filed under a name it does not carry.
func ItemID(e *Envelope) (string, error) {
	var p struct {
		ID      string `json:"id"`
		Node    string `json:"node"`
		Name    string `json:"name"`
		Epoch   int64  `json:"epoch"`
		Version int64  `json:"version"`
	}
	switch e.Kind {
	case KGenesis:
		return "0", nil
	case KNode, KDelegation, KRevoke, KRequest, KApproval, KTask, KPresence, KSSO, KKeyOffer, KSecret, KAuthority, KPolicy:
	default:
		return "", fmt.Errorf("unknown statement kind %q", e.Kind)
	}
	if e.Kind == KPresence { // version is a string here
		v, err := decode[Presence](e)
		if err != nil {
			return "", err
		}
		p.Node = v.Node
	} else if err := json.Unmarshal(e.Payload, &p); err != nil {
		return "", err
	}
	id := p.ID
	switch e.Kind {
	case KAuthority, KPolicy:
		id = fmt.Sprintf("%010d", p.Epoch)
	case KSecret:
		id = SecretID(p.Name, p.Version)
	case KPresence, KSSO:
		id = p.Node
	}
	if id == "" {
		return "", errors.New("statement without id")
	}
	return id, nil
}
