package trust

import (
	"fmt"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
)

// What one node has to do in a large network. go test -bench Fold ./internal/trust
func BenchmarkFold(b *testing.B) {
	for _, n := range []int{100, 1000, 5000} {
		b.Run(fmt.Sprint(n, "-nodes"), func(b *testing.B) {
			t := &testing.T{}
			w := newWorld(t)
			w.policy(1)
			for i := range n {
				w.node("human", fmt.Sprintf("pc-%d", i), fmt.Sprintf("u%d@x.test", i), nil, func(_ *Delegation, n *Node) {
					for i := 1; policy.VIPRange4.Contains(n.IP4); i++ {
						n.IP4 = PickIP4(n.ID, i)
					}
				})
			}
			start := time.Now()
			if got := len(w.l.State().Nodes); got != n {
				b.Fatal(got)
			}
			b.ReportMetric(float64(time.Since(start).Milliseconds()), "ms-first")
			b.ResetTimer()
			for range b.N {
				w.l.fold()
			}
		})
	}
}
