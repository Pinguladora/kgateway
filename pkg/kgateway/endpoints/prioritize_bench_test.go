package endpoints

import (
	"fmt"
	"testing"

	"github.com/kgateway-dev/kgateway/v2/pkg/pluginsdk/ir"
)

// BenchmarkPrioritizeEndpoints measures building a per-client ClusterLoadAssignment
// for a backend with many endpoints spread across localities, the common no-priority
// path used for every client of a backend on any endpoint change.
func BenchmarkPrioritizeEndpoints(b *testing.B) {
	const localities = 3
	ucc := ir.NewUniquelyConnectedClient("role", "ns",
		map[string]string{"app": "role"}, ir.PodLocality{Region: "r1", Zone: "z1"})
	for _, n := range []int{100, 1000, 5000} {
		eps := ir.NewEndpointsForBackend(
			ir.NewBackendObjectIR(ir.ObjectSource{Kind: "Service", Namespace: "ns", Name: "svc"}, 80, "", ""))
		for i := 0; i < n; i++ {
			loc := ir.PodLocality{Region: "r1", Zone: fmt.Sprintf("z%d", i%localities)}
			eps.Add(loc, prioritizeTestEndpoint(loc, i))
		}
		inputs := EndpointsInputs{EndpointsForBackend: *eps}
		b.Run(fmt.Sprintf("endpoints=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = PrioritizeEndpoints(nil, ucc, inputs)
			}
		})
	}
}
