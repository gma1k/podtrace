package tracer

import (
	"go.uber.org/zap"

	"github.com/gma1k/podtrace/internal/logger"
)

const (
	dnsNamePressureMapName = "dns_name_pressure"
	dnsResolvedCgroupFloor = 1024
	dnsNamePressureEvery   = 5
)

// dnsNameStores are the hostname caches, indexed as the BPF
// DNS_NAME_PRESSURE_* keys.
var dnsNameStores = [...]string{"dns_resolved", "dns_resolved6"}

// dnsNameOccupancy is how full one hostname cache is.
type dnsNameOccupancy struct {
	entries  uint32
	capacity uint32
	known    bool
}

// underPressure reports whether the cache is at least three quarters full,
// the point where a cgroup with many names starts to replace its own older
// names rather than let the map evict other cgroups' names.
func (o dnsNameOccupancy) underPressure() bool {
	return o.known && o.capacity > 0 && uint64(o.entries)*4 >= uint64(o.capacity)*3
}

type dnsNamePressureFlags interface {
	Put(key, value any) error
}

// refreshDNSNamePressure counts the hostname caches every
// dnsNamePressureEvery sweeps and tells both writers, the kernel and the
// payload decoder, which caches are nearly full.
func (t *Tracer) refreshDNSNamePressure() {
	if t.collection == nil || t.dnsNamePressureSweeps.Add(1)%dnsNamePressureEvery != 1 {
		return
	}
	flags := t.collection.Maps[dnsNamePressureMapName]
	if flags == nil {
		return
	}
	var occupancy [len(dnsNameStores)]dnsNameOccupancy
	for family, name := range dnsNameStores {
		if m := t.collection.Maps[name]; m != nil {
			entries, ok := countMapEntries(m)
			occupancy[family] = dnsNameOccupancy{entries: entries, capacity: m.MaxEntries(), known: ok}
		}
	}
	t.applyDNSNamePressure(flags, occupancy)
}

func (t *Tracer) applyDNSNamePressure(flags dnsNamePressureFlags, occupancy [len(dnsNameStores)]dnsNameOccupancy) {
	for family, o := range occupancy {
		if !o.known {
			continue
		}
		under := o.underPressure()
		var flag uint32
		if under {
			flag = 1
		}
		if err := flags.Put(uint32(family), flag); err != nil {
			logger.Debug("Writing the DNS hostname cache pressure flag failed",
				zap.String("map", dnsNameStores[family]), zap.Error(err))
			continue
		}
		t.dnsNames.setPressure(family, under)
		if t.dnsNamePressure[family].Swap(under) == under {
			continue
		}
		if under {
			logger.Info("DNS hostname cache is nearly full; pods with many names now keep only their newest",
				zap.String("map", dnsNameStores[family]), zap.Uint32("entries", o.entries),
				zap.Uint32("capacity", o.capacity), zap.Int("names_kept_per_cgroup", dnsResolvedCgroupFloor))
		} else {
			logger.Info("DNS hostname cache pressure has cleared",
				zap.String("map", dnsNameStores[family]), zap.Uint32("entries", o.entries))
		}
	}
}
