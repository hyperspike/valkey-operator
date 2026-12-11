package controller

import (
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

func TestNormalizePersistence(t *testing.T) {
	if normalizePersistence(nil) != nil {
		t.Error("nil spec must stay nil")
	}
	tests := []struct {
		name string
		in   hyperv1.PersistenceSpec
		want persistenceConfig
	}{
		{"empty is rdb", hyperv1.PersistenceSpec{}, persistenceConfig{save: "900 1 300 10 60 10000", fsync: "everysec"}},
		{"none", hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceNone}, persistenceConfig{fsync: "everysec"}},
		{"rdb rules", hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceRDB, RDB: &hyperv1.RDBSpec{SaveRules: []string{"60 1"}}},
			persistenceConfig{save: "60 1", fsync: "everysec"}},
		{"aof", hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceAOF}, persistenceConfig{appendOnly: true, fsync: "everysec"}},
		{"aof always", hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceAOF, AOF: &hyperv1.AOFSpec{Fsync: "always"}},
			persistenceConfig{appendOnly: true, fsync: "always"}},
		{"both", hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceRDBAndAOF},
			persistenceConfig{save: "900 1 300 10 60 10000", appendOnly: true, fsync: "everysec"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := normalizePersistence(&tt.in)
			if got := persistenceConfigFor(n); got != tt.want {
				t.Errorf("config = %+v, want %+v", got, tt.want)
			}
			if again := normalizePersistence(n); !slices.Equal(ruleList(again), ruleList(n)) || again.Mode != n.Mode {
				t.Errorf("normalize is not idempotent: %+v vs %+v", again, n)
			}
		})
	}
	// Normalizing must not alias the caller's rules or the defaults.
	n := normalizePersistence(&hyperv1.PersistenceSpec{})
	n.RDB.SaveRules[0] = "1 1"
	if defaultSaveRules[0] != "900 1" {
		t.Error("normalizePersistence aliased defaultSaveRules")
	}
}

func ruleList(p *hyperv1.PersistenceSpec) []string {
	if p.RDB == nil {
		return nil
	}
	return p.RDB.SaveRules
}

func TestPersistenceNilIsLegacy(t *testing.T) {
	want := persistenceConfig{save: "900 1 300 10 60 10000", fsync: "everysec"}
	if got := persistenceConfigFor(nil); got != want {
		t.Errorf("nil config = %+v, want %+v", got, want)
	}
}

func TestPersistenceSettingsPhases(t *testing.T) {
	rdb := persistenceConfig{save: "900 1", fsync: "everysec"}
	aof := persistenceConfig{appendOnly: true, fsync: "everysec"}
	none := persistenceConfig{fsync: "everysec"}
	tests := []struct {
		name          string
		from, to      persistenceConfig
		enable, disab [][2]string
	}{
		{"rdb to aof keeps snapshots until phase two", rdb, aof,
			[][2]string{{"appendonly", "yes"}}, [][2]string{{"save", ""}}},
		{"aof to rdb keeps the AOF until phase two", aof, rdb,
			[][2]string{{"save", "900 1"}}, [][2]string{{"appendonly", "no"}}},
		{"rdb to none", rdb, none, nil, [][2]string{{"save", ""}}},
		{"none to rdb", none, rdb, [][2]string{{"save", "900 1"}}, nil},
		{"fsync change", aof, persistenceConfig{appendOnly: true, fsync: "always"},
			[][2]string{{"appendfsync", "always"}}, nil},
		{"no change", rdb, rdb, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := enableSettings(tt.from, tt.to); !slices.Equal(got, tt.enable) {
				t.Errorf("enable = %v, want %v", got, tt.enable)
			}
			if got := disableSettings(tt.from, tt.to); !slices.Equal(got, tt.disab) {
				t.Errorf("disable = %v, want %v", got, tt.disab)
			}
			// Phase one never turns anything off.
			for _, kv := range enableSettings(tt.from, tt.to) {
				if kv[1] == "" || kv[1] == "no" {
					t.Errorf("enable turns off %v", kv)
				}
			}
		})
	}
}

func TestRenderValkeyConfPersistence(t *testing.T) {
	render := func(status *hyperv1.PersistenceSpec, spec *hyperv1.PersistenceSpec) string {
		t.Helper()
		vk := &hyperv1.Valkey{
			ObjectMeta: metav1.ObjectMeta{Name: "test"},
			Spec:       hyperv1.ValkeySpec{Persistence: spec},
			Status:     hyperv1.ValkeyStatus{Persistence: status},
		}
		conf, err := resources.ValkeyConf(vk, persistenceConf(vk))
		if err != nil {
			t.Fatal(err)
		}
		return conf
	}
	expect := func(conf string, lines ...string) {
		t.Helper()
		for _, l := range lines {
			if !strings.Contains(conf, "\n"+l+"\n") {
				t.Errorf("valkey.conf is missing %q", l)
			}
		}
	}

	// Clusters that never set persistence keep the historical directives.
	expect(render(nil, nil), "save 900 1 300 10 60 10000", "appendonly no", "appendfsync everysec")

	// valkey.conf follows status, not spec, until the switch is done.
	aof := normalizePersistence(&hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceAOF, AOF: &hyperv1.AOFSpec{Fsync: "always"}})
	expect(render(nil, aof), "save 900 1 300 10 60 10000", "appendonly no")
	expect(render(aof, aof), `save ""`, "appendonly yes", "appendfsync always")

	none := normalizePersistence(&hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceNone})
	expect(render(none, none), `save ""`, "appendonly no")

	both := normalizePersistence(&hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceRDBAndAOF,
		RDB: &hyperv1.RDBSpec{SaveRules: []string{"60 1", "10 100"}}})
	expect(render(both, both), "save 60 1 10 100", "appendonly yes", "appendfsync everysec")
}

func TestSpecFromLive(t *testing.T) {
	tests := []struct {
		live persistenceConfig
		want hyperv1.PersistenceSpec
	}{
		{persistenceConfig{save: "900 1 300 10 60 10000", fsync: "everysec"},
			hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceRDB}},
		{persistenceConfig{save: "60 1", fsync: "always"},
			hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceRDB, RDB: &hyperv1.RDBSpec{SaveRules: []string{"60 1"}}}},
		{persistenceConfig{appendOnly: true, fsync: "always"},
			hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceAOF, AOF: &hyperv1.AOFSpec{Fsync: "always"}}},
		{persistenceConfig{save: "3600 1", appendOnly: true, fsync: "everysec"},
			hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceRDBAndAOF, RDB: &hyperv1.RDBSpec{SaveRules: []string{"3600 1"}}}},
		{persistenceConfig{fsync: "everysec"}, hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceNone}},
	}
	for _, tt := range tests {
		got := specFromLive(tt.live)
		if want := normalizePersistence(&tt.want); !equality.Semantic.DeepEqual(got, want) {
			t.Errorf("specFromLive(%+v) = %s, want %s", tt.live, modeName(got), modeName(want))
		}
		// Seeding status from a node must render the directives it runs.
		if c := persistenceConfigFor(got); c.save != tt.live.save || c.appendOnly != tt.live.appendOnly ||
			(c.appendOnly && c.fsync != tt.live.fsync) {
			t.Errorf("round trip of %+v gives %+v", tt.live, c)
		}
	}
}

func TestNeedsSnapshot(t *testing.T) {
	for mode, want := range map[hyperv1.PersistenceMode]bool{
		hyperv1.PersistenceNone:      true,
		hyperv1.PersistenceRDB:       true,
		hyperv1.PersistenceAOF:       false,
		hyperv1.PersistenceRDBAndAOF: false,
	} {
		if got := needsSnapshot(persistenceConfigFor(normalizePersistence(&hyperv1.PersistenceSpec{Mode: mode}))); got != want {
			t.Errorf("needsSnapshot(%s) = %v, want %v", mode, got, want)
		}
	}
}
