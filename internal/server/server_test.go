package server

import (
	"testing"

	"github.com/thomashendersen5-spec/kawal/internal/model"
)

func TestIsBaselineEvent(t *testing.T) {
	ev := func(data map[string]any) *model.Event {
		return &model.Event{Type: "process_start", Data: data}
	}
	cases := []struct {
		name string
		ev   *model.Event
		want bool
	}{
		{"proses awal", ev(map[string]any{"process": map[string]any{"initial": true, "name": "a.exe"}}), true},
		{"proses baru", ev(map[string]any{"process": map[string]any{"initial": false, "name": "a.exe"}}), false},
		{"proses tanpa flag", ev(map[string]any{"process": map[string]any{"name": "a.exe"}}), false},
		{"autorun awal", ev(map[string]any{"autorun": map[string]any{"initial": true, "name": "X"}}), true},
		{"autorun baru", ev(map[string]any{"autorun": map[string]any{"initial": false, "name": "X"}}), false},
		{"file change", ev(map[string]any{"file": map[string]any{"initial": true}}), false},
		{"data kosong", ev(map[string]any{}), false},
		{"data nil", &model.Event{Type: "process_start"}, false},
		{"section bukan map", ev(map[string]any{"process": "bukan-map"}), false},
	}
	for _, c := range cases {
		if got := isBaselineEvent(c.ev); got != c.want {
			t.Errorf("%s: isBaselineEvent = %v, ingin %v", c.name, got, c.want)
		}
	}
}
