package main

import (
	"slices"
	"testing"

	"github.com/agardenat/clotr/internal/progress"
)

type noticeSink struct{ lines []string }

func (s *noticeSink) Emit(e progress.Event) {
	s.lines = append(s.lines, e.Kind+"|"+e.Task+"|"+e.Detail)
}

func TestNoticeShownOncePerTurn(t *testing.T) {
	rt := &app{}
	first, second := &noticeSink{}, &noticeSink{}
	show := rt.notice("docs", false)
	var ev progress.Sink = first
	rt.events.Store(&ev)
	show("t1", "document trouvé")
	show("t2", "document trouvé")
	show("t1", "autre document trouvé")
	var next progress.Sink = second
	rt.events.Store(&next)
	show("t1", "document trouvé")
	if want := []string{"notice|t1|document trouvé", "notice|t1|autre document trouvé"}; !slices.Equal(first.lines, want) {
		t.Fatalf("premier tour : %q", first.lines)
	}
	if want := []string{"notice|t1|document trouvé"}; !slices.Equal(second.lines, want) {
		t.Fatalf("second tour : %q", second.lines)
	}
	hidden := rt.notice("docs", true)
	hidden("t1", "muet")
	if len(second.lines) != 1 {
		t.Fatalf("message affiché malgré quiet : %q", second.lines)
	}
}
