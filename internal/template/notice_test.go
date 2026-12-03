package template

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/agardenat/clotr/internal/tools"
)

const noticeYAML = "name: x\ndescription: d\nscript: x.star\n"

const noticeStar = `
notice("au chargement")

def f(args):
    notice("document\n  trouvé : A")
    notice(" ")
    notice("x" * 400)
    parallel(lambda x: notice(x), ["en parallèle"])
    return "ok"

tool(name = "t", description = "d", schema = {"type": "object"}, fn = f)
`

func TestNotice(t *testing.T) {
	in, err := NewInstance("i", writeTemplate(t, noticeYAML, noticeStar), nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	in.Notice = func(task, msg string) { got = append(got, task+"|"+msg) }
	if err := in.ensure(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("message au chargement : %q", got)
	}
	ctx := tools.WithCaller(context.Background(), tools.Caller{Task: "t1"})
	i := slices.IndexFunc(in.Tools(), func(x tools.Tool) bool { return x.Name() == "i_t" })
	if i < 0 {
		t.Fatal("outil absent")
	}
	if _, err := in.Tools()[i].Call(ctx, json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	want := []string{"t1|document trouvé : A", "t1|" + strings.Repeat("x", maxNotice) + "…", "t1|en parallèle"}
	if !slices.Equal(got, want) {
		t.Fatalf("messages : %q", got)
	}
	in.Notice = nil
	if _, err := in.Tools()[i].Call(ctx, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("sans affichage : %v", err)
	}
}
