package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreAndAnnex(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	s := Open(dir, 2)
	a := s.Add("t1", "prod_ssh_tail", `{"path":"/var/log/x"}`, "ligne 1\nligne 2", nil)
	b := s.Add("t2", "prod_api_get", `{}`, "", errors.New("HTTP 404"))
	if a != "E2.001" || b != "E2.002" {
		t.Fatalf("ids: %s %s", a, b)
	}
	data, err := os.ReadFile(filepath.Join(dir, a+".txt"))
	if err != nil || !strings.Contains(string(data), "outil: prod_ssh_tail") || !strings.HasSuffix(string(data), "ligne 1\nligne 2") {
		t.Fatalf("fichier: %q %v", data, err)
	}
	report := "Constat [E2.001], puis E2.001 et E9.999. Rien pour t1."
	annex := s.Annex(report, "Annexe", "inconnue", filepath.Base)
	if !strings.Contains(annex, "**E2.001** · t1 · `prod_ssh_tail`") || !strings.Contains(annex, "`E2.001.txt`") || !strings.Contains(annex, "**E9.999** : inconnue") || strings.Contains(annex, "E2.002") {
		t.Fatalf("annexe:\n%s", annex)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	list, err := Load(dir)
	if err != nil || len(list) != 2 || list[1].Error != "HTTP 404" {
		t.Fatalf("index: %+v %v", list, err)
	}
	re, err := Reopen(dir, 2)
	if err != nil || !strings.Contains(re.Annex("[E2.001]", "A", "x", filepath.Base), "`prod_ssh_tail`") || re.Len() != 2 {
		t.Fatalf("réouverture: %v", err)
	}
	if Open(dir, 1).Annex("rien", "A", "x", filepath.Base) != "" {
		t.Error("annexe sans citation")
	}
}

func TestReadTool(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "evidence"), 1)
	id := s.Add("t1", "prod_ssh_tail", `{}`, "a INFO\nb ERROR x\nc INFO\nd ERROR y", nil)
	tool := s.Tool()
	out, err := tool.Call(context.Background(), json.RawMessage(`{"id":"[`+id+`]","pattern":"ERROR"}`))
	if err != nil || !strings.Contains(out, "2 lignes sur 4") || !strings.Contains(out, "2: b ERROR x") || strings.Contains(out, "INFO") {
		t.Fatalf("pattern: %v\n%s", err, out)
	}
	out, err = tool.Call(context.Background(), json.RawMessage(`{"id":"`+id+`","offset":3,"lines":1}`))
	if err != nil || !strings.Contains(out, "3: c INFO") || strings.Contains(out, "d ERROR") {
		t.Fatalf("plage: %v\n%s", err, out)
	}
	out, err = tool.Call(context.Background(), json.RawMessage(`{"id":"`+id+`","exclude":"^(a|c) "}`))
	if err != nil || !strings.Contains(out, "2 lignes sur 4") || strings.Contains(out, "INFO") {
		t.Fatalf("exclude: %v\n%s", err, out)
	}
	out, err = tool.Call(context.Background(), json.RawMessage(`{"id":"`+id+`","pattern":"ERROR","exclude":"y$"}`))
	if err != nil || !strings.Contains(out, "1 lignes sur 4") || !strings.Contains(out, "2: b ERROR x") {
		t.Fatalf("pattern + exclude: %v\n%s", err, out)
	}
	if _, err := tool.Call(context.Background(), json.RawMessage(`{"id":"`+id+`","pattern":"^(?!a)"}`)); err == nil || !strings.Contains(err.Error(), "utiliser exclude") {
		t.Fatalf("lookahead: %v", err)
	}
	if _, err := tool.Call(context.Background(), json.RawMessage(`{"id":"E999"}`)); err == nil {
		t.Fatal("preuve inconnue acceptée")
	}
}

func TestImportAndSearchAcrossTurns(t *testing.T) {
	root := t.TempDir()
	t1 := Open(filepath.Join(root, "001", "evidence"), 1)
	id1 := t1.Add("t1", "prod_ssh_list", `{"host":"master1","path":"/var/log/app"}`, "f 1234567890 archive/app_queue.log", nil)
	t1.Add("t2", "prod_api_get", `{"path":"/clusters/x/services"}`, "{}", nil)
	if err := t1.Save(); err != nil {
		t.Fatal(err)
	}
	cur := Open(filepath.Join(root, "002", "evidence"), 2)
	if err := cur.Import(filepath.Join(root, "001", "evidence")); err != nil {
		t.Fatal(err)
	}
	if cur.Len() != 0 {
		t.Fatal("les preuves importées ne doivent pas compter dans le tour courant")
	}
	out, err := cur.SearchTool().Call(context.Background(), json.RawMessage(`{"terms":["app","master1","inexistant"],"content":"app_queue"}`))
	if err != nil || !strings.HasPrefix(out, "1 preuves correspondent (sur 2") || !strings.Contains(out, id1) {
		t.Fatalf("recherche: %v\n%s", err, out)
	}
	if out, err := cur.Tool().Call(context.Background(), json.RawMessage(`{"id":"`+id1+`"}`)); err != nil || !strings.Contains(out, "1234567890") {
		t.Fatalf("relecture d'un tour précédent: %v %s", err, out)
	}
	if !strings.Contains(cur.Annex("voir ["+id1+"]", "A", "x", filepath.Base), "prod_ssh_list") {
		t.Fatal("annexe sans la preuve du tour précédent")
	}
}

func TestBeginNextTurn(t *testing.T) {
	root := t.TempDir()
	s := Open("", 1)
	s.Begin(filepath.Join(root, "001"), 1)
	id1 := s.Add("t1", "k8s_list", "{}", "a", nil)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s.Begin(filepath.Join(root, "002"), 2)
	id2 := s.Add("direct", "k8s_list", "{}", "b", nil)
	if id1 != "E001" || id2 != "E2.001" || s.Len() != 1 || !s.Has(id1) {
		t.Fatalf("ids %s %s, len %d", id1, id2, s.Len())
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	list, err := Load(filepath.Join(root, "002"))
	if err != nil || len(list) != 1 || list[0].ID != id2 {
		t.Fatalf("index du tour 2: %+v %v", list, err)
	}
	if !strings.Contains(s.Annex("["+id1+"] ["+id2+"]", "A", "x", filepath.Base), "E001.txt") {
		t.Fatal("preuve du tour 1 absente de l'annexe")
	}
}

func TestWithContent(t *testing.T) {
	sess := t.TempDir()
	s1 := Open(filepath.Join(sess, "turns", "001", "evidence"), 1)
	a := s1.Add("t1", "prod_ssh_cat", `{"path":"/etc/x"}`, "clé = ```valeur```\nfin", nil)
	s2 := Open(filepath.Join(sess, "turns", "002", "evidence"), 2)
	b := s2.Add("t2", "prod_api_get", `{}`, "ok", nil)
	s2.Add("t3", "prod_api_get", `{}`, "non cité", nil)
	body := "Constat [" + a + "] et [" + b + "], [E9.999]."
	report := body + s2.Annex(body, "Annexe courte", "inconnue", filepath.Base)
	stripped, ok := StripAnnex(report, "Annexe courte")
	if !ok || stripped != body {
		t.Fatalf("annexe courte non retirée:\n%s", stripped)
	}
	out := WithContent(stripped, sess, "Annexe complète", "absente")
	if strings.Contains(out, "Annexe courte") || !strings.HasPrefix(out, body+"\n\n---\n\n## Annexe complète\n") {
		t.Fatalf("annexe courte non remplacée:\n%s", out)
	}
	if !strings.Contains(out, "### "+a+"\n\n````\n# "+a+"\n") || !strings.Contains(out, "clé = ```valeur```\nfin\n````\n") {
		t.Fatalf("preuve du tour 1:\n%s", out)
	}
	if !strings.Contains(out, "### "+b+"\n\n```\n") || strings.Contains(out, "non cité") || !strings.Contains(out, "**E9.999** : absente") {
		t.Fatalf("preuves:\n%s", out)
	}
	if WithContent("rien de cité", sess, "A", "x") != "rien de cité" {
		t.Fatal("rapport sans preuve modifié")
	}
}

func TestUnread(t *testing.T) {
	s := Open(t.TempDir(), 1)
	id := s.Add("t", "tool", "{}", strings.TrimSuffix(strings.Repeat("ligne\n", 300), "\n"), nil)
	short := s.Add("t", "tool", "{}", "a\nb\nc", nil)
	read := map[string]map[int]bool{}
	steps := []struct {
		args string
		want bool
	}{
		{`{"id":"` + id + `"}`, true},
		{`{"id":"` + id + `"}`, false},
		{`{"id":"[` + id + `]","offset":1,"lines":50}`, false},
		{`{"id":"` + id + `","offset":150,"lines":50}`, false},
		{`{"id":"` + id + `","offset":150,"lines":60}`, true},
		{`{"id":"` + id + `","pattern":"lig"}`, true},
		{`{"id":"` + id + `","pattern":"lig","offset":99}`, true},
		{`{"id":"` + id + `","pattern":"lig","offset":99}`, false},
		{`{"id":"` + id + `","pattern":"absent"}`, true},
		{`{"id":"` + id + `","pattern":"absent"}`, false},
		{`{"id":"` + short + `"}`, true},
		{`{"id":"` + short + `","offset":2}`, false},
		{`{"id":"` + short + `","offset":50}`, false},
		{`{"id":"E9.999"}`, false},
		{`pas du json`, false},
	}
	for i, c := range steps {
		if got := s.Unread(read, c.args); got != c.want {
			t.Errorf("%d %s: %v", i, c.args, got)
		}
	}
}

func TestReadBoundedByOutputLimit(t *testing.T) {
	s := Open(t.TempDir(), 1)
	s.MaxChars = 2000
	id := s.Add("t", "tool", "{}", strings.TrimSuffix(strings.Repeat(strings.Repeat("x", 90)+"\n", 300), "\n"), nil)
	out, err := s.Tool().Call(context.Background(), json.RawMessage(`{"id":"`+id+`","offset":84,"lines":300}`))
	if err != nil || len(out) > s.MaxChars || !strings.Contains(out, "suite : offset 100") {
		t.Fatalf("sortie non bornée (%d octets) : %.200s %v", len(out), out, err)
	}
	read := map[string]map[int]bool{}
	for i, c := range []struct {
		args string
		want bool
	}{
		{`{"id":"` + id + `","offset":84,"lines":300}`, true},
		{`{"id":"` + id + `","offset":100,"lines":300}`, true},
		{`{"id":"` + id + `","offset":116,"lines":300}`, true},
		{`{"id":"` + id + `","offset":100,"lines":10}`, false},
	} {
		if got := s.Unread(read, c.args); got != c.want {
			t.Errorf("%d %s: %v", i, c.args, got)
		}
	}
	out, _ = s.Tool().Call(context.Background(), json.RawMessage(`{"id":"`+id+`","pattern":"x","offset":290}`))
	if !strings.Contains(out, "11 lignes sur 300 correspondent à partir de la ligne 290") {
		t.Fatalf("filtre avec offset : %.200s", out)
	}
}

func TestStoreWithoutDir(t *testing.T) {
	s := Open("", 1)
	id := s.Add("t0", "cve_source", `{"source":"reference"}`, "Hunt for exploitation: w3wp.exe spawning cmd.exe", nil)
	out, err := s.Tool().Call(context.Background(), json.RawMessage(`{"id":"`+id+`"}`))
	if err != nil || !strings.Contains(out, "w3wp.exe spawning cmd.exe") {
		t.Fatalf("lecture sans répertoire: %q %v", out, err)
	}
	if !s.Contains(id, "w3wp.exe   spawning cmd.exe") || s.Contains(id, "absent") {
		t.Fatal("Contains sans répertoire")
	}
	if _, err := os.Stat(id + ".txt"); err == nil {
		t.Fatal("preuve écrite dans le répertoire courant")
	}
}
