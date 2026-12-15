package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/agardenat/clotr/internal/tools"
)

const (
	ToolName   = "evidence_read"
	SearchName = "evidence_search"
)

type readTool struct{ s *Store }

func (s *Store) Tool() tools.Tool { return readTool{s} }

func (s *Store) SearchTool() tools.Tool { return searchTool{s} }

type searchTool struct{ s *Store }

func (searchTool) Name() string { return SearchName }

func (searchTool) Description() string {
	return "Cherche parmi les preuves déjà collectées dans la session (tous les tours) avant de refaire un appel : termes cherchés dans l'outil et ses arguments (cible, hôte, chemin, service), au moins un terme requis, les preuves qui en contiennent le plus d'abord. content filtre en plus sur le contenu (expression régulière). Chaque résultat donne l'identifiant, l'heure de collecte, l'outil, les arguments et la taille : relire ensuite avec evidence_read, et ne recollecter que si la donnée a pu changer depuis."
}

func (searchTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"terms":{"type":"array","items":{"type":"string"},"description":"ex: [\"app\", \"master1\", \"ssh_list\"]"},"content":{"type":"string","description":"expression régulière sur le contenu archivé (syntaxe RE2 : pas de lookahead (?!…) ni de référence arrière)"},"limit":{"type":"integer","description":"résultats affichés (30 par défaut)"}},"required":["terms"]}`)
}

func (t searchTool) Call(_ context.Context, raw json.RawMessage) (string, error) {
	a, err := tools.Decode[struct {
		Terms   tools.StringList `json:"terms"`
		Content string           `json:"content"`
		Limit   int              `json:"limit"`
	}](raw)
	if err != nil {
		return "", err
	}
	var re *regexp.Regexp
	if a.Content != "" {
		if re, err = regexp.Compile(a.Content); err != nil {
			return "", fmt.Errorf("content invalide: %w", err)
		}
	}
	t.s.mu.Lock()
	items := make([]Item, 0, len(t.s.items))
	for _, it := range t.s.items {
		items = append(items, it)
	}
	t.s.mu.Unlock()
	type hit struct {
		it    Item
		score int
	}
	var hits []hit
	for _, it := range items {
		hay := strings.ToLower(it.Tool + " " + it.Args + " " + it.Task)
		score := 0
		for _, term := range a.Terms {
			if term = strings.ToLower(strings.TrimSpace(term)); term != "" && strings.Contains(hay, term) {
				score++
			}
		}
		if score == 0 {
			continue
		}
		if re != nil {
			data, err := t.s.content(it)
			if err != nil || !re.Match(data) {
				continue
			}
		}
		hits = append(hits, hit{it, score})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].it.Time.After(hits[j].it.Time)
	})
	limit := a.Limit
	if limit <= 0 {
		limit = 30
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d preuves correspondent (sur %d dans la session)\n", len(hits), len(items))
	for _, h := range hits[:min(len(hits), limit)] {
		args := strings.Join(strings.Fields(h.it.Args), " ")
		if len(args) > 200 {
			args = args[:200] + "…"
		}
		status := ""
		if h.it.Error != "" {
			status = " · erreur"
		}
		fmt.Fprintf(&b, "%s · %s · %s %s · %d octets%s\n", h.it.ID, h.it.Time.UTC().Format("2006-01-02 15:04Z"), h.it.Tool, args, h.it.Bytes, status)
	}
	return b.String(), nil
}

func (readTool) Name() string { return ToolName }

func (readTool) Description() string {
	return "Relit la sortie complète d'un appel d'outil déjà archivée sous son identifiant de preuve (ex: E012), sans refaire l'appel. Utile quand une sortie a été raccourcie dans l'historique. pattern garde les lignes correspondantes et exclude retire celles qui correspondent (expressions régulières RE2, combinables), à partir de offset ; sans filtre, offset/lines choisissent une plage. La sortie s'arrête à la limite de sortie des outils : l'en-tête donne alors l'offset de la suite."
}

func (readTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"identifiant de preuve, ex: E012 ou E2.005"},"pattern":{"type":"string","description":"expression régulière RE2 : seules les lignes correspondantes sont renvoyées"},"exclude":{"type":"string","description":"expression régulière RE2 : les lignes correspondantes sont retirées (remplace un lookahead négatif (?!…), non pris en charge)"},"offset":{"type":"integer","description":"première ligne (1 par défaut)"},"lines":{"type":"integer","description":"nombre de lignes (200 par défaut)"}},"required":["id"]}`)
}

func (t readTool) Call(_ context.Context, raw json.RawMessage) (string, error) {
	a, err := tools.Decode[struct {
		ID      string `json:"id"`
		Pattern string `json:"pattern"`
		Exclude string `json:"exclude"`
		Offset  int    `json:"offset"`
		Lines   int    `json:"lines"`
	}](raw)
	if err != nil {
		return "", err
	}
	id := strings.Trim(strings.TrimSpace(a.ID), "[]")
	t.s.mu.Lock()
	it, ok := t.s.items[id]
	t.s.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("preuve %s inconnue dans ce run", id)
	}
	data, err := t.s.content(it)
	if err != nil {
		return "", err
	}
	body := string(data)
	if _, rest, found := strings.Cut(body, "\n---\n"); found {
		body = rest
	}
	w, err := t.s.window(body, a.Pattern, a.Exclude, a.Offset, a.Lines)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s (%s) : %s\n%s", id, it.Tool, w.head, w.text), nil
}

type readWindow struct {
	text        string
	head        string
	first, last int
	beyond      bool
}

func (s *Store) window(body, pattern, exclude string, offset, lines int) (readWindow, error) {
	all := strings.Split(body, "\n")
	limit := lines
	if limit <= 0 {
		limit = 200
	}
	budget := s.MaxChars - 400
	if s.MaxChars <= 0 {
		budget = 0
	}
	keep, err := compileFilter("pattern", pattern)
	if err != nil {
		return readWindow{}, err
	}
	drop, err := compileFilter("exclude", exclude)
	if err != nil {
		return readWindow{}, err
	}
	filtered := keep != nil || drop != nil
	from := max(offset, 1)
	if from > len(all) {
		return readWindow{head: fmt.Sprintf("%d lignes, offset %d hors limites", len(all), from), beyond: true}, nil
	}
	var b strings.Builder
	n, shown, last, next := 0, 0, 0, 0
	for i := from - 1; i < len(all); i++ {
		l := all[i]
		if filtered && ((keep != nil && !keep.MatchString(l)) || (drop != nil && drop.MatchString(l))) {
			continue
		}
		n++
		if next > 0 || shown >= limit {
			if !filtered {
				break
			}
			continue
		}
		line := fmt.Sprintf("%d: %s\n", i+1, l)
		if budget > 0 && shown > 0 && b.Len()+len(line) > budget {
			next = i + 1
			if !filtered {
				break
			}
			continue
		}
		b.WriteString(line)
		shown++
		last = i + 1
	}
	w := readWindow{text: b.String(), first: from, last: last}
	if filtered {
		w.head = fmt.Sprintf("%d lignes sur %d correspondent à partir de la ligne %d", n, len(all), from)
		if shown < n {
			w.head += fmt.Sprintf(", %d affichées (jusqu'à la ligne %d)", shown, last)
		}
	} else {
		w.head = fmt.Sprintf("lignes %d à %d sur %d", from, last, len(all))
	}
	if next > 0 {
		w.head += fmt.Sprintf(" ; limite de sortie atteinte, suite : offset %d", next)
	}
	return w, nil
}

func (s *Store) Unread(read map[string]map[int]bool, raw string) bool {
	var a struct {
		ID      string `json:"id"`
		Pattern string `json:"pattern"`
		Exclude string `json:"exclude"`
		Offset  int    `json:"offset"`
		Lines   int    `json:"lines"`
	}
	if json.Unmarshal([]byte(raw), &a) != nil {
		return false
	}
	id := strings.Trim(strings.TrimSpace(a.ID), "[]")
	s.mu.Lock()
	it, ok := s.items[id]
	s.mu.Unlock()
	if !ok {
		return false
	}
	data, err := s.content(it)
	if err != nil {
		return false
	}
	body := string(data)
	if _, rest, found := strings.Cut(body, "\n---\n"); found {
		body = rest
	}
	w, err := s.window(body, a.Pattern, a.Exclude, a.Offset, a.Lines)
	if err != nil || w.beyond {
		return false
	}
	key := id + "\x00" + a.Pattern + "\x00" + a.Exclude
	seen := read[key]
	if seen == nil {
		seen = map[int]bool{}
		read[key] = seen
	}
	if w.last == 0 {
		if seen[-w.first] {
			return false
		}
		seen[-w.first] = true
		return true
	}
	fresh := false
	for i := w.first; i <= w.last; i++ {
		if !seen[i] {
			seen[i], fresh = true, true
		}
	}
	return fresh
}

func compileFilter(name, expr string) (*regexp.Regexp, error) {
	if expr == "" {
		return nil, nil
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		hint := ""
		if strings.Contains(expr, "(?!") || strings.Contains(expr, "(?<!") {
			hint = " ; pour écarter des lignes, utiliser exclude avec le motif positif"
		}
		return nil, fmt.Errorf("%s invalide (syntaxe RE2, sans lookahead ni lookbehind): %w%s", name, err, hint)
	}
	return re, nil
}
