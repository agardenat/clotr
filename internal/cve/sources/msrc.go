package sources

import (
	"cmp"
	"context"
	"encoding/json"
	"html"
	"regexp"
	"slices"
	"strings"
)

const (
	MSRC   = "msrc"
	MSRCKB = "msrc-kb"
)

var vendorSources = map[string][]string{"microsoft": {MSRC, MSRCKB}}

var (
	htmlBreak = regexp.MustCompile(`(?i)</(p|li|h\d|div|tr)>|<br\s*/?>`)
	htmlTag   = regexp.MustCompile(`<[^>]+>`)
)

func htmlText(s string) string {
	s = htmlBreak.ReplaceAllString(s, " ")
	return oneLine(html.UnescapeString(htmlTag.ReplaceAllString(s, "")))
}

const msrcLabel = "Microsoft"

func parseMSRC(body []byte) (*Facts, error) {
	var r struct {
		CVE      string `json:"cveNumber"`
		Severity string `json:"severity"`
		Articles []struct {
			Type        string `json:"articleType"`
			Description string `json:"description"`
		} `json:"articles"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	if r.CVE == "" {
		return nil, nil
	}
	f := &Facts{}
	if r.Severity != "" {
		f.Ratings = append(f.Ratings, Rating{Source: msrcLabel, Value: r.Severity})
	}
	for _, a := range r.Articles {
		t := htmlText(a.Description)
		if t == "" {
			continue
		}
		switch strings.ToLower(a.Type) {
		case "faq":
			f.Statements = addText(f.Statements, []Text{{Source: msrcLabel, Text: t}})
		case "mitigation", "mitigations", "workaround", "workarounds":
			f.Mitigations = addText(f.Mitigations, []Text{{Source: msrcLabel, Text: t}})
		}
	}
	return f, nil
}

type msrcPage struct {
	Next  string `json:"@odata.nextLink"`
	Value []struct {
		Product  string `json:"product"`
		Platform string `json:"platform"`
		KBs      []struct {
			Name  string `json:"articleName"`
			Fixed string `json:"fixedBuildNumber"`
			Kind  string `json:"downloadName"`
		} `json:"kbArticles"`
	} `json:"value"`
}

var digits = regexp.MustCompile(`^\d+$`)

func parseMSRCProducts(body []byte) (*Facts, error) {
	var p msrcPage
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, err
	}
	if len(p.Value) == 0 {
		return nil, nil
	}
	f := &Facts{}
	for _, v := range p.Value {
		release := oneLine(v.Platform)
		if release == "" {
			release = oneLine(v.Product)
		}
		if len(v.KBs) == 0 {
			f.Fixes = addUniq(f.Fixes, Fix{Distro: MSRCKB, Release: release, Package: oneLine(v.Product), State: FixAffected})
			continue
		}
		for _, kb := range v.KBs {
			adv := oneLine(kb.Name)
			if digits.MatchString(adv) {
				adv = "KB" + adv
			}
			f.Fixes = addUniq(f.Fixes, Fix{Distro: MSRCKB, Release: release, Package: oneLine(v.Product), Version: oneLine(kb.Fixed), State: FixFixed, Advisory: adv, Note: oneLine(kb.Kind)})
		}
	}
	slices.SortStableFunc(f.Fixes, func(a, b Fix) int {
		return cmp.Or(cmp.Compare(a.Release, b.Release), cmp.Compare(a.Package, b.Package), cmp.Compare(a.Advisory, b.Advisory))
	})
	return f, nil
}

func (c *Client) collectPaged(ctx context.Context, name, url string) (Source, *Facts, string) {
	src := Source{Name: name, URL: url}
	var bodies []string
	var all *Facts
	seen := map[string]bool{}
	for next := url; next != "" && !seen[next] && strings.HasPrefix(next, "https://api.msrc.microsoft.com/"); {
		seen[next] = true
		r := c.fetch(ctx, next)
		bodies = append(bodies, string(r.body))
		part, state, err := c.parse(name, r)
		if state != StateOK {
			if all == nil || state == StateError {
				src.State, src.Error = state, errText(err)
				return src, nil, strings.Join(bodies, "\n")
			}
			break
		}
		if all == nil {
			all = &Facts{}
		}
		all.merge(part)
		var p msrcPage
		_ = json.Unmarshal(r.body, &p)
		next = p.Next
	}
	src.State = StateOK
	return src, all, strings.Join(bodies, "\n")
}
