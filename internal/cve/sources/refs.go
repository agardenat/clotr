package sources

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"
)

const (
	pageWorkers = 8
	PageSource  = "reference"
	StateEmpty  = "empty"
)

type Page struct {
	URL      string `json:"url"`
	Source   string `json:"source"`
	State    string `json:"state"`
	Error    string `json:"error,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

var structured = []string{"msrc.microsoft.com", "nvd.nist.gov", "cve.org", "www.cve.org", "cveawg.mitre.org", "api.first.org"}

func readable(ref Ref) bool {
	u, err := url.Parse(ref.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if slices.Contains(structured, host) {
		return false
	}
	return !(host == "www.cisa.gov" && strings.HasPrefix(u.Path, "/known-exploited-vulnerabilities-catalog"))
}

func (c *Client) ReadPages(ctx context.Context, f *Facts, record Record) []Page {
	var refs []Ref
	for _, r := range f.References {
		if readable(r) && !slices.ContainsFunc(refs, func(x Ref) bool { return x.URL == r.URL }) {
			refs = append(refs, r)
		}
	}
	get := c.GetPage
	if get == nil {
		get = c.Get
	}
	type result struct {
		text string
		err  error
	}
	res := make([]result, len(refs))
	var wg sync.WaitGroup
	slots := make(chan struct{}, pageWorkers)
	for i, r := range refs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			res[i].text, res[i].err = c.page(ctx, get, r.URL)
		}()
	}
	wg.Wait()
	out := make([]Page, 0, len(refs))
	for i, r := range refs {
		p := Page{URL: r.URL, Source: r.Source, State: StateOK}
		switch {
		case res[i].err != nil:
			p.State, p.Error = StateError, res[i].err.Error()
		case res[i].text == "":
			p.State = StateEmpty
		}
		p.Evidence = record(PageSource, r.URL, res[i].text, res[i].err)
		out = append(out, p)
	}
	return out
}

func (c *Client) page(ctx context.Context, get Getter, u string) (string, error) {
	var status int
	var body []byte
	var err error
	for i := 0; ; i++ {
		status, body, err = get(ctx, u)
		retry := err != nil || status == http.StatusTooManyRequests || status >= 500
		if !retry || i >= len(c.Retries) || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(c.Retries[i]):
		}
	}
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", status)
	}
	kind := http.DetectContentType(body)
	switch {
	case strings.HasPrefix(kind, "text/html"):
		return PageText(body), nil
	case strings.HasPrefix(kind, "text/"):
		return strings.TrimSpace(string(body)), nil
	}
	return "", errors.New("contenu non textuel (" + kind + ")")
}

var (
	skipped = []string{"script", "style", "noscript", "svg", "template", "iframe", "nav", "footer", "form", "button"}
	blocks  = []string{"p", "div", "section", "article", "main", "header", "li", "ul", "ol", "tr", "table", "br", "pre", "blockquote", "h1", "h2", "h3", "h4", "h5", "h6", "dt", "dd", "figure", "figcaption", "hr"}
)

func PageText(body []byte) string {
	z := html.NewTokenizer(bytes.NewReader(body))
	var b strings.Builder
	skip, pre := 0, 0
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			return tidy(b.String())
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			name, _ := z.TagName()
			tag := string(name)
			if slices.Contains(skipped, tag) {
				if tt == html.StartTagToken {
					skip++
				} else if tt == html.EndTagToken && skip > 0 {
					skip--
				}
				continue
			}
			if tag == "pre" {
				if tt == html.StartTagToken {
					pre++
				} else if tt == html.EndTagToken && pre > 0 {
					pre--
				}
			}
			if slices.Contains(blocks, tag) {
				b.WriteString("\n")
			} else if (tag == "td" || tag == "th") && tt == html.StartTagToken {
				b.WriteString(" |")
			}
		case html.TextToken:
			if skip > 0 {
				continue
			}
			t := string(z.Text())
			if pre == 0 {
				t = strings.Join(strings.Fields(t), " ")
				if t != "" {
					t = " " + t
				}
			}
			b.WriteString(t)
		}
	}
}

func tidy(s string) string {
	var out []string
	blank := false
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimRight(l, " \t\r")
		if strings.TrimSpace(l) == "" {
			if !blank && len(out) > 0 {
				out = append(out, "")
			}
			blank = true
			continue
		}
		blank = false
		if !strings.HasPrefix(l, "  ") {
			l = strings.TrimSpace(l)
		}
		out = append(out, l)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}
