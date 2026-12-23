package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agardenat/clotr/internal/access"
	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/i18n"
	"github.com/agardenat/clotr/internal/llm"
)

const reviewMaxTokens = 1024

type execReviewer struct {
	rt         *app
	o          *options
	warn       func(string)
	ref        string
	prov       string
	model      string
	api        string
	path       string
	thresholds access.Thresholds
	timeout    time.Duration
	cache      sync.Map
	down       atomic.Pointer[error]
}

func (rt *app) newExecReviewer(o *options, warn func(string)) *execReviewer {
	rc := rt.cfg.ExecReview
	if rc.Model == "" {
		return nil
	}
	prov, model, _ := strings.Cut(rc.Model, "/")
	return &execReviewer{
		rt: rt, o: o, warn: warn, ref: rc.Model, prov: prov, model: model, api: rc.API, path: rc.Path, timeout: rc.Timeout.Duration,
		thresholds: access.Thresholds{DenyAbove: rc.DenyAbove, AllowBelow: rc.AllowBelow, RelevantAbove: rc.RelevantAbove},
	}
}

func (r *execReviewer) forInstance(ic config.Instance) func(context.Context, access.ReviewRequest) (access.Review, error) {
	if r == nil {
		return nil
	}
	cfg := r.rt.cfg
	if cl, ok := cfg.Client(ic.Client); ok && cl.ExecReview == "off" {
		return nil
	}
	if p, _ := cfg.Provider(r.prov); !p.Sovereign && (r.rt.confidential || cfg.Confidential(ic.Client)) {
		r.warn(i18n.T("cli.warn.review_sovereign", r.ref, ic.Name))
		return nil
	}
	confidential := r.rt.confidential || cfg.Confidential(ic.Client)
	return func(ctx context.Context, req access.ReviewRequest) (access.Review, error) {
		req.Confidential = confidential
		req.Request = r.o.request
		req.Mode = r.o.reviewMode()
		return r.review(ctx, req)
	}
}

func (r *execReviewer) review(ctx context.Context, req access.ReviewRequest) (access.Review, error) {
	key := strings.Join([]string{req.Instance, req.Shell, req.Command}, "\x00")
	if v, ok := r.cache.Load(key); ok {
		return v.(access.Review), nil
	}
	if down := r.down.Load(); down != nil {
		return access.Review{}, *down
	}
	cctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	t0 := time.Now()
	rec := map[string]any{"model": r.ref, "api": r.api, "instance": req.Instance, "task": req.Task, "command": req.Command}
	var d access.Decision
	var reason string
	var cost llm.Cost
	var err error
	if r.api == "decisions" {
		d, reason, cost, err = r.decisions(cctx, req, rec)
	} else {
		d, reason, cost, err = r.chat(cctx, req, rec)
	}
	rec["duration_ms"] = time.Since(t0).Milliseconds()
	if cost.Reported {
		rec["cost"] = cost.Response
		if r.rt.budget != nil {
			r.rt.budget.Record(r.prov, cost)
		}
	}
	if err != nil {
		rec["error"] = err.Error()
		r.rt.audit.Log("exec_review", rec)
		var api *llm.APIError
		if errors.As(err, &api) && !llm.Transient(err) && ctx.Err() == nil && r.down.CompareAndSwap(nil, &err) {
			r.warn(i18n.T("cli.warn.review_down", r.ref, err))
		}
		return access.Review{}, err
	}
	rv := access.Review{Decision: d, Reason: reason, Model: r.ref}
	rec["decision"], rec["reason"] = d.ReviewName(), reason
	r.rt.audit.Log("exec_review", rec)
	r.cache.Store(key, rv)
	return rv, nil
}

func (r *execReviewer) chat(ctx context.Context, req access.ReviewRequest, rec map[string]any) (access.Decision, string, llm.Cost, error) {
	resp, err := r.rt.pool.Chat(ctx, r.prov, llm.Request{
		Model:     r.model,
		MaxTokens: reviewMaxTokens,
		Messages: []llm.Message{
			{Role: "system", Content: access.ReviewInstructions},
			{Role: "user", Content: req.Message()},
		},
	})
	if err != nil {
		return access.Ask, "", llm.Cost{}, err
	}
	rec["prompt_tokens"], rec["completion_tokens"] = resp.Usage.PromptTokens, resp.Usage.CompletionTokens
	if len(resp.Choices) == 0 {
		return access.Ask, "", resp.Cost, i18n.E("access.review_empty")
	}
	d, reason, err := access.ParseReview(resp.Choices[0].Message.Content)
	return d, reason, resp.Cost, err
}

func (r *execReviewer) decisions(ctx context.Context, req access.ReviewRequest, rec map[string]any) (access.Decision, string, llm.Cost, error) {
	dr := llm.DecisionRequest{Model: r.model, Input: access.ReviewInput + req.Message()}
	for _, p := range access.ReviewPredicates {
		dr.Questions = append(dr.Questions, llm.Predicate{Type: "predicate", Name: p.Name, Instructions: p.Instructions})
	}
	resp, err := r.rt.pool.Decide(ctx, r.prov, r.path, dr)
	if err != nil {
		return access.Ask, "", llm.Cost{}, err
	}
	rec["prompt_tokens"] = resp.Usage.InputTokens
	scores := map[string]float64{}
	for _, p := range access.ReviewPredicates {
		v, ok := resp.Probability(p.Name)
		if !ok {
			return access.Ask, "", resp.Cost, i18n.E("access.review_answer", p.Name)
		}
		scores[p.Name] = v
	}
	rec["scores"] = scores
	d, reason := access.ScoreReview(scores[access.PredicateModifies], scores[access.PredicateSecrets], scores[access.PredicateRelevant], r.thresholds)
	return d, reason, resp.Cost, nil
}

func (o *options) reviewMode() string {
	switch {
	case len(o.cveIDs) > 0:
		return "cve"
	case o.incident:
		return "incident"
	case o.change:
		return "change"
	case o.datVariant != "":
		return "dat"
	}
	return o.mode()
}
