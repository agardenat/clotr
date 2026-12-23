package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/agardenat/clotr/internal/report"
	"io"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"

	"github.com/agardenat/clotr/internal/access"
	"github.com/agardenat/clotr/internal/audit"
	"github.com/agardenat/clotr/internal/budget"
	"github.com/agardenat/clotr/internal/catalog"
	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/creds"
	"github.com/agardenat/clotr/internal/cve"
	"github.com/agardenat/clotr/internal/cve/sources"
	"github.com/agardenat/clotr/internal/dat"
	"github.com/agardenat/clotr/internal/evidence"
	"github.com/agardenat/clotr/internal/httpx"
	"github.com/agardenat/clotr/internal/i18n"
	"github.com/agardenat/clotr/internal/integrity"
	"github.com/agardenat/clotr/internal/lead"
	"github.com/agardenat/clotr/internal/llm"
	"github.com/agardenat/clotr/internal/markdown"
	"github.com/agardenat/clotr/internal/memory"
	"github.com/agardenat/clotr/internal/orchestrator"
	"github.com/agardenat/clotr/internal/pending"
	"github.com/agardenat/clotr/internal/progress"
	"github.com/agardenat/clotr/internal/router"
	"github.com/agardenat/clotr/internal/session"
	"github.com/agardenat/clotr/internal/template"
	"github.com/agardenat/clotr/internal/ticket"
	"github.com/agardenat/clotr/internal/tools"
	"github.com/agardenat/clotr/internal/tools/dns"
	"github.com/agardenat/clotr/internal/tools/files"
	"github.com/agardenat/clotr/internal/tools/mcp"
	"github.com/agardenat/clotr/internal/tunnel"
	"github.com/agardenat/clotr/internal/vault"
	"github.com/agardenat/clotr/internal/watch"
	"github.com/agardenat/clotr/internal/websearch"
)

var version = "dev"

type options struct {
	ctx          context.Context
	noStartup    bool
	startupDone  bool
	config       string
	refresh      bool
	models       map[string]string
	tools        []string
	exclude      []string
	output       string
	json         bool
	quiet        bool
	all          bool
	sovereign    string
	confidential bool
	plain        bool
	progressJSON bool
	session      string
	turn         int
	showPath     bool
	auditDir     string
	langFlag     string
	lang         string
	uiLangFlag   string
	evidenceID   string
	synthesize   bool
	pendingRun   bool
	ceilings     map[string]access.Level
	web          string
	webAllowed   bool
	evidence     *evidence.Store
	maxAgents    int
	maxTasks     int
	maxSteps     int
	direct       string
	chat         bool
	speak        bool
	withEvidence bool
	raw          bool
	incident     bool
	change       bool
	upgrade      bool
	minutes      bool
	watch        bool
	watchFor     time.Duration
	watchEvery   time.Duration
	ticketFlag   string
	prevTicket   string
	request      string
	resynth      bool
	panic        bool
	exportFmt    string
	exportPath   string
	accessFlag   string
	accessSet    bool
	access       access.Level
	cveFlag      string
	cveIDs       []string
	cveForce     bool
	cveDistros   []string
	datFlag      string
	diagramFlag  string
	datVariant   string
	diagramOnly  bool
	exportTpl    string
	exportMode   string
	exportLabel  string
}

type app struct {
	events       atomic.Pointer[progress.Sink]
	cfg          *config.Config
	cat          *catalog.Catalog
	router       *router.Router
	confidential bool
	registry     *tools.Registry
	pool         *llm.Pool
	audit        *audit.Logger
	budget       *budget.Tracker
	mcpServers   []*mcp.Server
	mcpByName    map[string]*mcp.Server
	instances    []*template.Instance
	covered      []string
	memory       *memory.Store
	lang         string
	environment  string
	baseEnv      []string
	instanceEnv  map[string][]string
	webTools     []string
	webOff       bool
	evidence     *evidence.Store
	leads        *lead.Store
	cves         *cve.Store
	pending      *pending.Store
	resume       *orchestrator.Resume
	tickets      *ticket.Store
	ticketSrc    *template.Instance
	diagramSrc   *template.Instance
	dat          *dat.Store
	mainTicket   *template.Ticket
	change       bool
	upgrade      bool
	minutes      bool
	citeEvidence bool
	watch        *watch.Store
	watchFor     time.Duration
	journal      bool
	filtered     []*template.Instance
	closers      []func()
}

func (r *app) close() {
	for i := len(r.closers) - 1; i >= 0; i-- {
		r.closers[i]()
	}
}

func main() {
	httpx.UserAgent = "clotr/" + version
	config.Version = version
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	go watchInterrupts(ctx, cancel, sigs, &interruptHook)
	initUILanguage(os.Args[1:])
	switch mode, err := integrity.Init(version); {
	case mode == integrity.Partial:
		fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), err)
	case err != nil:
		fmt.Fprintln(os.Stderr, i18n.T("cli.error"), err)
		os.Exit(1)
	case mode == integrity.Dev:
		fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), i18n.T("integrity.dev", integrity.TrustFile))
	}
	if err := newRoot().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.error"), err)
		os.Exit(1)
	}
}

var interruptHook atomic.Pointer[func() bool]

func watchInterrupts(ctx context.Context, cancel context.CancelFunc, sigs <-chan os.Signal, hook *atomic.Pointer[func() bool]) {
	hooked := false
	for {
		select {
		case <-ctx.Done():
			return
		case sig := <-sigs:
			if f := hook.Load(); f != nil && !hooked && sig == os.Interrupt {
				hooked = !(*f)()
				continue
			}
			cancel()
			return
		}
	}
}

func newRoot() *cobra.Command {
	o := &options{}
	root := &cobra.Command{
		Use:           "clotr",
		Short:         i18n.T("cli.root.short"),
		Long:          i18n.T("cli.root.long"),
		Example:       i18n.T("cli.root.example"),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVarP(&o.config, "config", "c", "", i18n.T("cli.flag.config"))
	root.PersistentFlags().BoolVar(&o.refresh, "refresh", false, i18n.T("cli.flag.refresh"))
	root.PersistentFlags().StringVar(&o.sovereign, "sovereign", "", i18n.T("cli.flag.sovereign"))
	root.PersistentFlags().BoolVar(&o.confidential, "confidential", false, i18n.T("cli.flag.confidential"))
	root.PersistentFlags().StringVar(&o.langFlag, "lang", "", i18n.T("cli.flag.lang"))
	root.PersistentFlags().StringVar(&o.uiLangFlag, "ui-lang", "", i18n.T("cli.flag.ui_lang"))
	root.PersistentFlags().BoolVar(&o.noStartup, "no-startup", false, i18n.T("cli.flag.no_startup"))
	root.PersistentPreRun = func(cmd *cobra.Command, _ []string) {
		o.ctx = cmd.Context()
	}

	models := &cobra.Command{
		Use:   "models",
		Short: i18n.T("cli.models.short"),
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmdModels(cmd.Context(), o, cmd.OutOrStdout())
		},
	}
	models.Flags().BoolVar(&o.json, "json", false, i18n.T("cli.flag.json"))
	models.Flags().BoolVar(&o.all, "all", false, i18n.T("cli.flag.all"))

	addTaskFlags := func(c *cobra.Command) {
		c.Flags().StringToStringVarP(&o.models, "model", "m", nil, i18n.T("cli.flag.model"))
		c.Flags().StringSliceVarP(&o.tools, "tools", "t", nil, i18n.T("cli.flag.tools"))
		c.Flags().StringSliceVarP(&o.exclude, "exclude", "x", nil, i18n.T("cli.flag.exclude"))
		c.Flags().StringVar(&o.web, "web", "", i18n.T("cli.flag.web"))
		c.Flags().IntVar(&o.maxAgents, "max-agents", 0, i18n.T("cli.flag.max_agents"))
		c.Flags().IntVar(&o.maxTasks, "max-tasks", 0, i18n.T("cli.flag.max_tasks"))
		c.Flags().IntVar(&o.maxSteps, "max-steps", 0, i18n.T("cli.flag.max_steps"))
	}

	plan := &cobra.Command{
		Use:   i18n.T("cli.plan.use"),
		Short: i18n.T("cli.plan.short"),
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmdPlan(cmd.Context(), o, args, cmd.OutOrStdout())
		},
	}
	addTaskFlags(plan)
	plan.Flags().BoolVarP(&o.quiet, "quiet", "q", false, i18n.T("cli.flag.quiet"))
	plan.Flags().BoolVar(&o.plain, "plain", false, i18n.T("cli.flag.plain"))

	run := &cobra.Command{
		Use:     i18n.T("cli.run.use"),
		Short:   i18n.T("cli.run.short"),
		Long:    i18n.T("cli.run.long"),
		Example: i18n.T("cli.run.example"),
		Args:    cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			o.accessSet = cmd.Flags().Changed("access")
			return cmdRun(cmd.Context(), o, args, cmd.OutOrStdout())
		},
	}
	addTaskFlags(run)
	run.Flags().StringVarP(&o.output, "output", "o", "", i18n.T("cli.flag.output"))
	run.Flags().BoolVar(&o.json, "json", false, i18n.T("cli.flag.run_json"))
	run.Flags().BoolVarP(&o.quiet, "quiet", "q", false, i18n.T("cli.flag.quiet"))
	run.Flags().BoolVar(&o.plain, "plain", false, i18n.T("cli.flag.plain"))
	run.Flags().BoolVar(&o.progressJSON, "progress-json", false, i18n.T("cli.flag.progress_json"))
	run.Flags().StringVarP(&o.session, "session", "s", "", i18n.T("cli.flag.session"))
	run.Flags().StringVar(&o.direct, "direct", "", i18n.T("cli.flag.direct"))
	run.Flags().Lookup("direct").NoOptDefVal = directAuto
	run.Flags().BoolVar(&o.chat, "chat", false, i18n.T("cli.flag.chat"))
	run.Flags().BoolVar(&o.raw, "raw", false, i18n.T("cli.flag.raw"))
	run.Flags().BoolVar(&o.withEvidence, "with-evidence", false, i18n.T("cli.flag.with_evidence"))
	run.Flags().BoolVar(&o.incident, "incident", false, i18n.T("cli.flag.incident"))
	run.Flags().BoolVar(&o.change, "change", false, i18n.T("cli.flag.change"))
	run.Flags().BoolVar(&o.change, "demande", false, i18n.T("cli.flag.change"))
	if i18n.UI() == "fr" {
		_ = run.Flags().MarkHidden("change")
	} else {
		_ = run.Flags().MarkHidden("demande")
	}
	run.Flags().BoolVar(&o.upgrade, "upgrade", false, i18n.T("cli.flag.upgrade"))
	run.Flags().BoolVar(&o.upgrade, "modop", false, i18n.T("cli.flag.upgrade"))
	if i18n.UI() == "fr" {
		_ = run.Flags().MarkHidden("upgrade")
	} else {
		_ = run.Flags().MarkHidden("modop")
	}
	run.Flags().BoolVar(&o.minutes, "minutes", false, i18n.T("cli.flag.minutes"))
	run.Flags().BoolVar(&o.minutes, "cr", false, i18n.T("cli.flag.minutes"))
	if i18n.UI() == "fr" {
		_ = run.Flags().MarkHidden("minutes")
	} else {
		_ = run.Flags().MarkHidden("cr")
	}
	run.Flags().BoolVar(&o.watch, "watch", false, i18n.T("cli.flag.watch"))
	run.Flags().BoolVar(&o.watch, "suivi", false, i18n.T("cli.flag.watch"))
	if i18n.UI() == "fr" {
		_ = run.Flags().MarkHidden("watch")
	} else {
		_ = run.Flags().MarkHidden("suivi")
	}
	run.Flags().BoolVar(&o.speak, "speak", false, i18n.T("cli.flag.speak"))
	run.Flags().BoolVar(&o.speak, "parle", false, i18n.T("cli.flag.speak"))
	if i18n.UI() == "fr" {
		_ = run.Flags().MarkHidden("speak")
	} else {
		_ = run.Flags().MarkHidden("parle")
	}
	run.Flags().DurationVar(&o.watchFor, "watch-for", 0, i18n.T("cli.flag.watch_for"))
	run.Flags().DurationVar(&o.watchEvery, "watch-every", 0, i18n.T("cli.flag.watch_every"))
	run.Flags().StringVar(&o.ticketFlag, "ticket", "", i18n.T("cli.flag.ticket"))
	run.Flags().Lookup("ticket").NoOptDefVal = "auto"
	run.Flags().StringVar(&o.cveFlag, "cve", "", i18n.T("cli.flag.cve"))
	run.Flags().Lookup("cve").NoOptDefVal = "auto"
	run.Flags().BoolVar(&o.panic, "panic", false, i18n.T("cli.flag.panic"))
	run.Flags().StringVar(&o.exportFmt, "export", "", i18n.T("cli.flag.export"))
	run.Flags().StringVar(&o.exportTpl, "export-template", "", i18n.T("cli.flag.export_template"))
	run.Flags().StringVar(&o.datFlag, "dat", "", i18n.T("cli.flag.dat"))
	run.Flags().StringVar(&o.diagramFlag, "diagram", "", i18n.T("cli.flag.diagram"))
	run.Flags().StringVar(&o.accessFlag, "access", "", i18n.T("cli.flag.access"))
	run.Flags().BoolVar(&o.pendingRun, "pending", false, i18n.T("cli.flag.pending"))

	sessionsCmd := &cobra.Command{
		Use:   "sessions",
		Short: i18n.T("cli.sessions.short"),
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmdSessions(o, cmd.OutOrStdout())
		},
	}
	sessionsCmd.AddCommand(sessionsCommandsCmd(o))
	sessionCmd := &cobra.Command{
		Use:   i18n.T("cli.session.use"),
		Short: i18n.T("cli.session.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if o.synthesize {
				return cmdResynthesize(cmd.Context(), o, args[0], cmd.OutOrStdout())
			}
			return cmdSession(cmd.Context(), o, args[0], cmd.OutOrStdout())
		},
	}
	sessionCmd.Flags().IntVar(&o.turn, "turn", 0, i18n.T("cli.flag.turn"))
	sessionCmd.Flags().BoolVar(&o.showPath, "path", false, i18n.T("cli.flag.path"))
	sessionCmd.Flags().BoolVar(&o.synthesize, "synthesize", false, i18n.T("cli.flag.synthesize"))
	sessionCmd.Flags().StringVarP(&o.output, "output", "o", "", i18n.T("cli.flag.output"))
	sessionCmd.Flags().StringSliceVarP(&o.tools, "tools", "t", nil, i18n.T("cli.flag.resynth_tools"))
	sessionCmd.Flags().StringSliceVarP(&o.exclude, "exclude", "x", nil, i18n.T("cli.flag.resynth_exclude"))
	sessionCmd.Flags().StringVar(&o.evidenceID, "evidence", "", i18n.T("cli.flag.evidence"))
	sessionCmd.Flags().BoolVar(&o.raw, "raw", false, i18n.T("cli.flag.raw"))
	sessionCmd.Flags().BoolVar(&o.withEvidence, "with-evidence", false, i18n.T("cli.flag.with_evidence"))
	sessionCmd.Flags().StringVar(&o.exportFmt, "export", "", i18n.T("cli.flag.export"))
	sessionCmd.Flags().BoolVar(&o.json, "json", false, i18n.T("cli.flag.session_json"))
	sessionCmd.Flags().BoolVar(&o.progressJSON, "progress-json", false, i18n.T("cli.flag.progress_json"))
	sessionCmd.Flags().BoolVarP(&o.quiet, "quiet", "q", false, i18n.T("cli.flag.quiet"))
	sessionCmd.Flags().BoolVar(&o.plain, "plain", false, i18n.T("cli.flag.plain"))

	exportCmd := &cobra.Command{
		Use:   i18n.T("cli.export.use"),
		Short: i18n.T("cli.export.short"),
		Long:  i18n.T("cli.export.long"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmdExport(cmd.Context(), o, args[0])
		},
	}
	exportCmd.Flags().StringVarP(&o.output, "output", "o", "", i18n.T("cli.flag.export_output"))
	exportCmd.Flags().StringVarP(&o.exportFmt, "format", "f", "", i18n.T("cli.flag.export_fmt"))
	exportCmd.Flags().StringVar(&o.exportTpl, "export-template", "", i18n.T("cli.flag.export_template"))
	exportCmd.Flags().StringVar(&o.exportMode, "mode", "", i18n.T("cli.flag.export_mode"))
	exportCmd.Flags().StringVar(&o.exportLabel, "label", "", i18n.T("cli.flag.export_label"))

	toolsCmd := &cobra.Command{
		Use:   "tools",
		Short: i18n.T("cli.tools.short"),
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmdTools(cmd.Context(), o, cmd.OutOrStdout())
		},
	}
	toolsCmd.Flags().StringSliceVarP(&o.tools, "tools", "t", nil, i18n.T("cli.flag.tools"))
	toolsCmd.Flags().StringSliceVarP(&o.exclude, "exclude", "x", nil, i18n.T("cli.flag.exclude"))

	templatesCmd := &cobra.Command{
		Use:   i18n.T("cli.templates.use"),
		Short: i18n.T("cli.templates.short"),
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmdTemplates(o, args, cmd.OutOrStdout())
		},
	}
	var testDir string
	templatesTest := &cobra.Command{
		Use:   i18n.T("cli.templates_test.use"),
		Short: i18n.T("cli.templates_test.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmdTemplatesTest(cmd.Context(), o, testDir, args[0], cmd.OutOrStdout())
		},
	}
	templatesTest.Flags().StringVar(&testDir, "dir", "", i18n.T("cli.flag.templates_dir"))
	templatesCmd.AddCommand(templatesTest)

	ver := &cobra.Command{
		Use:   "version",
		Short: i18n.T("cli.version.short"),
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintln(cmd.OutOrStdout(), version)
		},
	}

	syncCmd := &cobra.Command{
		Use:   "sync",
		Short: i18n.T("cli.sync.short"),
		Long:  i18n.T("cli.sync.long"),
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmdSync(cmd.Context(), o, cmd.OutOrStdout())
		},
	}

	root.AddCommand(models, plan, run, sessionsCmd, sessionCmd, exportCmd, toolsCmd, templatesCmd, syncCmd, secretsCmd(o), cveCmd(o), clientsCmd(o), voiceCmd(o), ver)
	localizeCobra(root)
	return root
}

func readRequest(args []string) (string, error) {
	if len(args) == 1 && args[0] == "-" {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", err
		}
		args = []string{string(data)}
	}
	req := strings.TrimSpace(strings.Join(args, " "))
	if req == "" {
		return "", i18n.E("cli.err.empty_request")
	}
	return req, nil
}

func loadConfig(o *options) (*config.Config, error) {
	if o.uiLangFlag != "" {
		if !config.ValidUILanguage(o.uiLangFlag) {
			return nil, i18n.E("cli.err.ui_lang", o.uiLangFlag)
		}
		i18n.SetUI(o.uiLangFlag)
	}
	path, err := config.Resolve(o.config)
	if err != nil {
		return nil, err
	}
	if abs, err := filepath.Abs(path); err == nil {
		_ = os.Setenv("CLOTR_CONFIG_DIR", filepath.Dir(abs))
	}
	cfg, err := config.Load(path)
	var local *config.LocalError
	if errors.As(err, &local) && !startupDisabled(o) && !o.startupDone {
		cfg, err = syncWithSharedConfig(o, path, err)
	}
	if err != nil {
		return nil, err
	}
	if len(cfg.Startup) > 0 && !startupDisabled(o) && !o.startupDone {
		o.startupDone = true
		ctx := o.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		cfg, _ = runStartup(ctx, path, cfg, false, o.quiet, os.Stderr)
	}
	warnRefVars(cfg, func(msg string) { fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), msg) })
	applyVaultEnv(cfg.Vault)
	creds.UseVaultStore(cfg.Vault.CredentialsCache)
	registerSecretSources(cfg, func(msg string) { fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), msg) })
	mcp.Unattended(creds.CanPrompt())
	mcp.GateFor = providerGates(cfg)
	for _, l := range []struct {
		flag string
		v    int
		dst  *int
	}{{"--max-agents", o.maxAgents, &cfg.Limits.MaxAgents}, {"--max-tasks", o.maxTasks, &cfg.Limits.MaxTasks}, {"--max-steps", o.maxSteps, &cfg.Limits.MaxSteps}} {
		if l.v < 0 {
			return nil, i18n.E("cli.err.positive", l.flag, l.v)
		}
		if l.v > 0 {
			*l.dst = l.v
		}
	}
	o.lang = cfg.Language
	if o.langFlag != "" {
		if !config.ValidLanguage(o.langFlag) {
			return nil, i18n.E("cli.err.lang", o.langFlag)
		}
		o.lang = o.langFlag
	}
	i18n.SetReport(o.lang)
	return cfg, nil
}

func loadBase(ctx context.Context, o *options) (*app, error) {
	cfg, err := loadConfig(o)
	if err != nil {
		return nil, err
	}
	cat, err := catalog.Load(ctx, cfg, &http.Client{Timeout: 15 * time.Second}, catalog.DefaultCachePath(), o.refresh)
	if err != nil {
		return nil, err
	}
	for _, w := range cat.Warnings {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), w)
	}
	if o.confidential {
		if o.sovereign != "" && o.sovereign != "require" {
			return nil, i18n.E("cli.err.confidential_sovereign", o.sovereign)
		}
		o.sovereign = "require"
	}
	rt, err := router.New(cfg, cat, o.models, o.sovereign)
	if err != nil {
		return nil, err
	}
	return &app{cfg: cfg, cat: cat, router: rt, confidential: o.sovereign == "require", audit: audit.Nop()}, nil
}

func webTarget(cfg *config.Config, exclude []string) (kind, name string) {
	if name := cfg.WebSearch.MCP; name != "" && !matchGroup(exclude, "mcp_"+name) {
		for _, m := range cfg.MCP {
			if m.Name == name && m.IsEnabled() {
				return "mcp", name
			}
		}
	}
	if cfg.WebSearch.Model != "" {
		return "model", cfg.WebSearch.Model
	}
	return "", ""
}

func resolveWeb(cfg *config.Config, o *options, confidential bool, cited []config.Client) (bool, string, error) {
	if cfg.WebSearch.MCP == "" && cfg.WebSearch.Model == "" {
		return false, "", nil
	}
	switch o.web {
	case "", "yes", "no":
	default:
		return false, "", i18n.E("cli.err.web", o.web)
	}
	kind, target := webTarget(cfg, o.exclude)
	if confidential && !webConfidentialAllowed(cfg, cited, kind, target) {
		if o.web == "yes" {
			return false, "", i18n.E("cli.err.web_confidential")
		}
		return false, i18n.T("web.confidential"), nil
	}
	if target == "" {
		if !matchGroup(o.exclude, "mcp_"+cfg.WebSearch.MCP) {
			return false, "", nil
		}
		if o.web == "yes" {
			return false, "", i18n.E("cli.err.web_excluded", cfg.WebSearch.MCP)
		}
		return false, i18n.T("web.exclude"), nil
	}
	policy, client := webPolicy(cfg, cited)
	switch {
	case o.web == "yes":
		return true, target, nil
	case o.web == "no":
		return false, i18n.T("web.flag"), nil
	case policy == "allow":
		return true, target, nil
	case policy == "deny" && client != "":
		return false, i18n.T("web.client_policy", clientLabel(client)), nil
	case policy == "deny":
		return false, i18n.T("web.policy"), nil
	}
	ok, err := creds.Confirm(i18n.T("web.ask", target))
	if err != nil {
		return false, i18n.T("web.notty"), nil
	}
	if !ok {
		return false, i18n.T("web.denied"), nil
	}
	return true, target, nil
}

func webPolicy(cfg *config.Config, cited []config.Client) (policy, client string) {
	rank := map[string]int{"allow": 0, "ask": 1, "deny": 2}
	policy = cfg.WebSearch.Policy
	first := true
	for _, cl := range cited {
		p, who := cl.WebSearch, cl.Name
		if p == "" {
			p, who = cfg.WebSearch.Policy, ""
		}
		if first || rank[p] > rank[policy] {
			policy, client, first = p, who, false
		}
	}
	return policy, client
}

func webConfidentialAllowed(cfg *config.Config, cited []config.Client, kind, target string) bool {
	n := 0
	for _, cl := range cited {
		if !cfg.Compliance[cl.Compliance].Confidential {
			continue
		}
		policy := cl.WebSearch
		if policy == "" {
			policy = cfg.WebSearch.Policy
		}
		if policy != "allow" && policy != "ask" {
			return false
		}
		n++
	}
	if n == 0 {
		return false
	}
	if kind == "model" {
		prov, _, _ := strings.Cut(target, "/")
		p, ok := cfg.Provider(prov)
		return ok && p.Sovereign
	}
	return true
}

func clientLabel(name string) string { return strings.ToUpper(name) }

func citedClients(cfg *config.Config, forced []string, text string) []config.Client {
	var out []config.Client
	for _, cl := range cfg.Clients {
		if clientCited(cfg, cl, forced, text) {
			out = append(out, cl)
		}
	}
	return out
}

func sessionScope(sess *session.Session, tools []string, request string) ([]string, string) {
	forced := slices.Clone(tools)
	for _, t := range sess.Turns {
		request += "\n" + t.Request
		forced = append(forced, t.Tools...)
	}
	return forced, request
}

func cveDistros(cfg *config.Config, cited []config.Client) []string {
	var out []string
	add := func(list []string) {
		if len(list) == 0 {
			list = cfg.CVE.Sources
		}
		if len(list) == 0 {
			list = sources.Distros
		}
		for _, d := range list {
			if !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	for _, cl := range cited {
		add(cl.CVESources)
	}
	if len(cited) == 0 {
		add(nil)
	}
	return out
}

func (o *options) decideWeb(cfg *config.Config, confidential bool, forced []string, text string) error {
	cited := citedClients(cfg, forced, text)
	o.cveDistros = cveDistros(cfg, cited)
	allowed, why, err := resolveWeb(cfg, o, confidential, cited)
	if err != nil {
		return err
	}
	o.webAllowed = allowed
	if why == "" {
		return nil
	}
	if allowed {
		fmt.Fprintln(os.Stderr, i18n.T("web.on", why))
	} else {
		fmt.Fprintln(os.Stderr, i18n.T("web.off", why))
	}
	return nil
}

type toolFilter struct {
	only, exclude []string
}

func toolGroup(t string) string {
	return strings.TrimSuffix(strings.TrimSuffix(t, "*"), "_")
}

func matchGroup(list []string, prefix string) bool {
	for _, t := range list {
		t = toolGroup(t)
		if t == prefix || strings.HasPrefix(prefix, t+"_") {
			return true
		}
	}
	return false
}

func (f toolFilter) enabled(prefix string) bool {
	if matchGroup(f.exclude, prefix) {
		return false
	}
	return len(f.only) == 0 || matchGroup(f.only, prefix)
}

func (f toolFilter) active(prefix string, on bool) bool {
	if !f.enabled(prefix) {
		return false
	}
	return on || slices.ContainsFunc(f.only, func(t string) bool { return toolGroup(t) == prefix })
}

func expandClients(cfg *config.Config, list []string) []string {
	var out []string
	for _, t := range list {
		var names []string
		for _, in := range cfg.Instances {
			if in.Client != "" && (in.Client == toolGroup(t) || in.Project == toolGroup(t)) && in.IsEnabled() {
				names = append(names, in.Name)
			}
		}
		if len(names) == 0 {
			names = []string{t}
		}
		out = append(out, names...)
	}
	return out
}

func applyVaultEnv(v config.VaultConf) {
	for env, val := range map[string]string{"VAULT_ADDR": v.Addr, "VAULT_NAMESPACE": v.Namespace} {
		if val != "" && os.Getenv(env) == "" {
			os.Setenv(env, val)
		}
	}
}

func renderVars(v any, vars map[string]any) (any, error) {
	switch x := v.(type) {
	case string:
		return template.Render(x, vars)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			r, err := renderVars(e, vars)
			if err != nil {
				return nil, err
			}
			out[i] = r
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			r, err := renderVars(e, vars)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			out[k] = r
		}
		return out, nil
	}
	return v, nil
}

func clientVars(cl config.Client, project string) map[string]any {
	pr, _ := cl.Project(project)
	vars := map[string]any{}
	for k, v := range cl.Vars {
		vars[k] = v
	}
	if project != "" {
		vars["project"] = project
	}
	for k, v := range pr.Vars {
		vars[k] = v
	}
	return vars
}

func newInstance(cfg *config.Config, ic config.Instance, t *template.Template, level access.Level, tunnelURL string) (*template.Instance, error) {
	if t.Document() {
		return nil, i18n.E("cli.err.document_instance", ic.Name, t.Name)
	}
	if t.Special() {
		return nil, i18n.E("cli.err.startup_instance", ic.Name, t.Name, t.Kind)
	}
	cl, _ := cfg.Client(ic.Client)
	pr, _ := cl.Project(ic.Project)
	params := map[string]any{}
	for _, defaults := range []map[string]any{cfg.Params, cl.Params, pr.Params} {
		for k, v := range defaults {
			if _, declared := t.Params[k]; declared {
				params[k] = v
			}
		}
	}
	maps.Copy(params, ic.Params)
	vars := clientVars(cl, ic.Project)
	if tunnelURL != "" {
		vars["tunnel_url"] = tunnelURL
	}
	rendered, err := renderVars(params, vars)
	if err != nil {
		return nil, fmt.Errorf("instance %s: params.%w", ic.Name, err)
	}
	in, err := template.NewInstance(ic.Name, t, rendered.(map[string]any))
	if err != nil {
		return nil, err
	}
	if err := in.ExtendPaths(ic.SSHPaths); err != nil {
		return nil, err
	}
	if err := in.ExtendCommands(ic.Commands); err != nil {
		return nil, err
	}
	if err := in.UseShell(ic.Shell); err != nil {
		return nil, err
	}
	in.SetAccess(level)
	if ic.Client != "" {
		in.Client, in.ClientTerms = ic.Client, append([]string{cl.Name}, cl.Aliases...)
	}
	if ic.Project != "" {
		in.Project, in.ProjectTerms = ic.Project, append([]string{pr.Name}, pr.Aliases...)
	}
	return in, nil
}

func checkToolGroups(cfg *config.Config, lists ...[]string) error {
	groups := []string{"fs", "memory", "evidence", dns.Group}
	for _, m := range cfg.MCP {
		groups = append(groups, "mcp_"+m.Name)
	}
	for _, in := range cfg.Instances {
		groups = append(groups, in.Name)
	}
	for _, list := range lists {
		for _, t := range list {
			if slices.ContainsFunc(groups, func(g string) bool { return matchGroup([]string{t}, g) }) {
				continue
			}
			if slices.Contains(groups, "mcp_"+toolGroup(t)) {
				return i18n.E("cli.err.group_mcp", t, toolGroup(t))
			}
			return i18n.E("cli.err.group", t)
		}
	}
	return nil
}

func setup(ctx context.Context, o *options, withAudit bool) (*app, error) {
	rt, err := loadBase(ctx, o)
	if err != nil {
		return nil, err
	}
	cfg := rt.cfg
	if l := cfg.Vault.Login; l != nil {
		if err := vault.EnsureLogin(ctx, vaultLogin(l, creds.CanPrompt())); err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), i18n.T("cli.warn.vault_login", err))
		}
	}
	rt.pool = llm.NewPool(cfg, &http.Client{})
	rt.setWebOff(!o.webAllowed)
	rt.lang = o.lang
	rt.budget = budget.NewTracker(cfg)
	statuses := budget.FetchAll(ctx, &http.Client{Timeout: 15 * time.Second}, cfg)
	for _, st := range statuses {
		if st.Error != "" {
			fmt.Fprint(os.Stderr, i18n.T("cli.warn.budget_unchecked", st.Provider, st.Error))
		}
	}
	for _, w := range rt.budget.Seed(statuses) {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warn.budget"), w)
	}
	rt.registry = tools.NewRegistry(cfg.Limits.ToolOutputMaxChars)
	filter := toolFilter{only: expandClients(cfg, o.tools), exclude: expandClients(cfg, o.exclude)}
	if err := checkToolGroups(cfg, filter.only, filter.exclude); err != nil {
		return nil, err
	}
	warn := func(msg string) {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), msg)
	}
	if withAudit {
		dir, runID := cfg.Audit.Dir, time.Now().Format("20060102-150405")
		if o.auditDir != "" {
			dir, runID = o.auditDir, "audit"
		}
		a, err := audit.Open(dir, runID)
		if err != nil {
			warn(i18n.T("cli.warn.audit_off", err))
		} else {
			rt.audit = a
			rt.closers = append(rt.closers, func() { _ = a.Close() })
		}
	}
	var envLines []string

	if cfg.Files != nil && filter.enabled("fs") {
		f, warnings, err := files.New(cfg.Files)
		for _, w := range warnings {
			warn(w)
		}
		if err != nil {
			warn(i18n.T("cli.warn.fs_off", err))
		} else {
			rt.registry.Add(f.Tools()...)
			envLines = append(envLines, "- Fichiers locaux: "+strings.Join(cfg.Files.Roots, ", "))
		}
	}
	var mcpCfgs []config.MCPServer
	headless := creds.CanPrompt() != nil
	for _, m := range cfg.MCP {
		if m.Name == cfg.WebSearch.MCP {
			if o.webAllowed && m.IsEnabled() && !matchGroup(o.exclude, "mcp_"+m.Name) && mcpAttended(m, headless, warn) {
				mcpCfgs = append(mcpCfgs, m)
			}
			continue
		}
		if filter.active("mcp_"+m.Name, m.IsEnabled()) && mcpAttended(m, headless, warn) {
			mcpCfgs = append(mcpCfgs, m)
		}
	}
	if len(mcpCfgs) > 0 {
		servers, warnings := mcp.ConnectAll(ctx, mcpCfgs, version)
		for _, w := range warnings {
			warn(w)
		}
		rt.mcpServers = servers
		for _, s := range servers {
			rt.closers = append(rt.closers, func() { _ = s.Close() })
			rt.registry.Add(s.Tools()...)
			envLines = append(envLines, fmt.Sprintf("- MCP %s: %d outils (préfixe mcp_%s)", s.Name(), len(s.Tools()), s.Name()))
		}
	}
	if kind, ref := webTarget(cfg, o.exclude); o.webAllowed && kind == "model" {
		if line := rt.addModelWeb(ref, warn); line != "" {
			envLines = append(envLines, line)
		}
	}
	rt.setupInstances(ctx, o, filter, warn)
	if err := rt.setupTickets(o, warn); err != nil {
		rt.close()
		return nil, err
	}
	rt.setupDAT(o, warn)
	rt.connectTemplateMCP(ctx, warn)
	if err := rt.resolveTicket(ctx, o, warn); err != nil {
		rt.close()
		return nil, err
	}
	rt.baseEnv = envLines
	for _, in := range rt.instances {
		envLines = append(envLines, rt.instanceEnv[in.Name]...)
	}
	if rt.registry.Len() == 0 {
		rt.close()
		return nil, i18n.E("cli.err.no_tools")
	}
	rt.evidence = o.evidence
	rt.memory = memory.NewStore()
	rt.registry.Add(rt.memory.Tools()...)
	if !matchGroup(o.exclude, dns.Group) {
		rt.registry.Add(dns.New())
	}
	if rt.evidence != nil {
		rt.evidence.MaxChars = cfg.Limits.ToolOutputMaxChars
		rt.registry.Add(rt.evidence.Tool(), rt.evidence.SearchTool())
		if o.incident {
			rt.leads = lead.New(rt.memory, rt.evidence, rt.audit)
			rt.journal = o.panic
			rt.registry.Add(rt.leads.Tool())
		}
		rt.change = o.change && len(o.cveIDs) == 0
		rt.upgrade = o.upgrade
		rt.minutes = o.minutes
		rt.citeEvidence = o.withEvidence
		if o.watch {
			rt.watch = watch.New(rt.watchInstance, rt.evidence, rt.audit)
			rt.watch.Go = func(ctx context.Context, question string) error {
				_, err := creds.Ask(ctx, question)
				return err
			}
			if o.watchEvery > 0 {
				rt.watch.Interval = o.watchEvery
			}
			rt.watchFor = o.watchFor
			rt.registry.Add(rt.watch.Tool(), rt.watch.DurationTool())
		}
		if rt.ticketSrc != nil && (o.incident || o.change) {
			rt.tickets = ticket.New(rt.ticketSrc, rt.evidence, rt.audit)
			rt.tickets.SetMain(rt.mainTicket)
			rt.registry.Add(rt.tickets.Tools()...)
		}
		if rt.dat != nil {
			rt.registry.Add(rt.dat.Tools()...)
		}
		if len(o.cveIDs) > 0 {
			rt.cves = cve.New(o.cveIDs, rt.memory, rt.evidence, rt.audit)
			rt.cves.CacheDir = filepath.Join(config.StateDir(), "clotr", "cve")
			rt.cves.Sources = sources.New(o.cveDistros, rt.cves.CacheDir)
			rt.registry.Add(rt.cves.Tools()...)
		}
	}
	rt.environment = strings.Join(envLines, "\n")
	if cfg.WebSearch.MCP != "" {
		for _, n := range rt.registry.Names() {
			if strings.HasPrefix(n, "mcp_"+cfg.WebSearch.MCP+"_") {
				rt.webTools = append(rt.webTools, n)
			}
		}
	}
	mcp.CloseLogins()
	return rt, nil
}

func mcpAttended(m config.MCPServer, headless bool, warn func(string)) bool {
	if m.InteractiveOnly && headless {
		warn(i18n.T("cli.warn.mcp_interactive_only", m.Name))
		return false
	}
	return true
}

func (rt *app) setWebOff(off bool) {
	rt.webOff = off
	rt.pool.SetWebOff(off)
}

func (rt *app) addModelWeb(ref string, warn func(string)) string {
	prov, model, _ := strings.Cut(ref, "/")
	p, _ := rt.cfg.Provider(prov)
	t, err := websearch.New(p, model, rt.cfg.WebSearch.API, rt.cfg.Limits.RequestTimeout.Duration)
	if err != nil {
		warn(i18n.T("cli.warn.web_off", err))
		return ""
	}
	rt.registry.Add(t)
	rt.webTools = append(rt.webTools, t.Name())
	return fmt.Sprintf("- Recherche web: %s (recherche native du modèle %s)", t.Name(), t.Ref())
}

func (rt *app) setupInstances(ctx context.Context, o *options, filter toolFilter, warn func(string)) {
	cfg := rt.cfg
	var active, filtered []config.Instance
	for _, in := range cfg.Instances {
		switch {
		case filter.active(in.Name, in.IsEnabled()):
			active = append(active, in)
		case in.IsEnabled() && !matchGroup(filter.exclude, in.Name):
			filtered = append(filtered, in)
		}
	}
	if len(active)+len(filtered) == 0 {
		return
	}
	set, err := template.Load(cfg.Templates.Dir)
	if err != nil {
		warn(i18n.T("cli.warn.templates_off", err))
		return
	}
	for _, w := range set.Warnings {
		warn(w)
	}
	rt.instanceEnv = map[string][]string{}
	rt.pending = &pending.Store{}
	headless := creds.CanPrompt() != nil
	tunnels := rt.openTunnels(active, warn)
	tunnelURL := func(ic config.Instance) string {
		cl, _ := cfg.Client(ic.Client)
		tc, key := cl.TunnelFor(ic.Project)
		if tc == nil {
			return ""
		}
		if tn := tunnels[key]; tn != nil {
			return tn.URL
		}
		return fmt.Sprintf("socks5h://127.0.0.1:%d", tc.Port)
	}
	for _, ic := range filtered {
		t, ok := set.Get(ic.Template)
		if !ok {
			continue
		}
		in, err := newInstance(cfg, ic, t, o.levelFor(cfg, ic), tunnelURL(ic))
		if err == nil {
			err = in.Defer(ctx, cfg.Templates.CacheDir, cfg.Templates.CacheTTL.Duration, false)
		}
		if err != nil {
			continue
		}
		rt.filtered = append(rt.filtered, in)
		rt.closers = append(rt.closers, in.Close)
	}
	approvals := access.NewApprovals()
	reviewer := rt.newExecReviewer(o, warn)
	for _, ic := range active {
		t, ok := set.Get(ic.Template)
		if !ok {
			warn(i18n.T("cli.warn.template_missing", ic.Name, ic.Template))
			continue
		}
		in, err := newInstance(cfg, ic, t, o.levelFor(cfg, ic), tunnelURL(ic))
		if err == nil {
			in.Mode = o.mode()
			in.Audit = rt.audit.Log
			in.MCP = rt.templateMCP
			in.Warn = warn
			if headless {
				in.Pending = rt.pending
			} else {
				in.Confirm = confirmWithin(cfg.Limits.ConfirmTimeout.Duration)
			}
			in.Approvals = approvals
			in.Review = reviewer.forInstance(ic)
			in.Highlight = progress.Command
			if l, ok := o.ceilings[in.Name]; ok {
				in.RaiseCeiling(l)
			}
			if len(o.cveIDs) > 0 {
				in.SetCeiling(access.Create)
				in.Trusted = func() []string {
					if rt.cves == nil {
						return nil
					}
					return rt.cves.Commands()
				}
			}
			in.Notice = rt.notice(ic.Name, o.quiet)
			if !o.quiet {
				name, tname := ic.Name, t.Name
				in.Activating = func() {
					msg := i18n.T("instance.discovering", name, tname)
					if ev := rt.events.Load(); ev != nil {
						(*ev).Emit(progress.Event{Task: name, Kind: "activation", Detail: msg})
						return
					}
					fmt.Fprintln(os.Stderr, msg)
				}
			}
			err = in.Defer(ctx, cfg.Templates.CacheDir, cfg.Templates.CacheTTL.Duration, o.refresh)
		}
		if err != nil {
			warn(i18n.T("cli.warn.instance_off", err, ic.Name))
			continue
		}
		rt.instances = append(rt.instances, in)
		rt.closers = append(rt.closers, in.Close)
		rt.registry.Add(in.Tools()...)
		rt.registry.AddGroup(in.ToolPrefix())
		rt.registry.AddCompanions(in.ToolPrefix(), in.Companions()...)
		rt.instanceEnv[ic.Name] = in.EnvironmentLines()
	}
}

func (rt *app) runClient() (config.Client, bool) {
	name := ""
	for _, in := range rt.instances {
		switch {
		case in.Client == "":
		case name == "":
			name = in.Client
		case name != in.Client:
			return config.Client{}, false
		}
	}
	if name == "" {
		return config.Client{}, false
	}
	return rt.cfg.Client(name)
}

func (rt *app) setupTickets(o *options, warn func(string)) error {
	cfg := rt.cfg
	wanted := o.ticketFlag != ""
	if !wanted && !o.incident && !o.change {
		return nil
	}
	if !cfg.Tickets.IsEnabled() {
		if wanted {
			return i18n.E("ticket.none")
		}
		return nil
	}
	fail := func(err error) error {
		if wanted {
			return i18n.E("ticket.error", err)
		}
		warn(i18n.T("ticket.off", err))
		return nil
	}
	set, err := template.Load(cfg.Templates.Dir)
	if err != nil {
		return fail(err)
	}
	t, ok := set.Get(cfg.Tickets.Template)
	if !ok {
		return fail(i18n.E("cli.warn.template_missing", "tickets", cfg.Tickets.Template))
	}
	if !t.Tickets() {
		return fail(i18n.E("tpl.tickets.not", t.Name))
	}
	params := map[string]any{}
	cl, single := rt.runClient()
	sources := []map[string]any{cfg.Params}
	if single {
		sources = append(sources, cl.Params)
	}
	for _, defaults := range sources {
		for k, v := range defaults {
			if _, declared := t.Params[k]; declared {
				params[k] = v
			}
		}
	}
	maps.Copy(params, cfg.Tickets.Params)
	vars := map[string]any{}
	if single {
		vars = clientVars(cl, "")
	}
	rendered, err := renderVars(params, vars)
	if err != nil {
		return fail(fmt.Errorf("tickets.params.%w", err))
	}
	in, err := template.NewInstance("tickets", t, rendered.(map[string]any))
	if err != nil {
		return fail(err)
	}
	in.Audit = rt.audit.Log
	in.MCP = rt.templateMCP
	in.Warn = warn
	rt.ticketSrc = in
	return nil
}

func (rt *app) resolveTicket(ctx context.Context, o *options, warn func(string)) error {
	in := rt.ticketSrc
	if in == nil || o.resynth {
		return nil
	}
	explicit := o.ticketFlag != "" && o.ticketFlag != "auto"
	var id string
	if explicit {
		ids := in.TicketIDs(o.ticketFlag)
		if len(ids) != 1 || !strings.EqualFold(ids[0], strings.TrimSpace(o.ticketFlag)) {
			return i18n.E("ticket.bad_id", o.ticketFlag, in.T.IDPattern)
		}
		id = ids[0]
	} else if ids := in.TicketIDs(o.request); len(ids) > 0 {
		id = ids[0]
	} else if o.prevTicket != "" {
		id = o.prevTicket
	} else if o.ticketFlag == "auto" {
		return i18n.E("ticket.no_id", in.T.IDPattern)
	}
	if id == "" {
		return nil
	}
	tk, err := in.TicketGet(ctx, id)
	switch {
	case err != nil && o.ticketFlag != "":
		return i18n.E("ticket.error", err)
	case err != nil:
		warn(i18n.T("ticket.error", err))
		return nil
	case tk == nil && o.ticketFlag != "":
		return i18n.E("ticket.not_found", id)
	case tk == nil:
		warn(i18n.T("ticket.not_found", id))
		return nil
	}
	rt.mainTicket = tk
	rt.audit.Log("ticket", map[string]any{"id": tk.ID, "kind": tk.Kind, "status": tk.Status})
	fmt.Fprintln(os.Stderr, i18n.T("ticket.read", tk.ID, i18n.T("ticket.mode."+tk.Kind), tk.Title))
	from := ""
	switch {
	case o.incident:
		from = template.TicketIncident
	case o.change:
		from = template.TicketChange
	}
	to := from
	switch {
	case o.incident:
	case tk.Kind == template.TicketIncident, tk.Kind == template.TicketChange:
		to = tk.Kind
	case to == "":
		to = template.TicketIncident
	}
	o.incident, o.change = to == template.TicketIncident, to == template.TicketChange
	if from != "" && from != to {
		fmt.Fprintln(os.Stderr, i18n.T("ticket.switch", tk.ID, i18n.T("ticket.mode."+tk.Kind), i18n.T("ticket.mode."+from), i18n.T("ticket.mode."+to)))
		rt.audit.Log("mode_switch", map[string]any{"ticket": tk.ID, "from": from, "to": to})
	} else if o.incident && tk.Kind == template.TicketChange {
		fmt.Fprintln(os.Stderr, i18n.T("ticket.keep", tk.ID, i18n.T("ticket.mode."+tk.Kind), i18n.T("ticket.mode."+to)))
	} else if from == "" {
		fmt.Fprintln(os.Stderr, i18n.T("ticket.mode_line", i18n.T("ticket.mode."+to)))
	}
	return nil
}

func (rt *app) openTunnels(active []config.Instance, warn func(string)) map[string]*tunnel.Tunnel {
	out := map[string]*tunnel.Tunnel{}
	for _, ic := range active {
		cl, ok := rt.cfg.Client(ic.Client)
		if !ok {
			continue
		}
		tc, key := cl.TunnelFor(ic.Project)
		if tc == nil {
			continue
		}
		if _, done := out[key]; done {
			continue
		}
		out[key] = nil
		project := ""
		if pr, ok := cl.Project(ic.Project); ok && pr.Tunnel == tc {
			project = pr.Name
		}
		rendered, err := renderTunnel(*tc, clientVars(cl, project))
		if err != nil {
			warn(i18n.T("tunnel.config", key, err))
			continue
		}
		tn, err := tunnel.Open(key, rendered)
		if err != nil {
			warn(err.Error())
			continue
		}
		if tn.Shared() {
			warn(i18n.T("tunnel.shared", key, tc.Port))
		}
		tn.Warn, tn.Audit = warn, rt.audit.Log
		out[key] = tn
		rt.closers = append(rt.closers, tn.Close)
	}
	return out
}

func renderTunnel(tc config.Tunnel, vars map[string]any) (config.Tunnel, error) {
	fields := map[string]*string{"user": &tc.User, "key_path": &tc.KeyPath, "key_vault": &tc.KeyVault, "key_field": &tc.KeyField, "password_vault": &tc.PasswordVault}
	for name, f := range fields {
		v, err := template.Render(*f, vars)
		if err != nil {
			return tc, fmt.Errorf("%s: %w", name, err)
		}
		*f = v
	}
	hops := make([]string, len(tc.Hops))
	for i, h := range tc.Hops {
		v, err := template.Render(h, vars)
		if err != nil {
			return tc, fmt.Errorf("hops: %w", err)
		}
		hops[i] = v
	}
	tc.Hops = hops
	return tc, nil
}

func (rt *app) connectTemplateMCP(ctx context.Context, warn func(string)) {
	rt.mcpByName = map[string]*mcp.Server{}
	for _, s := range rt.mcpServers {
		rt.mcpByName[s.Name()] = s
	}
	var need []config.MCPServer
	seen := map[string]bool{}
	instances := slices.Clone(rt.instances)
	for _, in := range []*template.Instance{rt.ticketSrc, rt.diagramSrc} {
		if in != nil {
			instances = append(instances, in)
		}
	}
	for _, in := range instances {
		for _, n := range in.MCPServers() {
			if seen[n] || rt.mcpByName[n] != nil {
				continue
			}
			seen[n] = true
			if m, ok := in.MCPInline(n); ok {
				need = append(need, m)
				continue
			}
			i := slices.IndexFunc(rt.cfg.MCP, func(m config.MCPServer) bool { return m.Name == n })
			if i < 0 {
				warn(i18n.T("cli.warn.template_mcp", in.Name, n))
				continue
			}
			need = append(need, rt.cfg.MCP[i])
		}
	}
	if len(need) > 0 {
		servers, warnings := mcp.ConnectForTemplates(ctx, need, version)
		for _, w := range warnings {
			warn(w)
		}
		for _, s := range servers {
			rt.mcpByName[s.Name()] = s
			rt.closers = append(rt.closers, func() { _ = s.Close() })
		}
	}
	for _, in := range rt.instances {
		ts := in.MCPTools(rt.exposedMCP)
		switch {
		case len(ts) > 0:
			rt.registry.Add(ts...)
			rt.instanceEnv[in.Name] = in.EnvironmentLines()
		case len(in.ToolNames()) == 0:
			delete(rt.instanceEnv, in.Name)
		}
	}
}

func (rt *app) exposedMCP(server string) []template.RemoteTool {
	s := rt.mcpByName[server]
	if s == nil {
		return nil
	}
	var out []template.RemoteTool
	for _, t := range s.Tools() {
		if r, ok := t.(template.RemoteTool); ok {
			out = append(out, r)
		}
	}
	return out
}

type templateMCPCaller struct{ s *mcp.Server }

func (c templateMCPCaller) CallTool(ctx context.Context, tool string, args map[string]any) (*template.MCPResult, error) {
	text, data, isErr, err := c.s.CallExposed(ctx, tool, args)
	if err != nil {
		return nil, err
	}
	return &template.MCPResult{Text: text, Data: data, IsError: isErr}, nil
}

func (rt *app) templateMCP(_ context.Context, server string) (template.MCPCaller, error) {
	s := rt.mcpByName[server]
	if s == nil {
		return nil, i18n.E("tpl.mcp.unavailable", server)
	}
	return templateMCPCaller{s}, nil
}

func (rt *app) warnFiltered(text string) {
	n := 0
	for _, in := range rt.filtered {
		if why := in.Mention(text); why != "" {
			rt.audit.Log("instance_filtered", map[string]any{"instance": in.Name, "match": why})
			n++
		}
	}
	if n > 0 {
		fmt.Fprintln(os.Stderr, i18n.T("instances.filtered", i18n.N(n, "instance")))
	}
}

func (rt *app) namesClient(text string) bool {
	for _, cl := range rt.cfg.Clients {
		if template.MentionTerm(text, append([]string{cl.Name}, cl.Aliases...)) != "" {
			return true
		}
		for _, p := range cl.Projects {
			if template.MentionTerm(text, append([]string{p.Name}, p.Aliases...)) != "" {
				return true
			}
		}
	}
	return false
}

func (rt *app) scope(forced []string, text string) (*tools.Registry, string) {
	forced = expandClients(rt.cfg, forced)
	env := append([]string(nil), rt.baseEnv...)
	named := map[string]bool{}
	projects := map[string][]string{}
	var clients []string
	for _, cl := range rt.cfg.Clients {
		for _, p := range cl.Projects {
			if template.MentionTerm(text, append([]string{p.Name}, p.Aliases...)) != "" {
				projects[cl.Name] = append(projects[cl.Name], p.Name)
			}
		}
		if len(projects[cl.Name]) > 0 || template.MentionTerm(text, append([]string{cl.Name}, cl.Aliases...)) != "" {
			named[cl.Name] = true
			clients = append(clients, cl.Name)
		}
	}
	var offered, hidden, targeted []string
	offeredBy := map[string][]string{}
	offeredIn := map[[2]string][]string{}
	for _, in := range rt.instances {
		if !rt.confidential && rt.cfg.Confidential(in.Client) {
			hidden = append(hidden, in.Name)
			env = append(env, fmt.Sprintf("- Instance %s (template %s) : non proposée, le client %s impose un run confidentiel (le nommer, -t %s ou --confidential, pour l'utiliser).", in.Name, in.T.Name, clientLabel(in.Client), in.Client))
			continue
		}
		explicit := slices.ContainsFunc(forced, func(t string) bool {
			return toolGroup(t) == in.Name
		})
		generic := in.MentionGeneric(text) != ""
		cited := named[in.Client] && (len(projects[in.Client]) == 0 || in.Project == "" || slices.Contains(projects[in.Client], in.Project))
		own := in.MentionOwn(text) != ""
		if explicit || own || generic {
			targeted = append(targeted, in.Name)
		}
		if explicit || in.Activated() || own || cited || generic && len(named) == 0 {
			offered = append(offered, in.Name)
			offeredBy[in.Client] = append(offeredBy[in.Client], in.Name)
			if in.Project != "" {
				offeredIn[[2]string{in.Client, in.Project}] = append(offeredIn[[2]string{in.Client, in.Project}], in.Name)
			}
			env = append(env, rt.instanceEnv[in.Name]...)
			continue
		}
		hidden = append(hidden, in.Name)
		if named[in.Client] {
			env = append(env, fmt.Sprintf("- Instance %s (template %s, projet %s) : non proposée, la demande cite le projet %s du client %s et pas celui de cette instance (la nommer, ou -t %s, pour l'utiliser).", in.Name, in.T.Name, in.Project, strings.Join(projects[in.Client], ", "), clientLabel(in.Client), in.Name))
			continue
		}
		if generic {
			env = append(env, fmt.Sprintf("- Instance %s (template %s) : non proposée, la demande cite le client %s et pas cette instance (la nommer, ou -t %s, pour l'utiliser).", in.Name, in.T.Name, clientLabel(strings.Join(clients, ", ")), in.Name))
			continue
		}
		env = append(env, fmt.Sprintf("- Instance %s (template %s) : non proposée pour cette demande, qui ne la mentionne pas (la nommer, ou -t %s, pour l'utiliser).", in.Name, in.T.Name, in.Name))
	}
	for _, cl := range rt.cfg.Clients {
		names := offeredBy[cl.Name]
		if len(names) == 0 {
			continue
		}
		env = append(env, scopeLine("- Client "+clientLabel(cl.Name), cl.Aliases, cl.Context, cl.Vars)+". Instances de ce client : "+strings.Join(names, ", ")+".")
		for _, p := range cl.Projects {
			if names := offeredIn[[2]string{cl.Name, p.Name}]; len(names) > 0 {
				env = append(env, scopeLine("- Projet "+p.Name+" du client "+clientLabel(cl.Name), p.Aliases, p.Context, p.Vars)+". Instances de ce projet : "+strings.Join(names, ", ")+".")
			}
		}
	}
	rt.covered = slices.DeleteFunc(targeted, func(n string) bool { return !slices.Contains(offered, n) })
	if len(rt.covered) == 0 {
		rt.covered = offered
	}
	if len(rt.instances) > 0 {
		rt.audit.Log("instances_scope", map[string]any{"offered": offered, "hidden": hidden, "clients": clients, "projects": projects})
	}
	if len(hidden) == 0 {
		return rt.registry, strings.Join(env, "\n")
	}
	return rt.registry.Without(hidden...), strings.Join(env, "\n")
}

func scopeLine(line string, aliases []string, context string, vars map[string]string) string {
	if len(aliases) > 0 {
		line += " (" + strings.Join(aliases, ", ") + ")"
	}
	if ctx := strings.TrimRight(strings.TrimSpace(context), "."); ctx != "" {
		line += " : " + ctx
	}
	if len(vars) > 0 {
		var refs []string
		for _, k := range slices.Sorted(maps.Keys(vars)) {
			refs = append(refs, k+"="+vars[k])
		}
		line += ". Références : " + strings.Join(refs, ", ")
	}
	return line
}

func (rt *app) notice(instance string, quiet bool) func(task, msg string) {
	var mu sync.Mutex
	var last *progress.Sink
	seen := map[string]bool{}
	return func(task, msg string) {
		ev := rt.events.Load()
		mu.Lock()
		if ev != last {
			last = ev
			clear(seen)
		}
		dup := seen[msg]
		seen[msg] = true
		mu.Unlock()
		if dup {
			return
		}
		rt.audit.Log("notice", map[string]any{"instance": instance, "task": task, "text": msg})
		switch {
		case quiet:
		case ev != nil:
			(*ev).Emit(progress.Event{Task: task, Kind: "notice", Detail: msg})
		default:
			fmt.Fprintln(os.Stderr, msg)
		}
	}
}

func (rt *app) orchestrator(events progress.Sink, reg *tools.Registry, env string) *orchestrator.Orchestrator {
	rt.events.Store(&events)
	runner := rt.newRunner(events, reg)
	runner.Evidence = rt.evidence
	runner.Journal = rt.journal
	if rt.leads != nil {
		rt.leads.Events = events
		runner.Inbox = rt.leads.Inbox
	}
	if rt.tickets != nil {
		rt.tickets.Events = events
	}
	if rt.dat != nil {
		rt.dat.Events = events
	}
	if rt.cves != nil {
		rt.cves.Events = events
		runner.Inbox = rt.cves.Inbox
		runner.InboxFormat = cve.InboxFormat
	}
	return &orchestrator.Orchestrator{
		Cfg:          rt.cfg,
		Router:       rt.router,
		Runner:       runner,
		Tools:        reg,
		Audit:        rt.audit,
		Events:       events,
		Environment:  env,
		Memory:       rt.memory,
		Language:     rt.lang,
		WebTools:     rt.webTools,
		Incident:     rt.leads != nil,
		Change:       rt.change,
		Upgrade:      rt.upgrade,
		Minutes:      rt.minutes,
		CiteEvidence: rt.citeEvidence,
		Watch:        rt.watch,
		WatchFor:     rt.watchFor,
		Tickets:      rt.tickets,
		CVE:          rt.cves,
		DAT:          rt.dat,
		Platforms:    rt.platforms(),
		Journal:      rt.journal,
		PrepareTools: func(ctx context.Context, names []string) {
			rt.prepareCredentials(ctx, reg, names)
		},
	}
}

func (rt *app) platforms() map[string][]string {
	out := map[string][]string{}
	for _, in := range rt.instances {
		if !slices.Contains(rt.covered, in.Name) {
			continue
		}
		var ps []string
		if i := slices.IndexFunc(rt.cfg.Instances, func(c config.Instance) bool { return c.Name == in.Name }); i >= 0 {
			ps = rt.cfg.Instances[i].Platforms
		}
		if len(ps) == 0 {
			ps = in.T.Platforms
		}
		if len(ps) > 0 {
			out[in.Name] = ps
		}
	}
	return out
}

func (rt *app) prepareCredentials(ctx context.Context, reg *tools.Registry, names []string) {
	groups := map[string]bool{}
	for _, n := range names {
		if g := reg.GroupOf(n); g != "" {
			groups[g] = true
		}
	}
	for _, in := range rt.instances {
		if !groups[in.ToolPrefix()] || in.Activated() {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		err := in.PrepareCredentials(ctx)
		f := map[string]any{"instance": in.Name}
		if err != nil {
			f["error"] = err.Error()
		}
		rt.audit.Log("credentials_prepared", f)
	}
}

func cmdModels(ctx context.Context, o *options, w io.Writer) error {
	rt, err := loadBase(ctx, o)
	if err != nil {
		return err
	}
	roles := map[string][]string{}
	labels := map[string][]string{}
	for name := range rt.cfg.Roles {
		cands, err := rt.router.Candidates(name)
		if err != nil {
			roles[name] = []string{i18n.T("cli.models.error") + err.Error()}
			labels[name] = roles[name]
			continue
		}
		for _, c := range cands {
			roles[name] = append(roles[name], c.Ref())
			labels[name] = append(labels[name], progress.ModelLabel(c.Ref(), c.ReasoningEffort[name]))
		}
	}
	statuses := budget.FetchAll(ctx, &http.Client{Timeout: 15 * time.Second}, rt.cfg)
	if o.json {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"fetched_at": rt.cat.FetchedAt, "from_cache": rt.cat.FromCache, "models": rt.cat.Models, "roles": roles, "budgets": statuses})
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, i18n.T("models.head"))
	for _, m := range rt.cat.Models {
		ctxs := "?"
		if m.Context > 0 {
			ctxs = fmt.Sprint(m.Context)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%t\t%s\t%d\t%s\n", m.Provider, m.ID, m.Tier, ctxs, m.Tools, yesNo(m.Sovereign), m.Score(), m.Source)
	}
	tw.Flush()
	src := i18n.T("models.discovery")
	if rt.cat.FromCache {
		src = "cache"
	}
	fmt.Fprintf(w, "\n%s\n\n%s\n", i18n.T("models.fetched", src, rt.cat.FetchedAt.Local().Format(time.DateTime)), i18n.T("models.routing"))
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	names := append([]string{config.RolePlanner}, rt.cfg.WorkerRoles()...)
	names = append(names, config.RoleSynthesizer)
	for _, n := range names {
		r := rt.cfg.Roles[n]
		chain := labels[n]
		if !o.all && len(chain) > 3 {
			chain = append(chain[:3:3], fmt.Sprintf("(+%d)", len(labels[n])-3))
		}
		fmt.Fprintf(tw, "%s\t(tier>=%s tools=%t min_context=%d sovereign=%s)\t%s\n", n, r.Tier, r.Tools, r.MinContext, rt.router.Policy(n), strings.Join(chain, " → "))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(w, "\n"+i18n.T("models.budget"))
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, i18n.T("models.budget.head"))
	for _, p := range rt.cfg.Providers {
		if !p.Budget.Limited() {
			status := i18n.T("budget.undeclared")
			if p.Budget != nil && p.Budget.Unlimited {
				status = i18n.T("budget.unlimited")
			}
			fmt.Fprintf(tw, "%s\t%s\t\t\t\t\t\n", p.Name, status)
		}
	}
	for _, st := range statuses {
		p, _ := rt.cfg.Provider(st.Provider)
		seuils := fmt.Sprintf("min_remaining=%.2f max_run_cost=%.2f", p.Budget.MinRemaining, p.Budget.MaxRunCost)
		switch {
		case st.Error != "":
			fmt.Fprintf(tw, "%s\t%s\t\t\t\t\t%s\n", st.Provider, i18n.T("budget.error", st.Error), seuils)
		case !st.HasMax:
			fmt.Fprintf(tw, "%s\t%.4f $\t%s\t-\t%s\t%s\t%s\n", st.Provider, st.Spend, i18n.T("budget.unlimited"), st.Duration, st.ResetAt, seuils)
		default:
			fmt.Fprintf(tw, "%s\t%.4f $\t%.2f $\t%.4f $\t%s\t%s\t%s\n", st.Provider, st.Spend, st.Max, st.Remaining(), st.Duration, st.ResetAt, seuils)
		}
	}
	return tw.Flush()
}

func cmdTools(ctx context.Context, o *options, w io.Writer) error {
	o.webAllowed = true
	rt, err := setup(ctx, o, false)
	if err != nil {
		return err
	}
	defer rt.close()
	fmt.Fprintln(w, i18n.T("tools.env"))
	fmt.Fprintln(w, rt.environment)
	fmt.Fprintln(w, "\n"+i18n.T("tools.exposed"))
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, n := range rt.registry.Names() {
		desc := rt.registry.Description(n)
		if len(desc) > 100 {
			desc = desc[:100] + "…"
		}
		fmt.Fprintf(tw, "%s\t%s\n", n, desc)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	servers := slices.Clone(rt.mcpServers)
	for _, n := range slices.Sorted(maps.Keys(rt.mcpByName)) {
		if s := rt.mcpByName[n]; !slices.Contains(servers, s) {
			servers = append(servers, s)
		}
	}
	for _, s := range servers {
		if sk := s.Skipped(); len(sk) > 0 {
			fmt.Fprintf(w, "\n%s\n  %s\n", i18n.T("tools.skipped", s.Name()), strings.Join(sk, "\n  "))
		}
	}
	return nil
}

func cmdTemplatesTest(ctx context.Context, o *options, dir, name string, w io.Writer) error {
	if dir != "" {
		integrity.Exempt()
	}
	if dir == "" {
		cfg, err := loadConfig(o)
		if err != nil {
			return err
		}
		dir = cfg.Templates.Dir
	}
	set, err := template.Load(dir)
	if err != nil {
		return err
	}
	for _, wn := range set.Warnings {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), wn)
	}
	t, ok := set.Get(name)
	if !ok {
		return i18n.E("cli.err.template_not_in", name, dir)
	}
	passed, failed, err := template.RunTests(ctx, t, w)
	if err != nil {
		return err
	}
	fmt.Fprint(w, i18n.T("cli.templates_test.summary", passed, failed))
	if failed > 0 {
		return i18n.E("cli.err.tests_failed", failed)
	}
	return nil
}

func cmdTemplates(o *options, args []string, w io.Writer) error {
	cfg, err := loadConfig(o)
	if err != nil {
		return err
	}
	set, err := template.Load(cfg.Templates.Dir)
	if err != nil {
		return err
	}
	for _, wn := range set.Warnings {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), wn)
	}
	if len(args) == 1 {
		t, ok := set.Get(args[0])
		if !ok {
			return i18n.E("cli.err.template_missing", args[0])
		}
		if _, err := w.Write(t.Raw); err != nil {
			return err
		}
		if t.ScriptSrc != nil {
			fmt.Fprintf(w, "\n# --- %s ---\n", t.ScriptPath)
			_, err := w.Write(t.ScriptSrc)
			return err
		}
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, i18n.T("templates.head"))
	for _, t := range set.All() {
		var users []string
		for _, in := range cfg.Instances {
			if in.Template == t.Name {
				users = append(users, in.Name)
			}
		}
		for _, st := range cfg.Startup {
			if st.Template == t.Name {
				users = append(users, st.Name)
			}
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\n", t.Name, t.Version, t.Source, strings.Join(users, ","), t.Description)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(w, "\n"+i18n.T("templates.dir", cfg.Templates.Dir))
	if len(cfg.Instances) == 0 {
		return nil
	}
	fmt.Fprintln(w, "\n"+i18n.T("instances.title"))
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, i18n.T("instances.head"))
	for _, in := range cfg.Instances {
		state := i18n.T("instances.enabled")
		if !in.IsEnabled() {
			state = i18n.T("instances.disabled")
		}
		if _, ok := set.Get(in.Template); !ok {
			state = i18n.T("instances.missing")
		} else if t, _ := set.Get(in.Template); t != nil {
			if t.Document() {
				state = i18n.T("cli.err.document_instance", in.Name, t.Name)
			} else if t.Special() {
				state = i18n.T("cli.err.startup_instance", in.Name, t.Name, t.Kind)
			} else if ti, err := template.NewInstance(in.Name, t, in.Params); err != nil {
				state = err.Error()
			} else if err := ti.ExtendPaths(in.SSHPaths); err != nil {
				state = err.Error()
			} else if err := ti.ExtendCommands(in.Commands); err != nil {
				state = err.Error()
			} else if err := ti.UseShell(in.Shell); err != nil {
				state = err.Error()
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", in.Name, in.Template, state)
	}
	return tw.Flush()
}

func cmdPlan(ctx context.Context, o *options, args []string, w io.Writer) error {
	request, err := readRequest(args)
	if err != nil {
		return err
	}
	i18n.UIFrom(request)
	cfg, err := loadConfig(o)
	if err != nil {
		return err
	}
	if err := o.applyCompliance(cfg, o.tools, request, false); err != nil {
		return err
	}
	if err := o.decideWeb(cfg, o.confidential || o.sovereign == "require", o.tools, request); err != nil {
		return err
	}
	rt, err := setup(ctx, o, true)
	if err != nil {
		return err
	}
	defer rt.close()
	events := newProgress(o, rt.cfg.Limits.MaxSteps, "")
	defer events.Close()
	rt.audit.Log("plan_start", map[string]any{"request": request, "version": version})
	rt.warnFiltered(request)
	reg, env := rt.scope(o.tools, request)
	orch := rt.orchestrator(events, reg, env)
	p, err := orch.Plan(ctx, request)
	events.Close()
	if rt.audit.Path != "" {
		fmt.Fprintln(os.Stderr, "audit:", rt.audit.Path)
	}
	if err != nil {
		return err
	}
	for _, t := range p.Tasks {
		model := "?"
		if cands, err := rt.router.Candidates(t.Role); err == nil {
			model = cands[0].Ref()
			if len(cands) > 1 {
				model += i18n.T("plan.fallbacks", len(cands)-1)
			}
		}
		fmt.Fprint(w, i18n.T("plan.task", t.ID, t.Role, model, t.Goal))
		if len(t.Tools) > 0 {
			fmt.Fprint(w, i18n.T("plan.tools", strings.Join(t.Tools, ", ")))
		}
		if len(t.DependsOn) > 0 {
			fmt.Fprint(w, i18n.T("plan.deps", strings.Join(t.DependsOn, ", ")))
		}
	}
	return nil
}

const directAuto = "auto"

func (o *options) directRole() string {
	if o.direct == directAuto {
		return ""
	}
	return o.direct
}

func openRun(ctx context.Context, o *options, request string) (*session.Session, *app, error) {
	cfg, err := loadConfig(o)
	if err != nil {
		return nil, nil, err
	}
	sess, err := openSession(cfg, o, request)
	if err != nil {
		return nil, nil, err
	}
	o.inheritMode(sess)
	forced, text := sessionScope(sess, o.tools, request)
	if err := o.decideWeb(cfg, sess.Confidential, forced, text); err != nil {
		return nil, nil, err
	}
	next := len(sess.Turns) + 1
	o.evidence = evidence.Open("", next)
	importPriorEvidence(sess, o.evidence, next)
	rt, err := setup(ctx, o, false)
	if err != nil {
		return nil, nil, err
	}
	rt.closers = append(rt.closers, func() { _ = rt.audit.Close() })
	if err := rt.startSession(ctx, o, sess, request); err != nil {
		rt.close()
		return nil, nil, err
	}
	prior, err := sess.LoadMemory()
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warn.memory"), err)
	}
	rt.memory.Load(prior)
	return sess, rt, nil
}

type turnOutcome struct {
	report  *orchestrator.Report
	err     error
	n       int
	dir     string
	used    []usedModel
	costs   []budget.Line
	info    []string
	comment string
}

func (rt *app) runTurn(ctx context.Context, o *options, sess *session.Session, request string, events progress.Sink, answer func(string)) turnOutcome {
	history := sess.History(20000)
	turn, turnDir, err := sess.NewTurn(request)
	if err != nil {
		return turnOutcome{err: err}
	}
	n := turn.N
	sess.Turns[n-1].Tools = o.tools
	sess.Turns[n-1].Exclude = o.exclude
	sess.Turns[n-1].CVE = o.cveIDs
	switch {
	case rt.dat != nil:
		sess.Turns[n-1].Mode, sess.Turns[n-1].DAT = rt.dat.Mode(), rt.dat.Variant
		rt.dat.Begin(turnDir)
	case rt.change:
		sess.Turns[n-1].Mode = template.TicketChange
	case rt.upgrade:
		sess.Turns[n-1].Mode = report.ModeUpgrade
	case rt.minutes:
		sess.Turns[n-1].Mode = report.ModeMinutes
	case rt.watch != nil:
		sess.Turns[n-1].Mode = report.ModeWatch
		rt.watch.Dir = filepath.Join(turnDir, "watch")
	case rt.leads != nil:
		sess.Turns[n-1].Mode = template.TicketIncident
	}
	if rt.mainTicket != nil {
		sess.Turns[n-1].Ticket = rt.mainTicket.ID
	}
	if err := sess.Save(); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warn.session"), err)
	}
	rt.evidence.Begin(filepath.Join(turnDir, "evidence"), n)
	if rt.pending != nil {
		rt.pending.Begin(filepath.Join(turnDir, pending.FileName))
	}
	if err := rt.audit.Reopen(turnDir, "audit"); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warn.audit"), err)
	}
	rt.budget.NewRun()
	fmt.Fprintln(os.Stderr, i18n.T("session.start", o.sessName(sess.Name), n, filepath.Join(turnDir, "audit.jsonl")))
	if rt.journal {
		fmt.Fprintln(os.Stderr, i18n.T("journal.dir", filepath.Join(turnDir, "evidence")))
	}
	rt.audit.Log("run_start", map[string]any{"request": request, "version": version, "tools": rt.registry.Names(), "session": sess.Name, "turn": n, "memory_loaded": len(rt.memory.All()), "web": o.webAllowed, "direct": o.direct, "access": o.access.String(), "access_set": o.accessSet})
	mention := request
	forced := slices.Clone(o.tools)
	for _, t := range sess.Turns[:n-1] {
		mention += "\n" + t.Request
		forced = append(forced, t.Tools...)
	}
	if tk := rt.mainTicket; tk != nil && !rt.namesClient(mention) {
		mention += "\n" + strings.Join(tk.Scope, " ") + "\n" + tk.Title + "\n" + tk.Description
		rt.audit.Log("ticket_scope", map[string]any{"ticket": tk.ID, "scope": tk.Scope})
	}
	rt.warnFiltered(mention)
	reg, env := rt.scope(forced, mention)
	if reg, env, err = rt.datScope(reg, env, o); err != nil {
		rt.audit.Log("run_end", map[string]any{"error": err.Error()})
		rt.saveTurn(sess, n, turnDir, nil, err, nil, nil)
		return turnOutcome{err: err, n: n, dir: turnDir}
	}
	sess.Turns[n-1].Clients, sess.Turns[n-1].Projects = rt.clientsIn(reg), rt.projectsIn(reg)
	if levels := accessSummary(rt.instances, reg); levels != "" {
		sess.Turns[n-1].Access = levels
		fmt.Fprintln(os.Stderr, i18n.T("access.line", levels))
		rt.audit.Log("access", map[string]any{"levels": levels})
	}
	if rt.watch != nil {
		rt.watch.Events = events
		rt.watch.Scope(watchScope(rt.instances, reg))
	}
	orch := rt.orchestrator(events, reg, env)
	orch.History, orch.Turn = history, n
	orch.AfterTask = rt.budgetRefresher(events)
	orch.OnAnswer = answer
	orch.Oral = o.speak
	if rt.resume != nil {
		rt.resume.Call = func(ctx context.Context, it pending.Item) (string, error) { return rt.callPending(ctx, reg, it) }
		orch.Resume = rt.resume
	}
	orch.EvidenceDisplay = func(p string) string {
		if rel, err := filepath.Rel(sess.Dir(), p); err == nil {
			return rel
		}
		return p
	}
	var report *orchestrator.Report
	var runErr error
	if o.direct != "" {
		report, runErr = orch.Direct(ctx, request, o.directRole())
	} else {
		conclude := orch.Interrupt
		interruptHook.Store(&conclude)
		orch.OnResult = rt.resultSaver(sess, turnDir)
		report, runErr = orch.Run(ctx, request)
		interruptHook.Store(nil)
	}
	var comment string
	if report != nil && report.Markdown != "" && ctx.Err() == nil {
		comment = writeComment(orch, report.Markdown, turnDir)
	}
	queued := rt.pending.Items()
	if report != nil && report.Markdown != "" && len(queued) > 0 {
		report.Markdown = withPendingSection(report.Markdown, queued, o.sessName(sess.Name))
	}
	writeOral(turnDir, report)
	cleaned := rt.cleanup(ctx)
	used := rt.usedModels(report)
	costs := rt.budget.Summary()
	rt.audit.Log("run_end", map[string]any{"error": errString(runErr), "models": used, "costs": costs, "memory": rt.memory.Stats()})
	rt.saveTurn(sess, n, turnDir, report, runErr, used, costs)
	res := turnOutcome{report: report, err: runErr, n: n, dir: turnDir, used: used, costs: costs, info: cleaned, comment: comment}
	if comment != "" {
		res.info = append(res.info, i18n.T("ticket.comment_saved", filepath.Join(turnDir, "comment.txt")))
	}
	if rt.dat != nil {
		for _, d := range rt.dat.Diagrams() {
			var files []string
			for _, f := range []string{d.PNG, d.Drawio} {
				if f != "" {
					files = append(files, filepath.Join(turnDir, f))
				}
			}
			if len(files) > 0 {
				res.info = append(res.info, i18n.T("dat.diagram_files", strings.Join(files, ", ")))
			}
		}
	}
	if len(used) > 0 {
		var parts, foreign []string
		for _, u := range used {
			parts = append(parts, u.Ref)
			if !u.Sovereign {
				foreign = append(foreign, u.Ref)
			}
		}
		res.info = append(res.info, i18n.T("models.used", strings.Join(parts, ", ")))
		if len(foreign) > 0 {
			res.info = append(res.info, i18n.T("models.foreign", strings.Join(foreign, ", ")))
		} else {
			res.info = append(res.info, i18n.T("models.allsov"))
		}
	}
	for _, c := range costs {
		res.info = append(res.info, i18n.T("cost.line", c.String()))
	}
	mst := rt.memory.Stats()
	res.info = append(res.info, i18n.T("memory.line", i18n.N(mst.Entries, "entry"), mst.Sovereign, mst.ExposedToForeign))
	if err := rt.evidence.Save(); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warn.evidence"), err)
	}
	if k := rt.evidence.Len(); k > 0 {
		res.info = append(res.info, i18n.T("evidence.line", k, filepath.Join(turnDir, "evidence"), sess.Name))
	}
	if len(queued) > 0 {
		res.info = append(res.info, i18n.T("pending.line", len(queued), filepath.Join(turnDir, pending.FileName), o.sessName(sess.Name)))
	}
	res.info = append(res.info, i18n.T("session.line", o.sessName(sess.Name), n, sess.Dir()))
	return res
}

func (o *options) levelFor(cfg *config.Config, ic config.Instance) access.Level {
	if o.accessSet {
		return o.access
	}
	cl, _ := cfg.Client(ic.Client)
	l, _ := access.Parse(cl.Access)
	return l
}

func offeredInstances(instances []*template.Instance, reg *tools.Registry) []*template.Instance {
	names := reg.Names()
	var out []*template.Instance
	for _, in := range instances {
		if slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, in.ToolPrefix()) }) {
			out = append(out, in)
		}
	}
	return out
}

func accessSummary(instances []*template.Instance, reg *tools.Registry) string {
	by := map[access.Level][]string{}
	for _, in := range offeredInstances(instances, reg) {
		if in.Access() != access.Read {
			by[in.Access()] = append(by[in.Access()], in.Name)
		}
	}
	var parts []string
	for _, l := range []access.Level{access.Exec, access.Create} {
		if len(by[l]) > 0 {
			parts = append(parts, i18n.T("access.instances", l, strings.Join(by[l], ", ")))
		}
	}
	return strings.Join(parts, ", ")
}

func confirmWithin(within time.Duration) func(context.Context, string) (access.Answer, error) {
	return func(ctx context.Context, question string) (access.Answer, error) {
		if within > 0 {
			question = "\n" + i18n.T("confirm.deadline", int(within.Seconds())) + question
		}
		s, err := creds.AskWithin(ctx, question, within)
		if errors.Is(err, creds.ErrNoAnswer) {
			return access.No, access.ErrNoAnswer
		}
		if err != nil {
			return access.No, err
		}
		return access.ParseAnswer(s), nil
	}
}

func (rt *app) cleanup(ctx context.Context) []string {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	var out []string
	for _, in := range rt.instances {
		for _, r := range in.Cleanup(ctx) {
			if r.Err != nil {
				out = append(out, i18n.T("cli.warning")+" "+i18n.T("access.cleanup_failed", r.Resource, r.Err))
			} else {
				out = append(out, i18n.T("access.cleanup_ok", r.Resource))
			}
		}
	}
	return out
}

func cmdRun(ctx context.Context, o *options, args []string, w io.Writer) error {
	var err error
	if o.access, err = access.Parse(o.accessFlag); err != nil {
		return err
	}
	if o.panic {
		o.incident = true
	}
	if o.incident && (o.chat || o.direct != "") {
		return i18n.E("cli.err.incident_modes")
	}
	if o.change && (o.incident || o.cveFlag != "" || o.chat || o.direct != "") {
		return i18n.E("cli.err.change_modes")
	}
	if o.ticketFlag != "" && (o.cveFlag != "" || o.chat || o.direct != "") {
		return i18n.E("cli.err.ticket_modes")
	}
	if o.upgrade && (o.incident || o.change || o.cveFlag != "" || o.ticketFlag != "" || o.chat || o.direct != "" || o.datFlag != "" || o.diagramFlag != "") {
		return i18n.E("cli.err.upgrade_modes")
	}
	if o.watch && (o.incident || o.change || o.upgrade || o.cveFlag != "" || o.ticketFlag != "" || o.chat || o.direct != "" || o.datFlag != "" || o.diagramFlag != "") {
		return i18n.E("cli.err.watch_modes")
	}
	if o.minutes && (o.incident || o.change || o.upgrade || o.watch || o.cveFlag != "" || o.ticketFlag != "" || o.chat || o.direct != "" || o.datFlag != "" || o.diagramFlag != "") {
		return i18n.E("cli.err.minutes_modes")
	}
	if !o.watch && (o.watchFor != 0 || o.watchEvery != 0) || o.watchFor < 0 || o.watchEvery < 0 {
		return i18n.E("cli.err.watch_for")
	}
	if o.cveFlag != "" && (o.incident || o.chat || o.direct != "") {
		return i18n.E("cve.modes")
	}
	if err := o.resolveDAT(); err != nil {
		return err
	}
	if o.chat {
		return cmdChat(ctx, o, args)
	}
	if err := o.resolveExport(); err != nil {
		return err
	}
	if len(args) == 0 && o.ticketFlag != "" && o.ticketFlag != "auto" {
		args = []string{o.ticketFlag}
	}
	var src *pendingSource
	if o.pendingRun {
		if src, err = preparePending(o, args); err != nil {
			return err
		}
		args = []string{src.request}
	}
	request, err := readRequest(args)
	if err != nil {
		return err
	}
	i18n.UIFrom(request)
	o.request = request
	if o.cveFlag != "" && src == nil {
		if o.cveIDs = cve.Subjects(o.cveFlag, request); len(o.cveIDs) == 0 {
			return i18n.E("cve.no_id")
		}
	}
	sess, rt, err := openRun(ctx, o, request)
	if err != nil {
		return err
	}
	defer rt.close()
	if o.cveFlag != "" {
		fmt.Fprintln(os.Stderr, i18n.T("cve.mode", strings.Join(o.cveIDs, ", ")))
		if !o.webAllowed && slices.ContainsFunc(o.cveIDs, func(id string) bool { return !sources.Official(id) }) {
			fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), i18n.T("cve.no_web"))
		}
	}
	if src != nil {
		if err := rt.askPending(ctx, src); err != nil {
			return err
		}
	}
	var sp *speech
	var answer func(string)
	if o.speak {
		i18n.ReportFrom(o.lang, request)
		if sp, err = newSpeech(ctx, rt.cfg, sess.Confidential, warnLine); err != nil {
			return err
		}
		defer sp.close()
		answer = sp.live()
	}
	events := newProgress(o, rt.cfg.Limits.MaxSteps, sess.Name)
	defer events.Close()
	var sink progress.Sink = events
	if sp != nil {
		sink = rt.startSpeech(ctx, sp, request, events)
	}
	res := rt.runTurn(ctx, o, sess, request, sink, answer)
	events.Close()
	if sp != nil {
		sp.finish(ctx, res.report)
		defer sp.wait()
	}
	if src != nil {
		if err := src.save(rt.resume.Items, res.n); err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), err)
		}
	}
	for _, l := range res.info {
		fmt.Fprintln(os.Stderr, l)
	}
	fmt.Fprintln(os.Stderr, i18n.T("session.refine", o.sessName(sess.Name)))
	report, runErr := res.report, res.err
	if report == nil {
		return runErr
	}
	md := o.fullReport(report.Markdown, sess.Dir())
	if o.json {
		doc := rt.reportDoc(map[string]any{"plan": report.Plan, "results": report.Results, "report": md, "model": report.Model, "models_used": res.used, "costs": res.costs}, res.comment)
		out, _ := json.MarshalIndent(doc, "", "  ")
		if err := writeReport(w, o.output, append(out, '\n'), nil); err != nil {
			return err
		}
	} else if md != "" {
		if o.output != "" {
			if err := writeReport(w, o.output, []byte(md+"\n"), nil); err != nil {
				return err
			}
		} else {
			writeMarkdown(w, md, o.raw || o.withEvidence)
		}
	}
	if o.exportFmt != "" && md != "" {
		if err := exportReport(ctx, o, rt.cfg, sess, len(sess.Turns), md); err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("cli.error"), err)
			if runErr == nil {
				runErr = err
			}
		}
	}
	writeRecap(o, rt.cfg, sess, len(sess.Turns), report.Markdown)
	return runErr
}

func (rt *app) reportDoc(doc map[string]any, comment string) map[string]any {
	doc["memory"] = rt.memory.All()
	if rt.leads != nil {
		doc["leads"] = rt.leads.Leads()
	}
	if rt.cves != nil {
		doc["cve"] = map[string]any{"advisories": rt.cves.Advisories(), "findings": rt.cves.Findings()}
	}
	if rt.dat != nil {
		doc["dat"] = map[string]any{"variant": rt.dat.Variant, "mode": rt.dat.Mode(), "diagrams": rt.dat.Diagrams()}
	}
	if rt.tickets != nil {
		doc["tickets"] = map[string]any{"ticket": rt.tickets.Main(), "related": rt.tickets.Related()}
	}
	if comment != "" {
		doc["comment"] = comment
	}
	return doc
}

func writeComment(orch *orchestrator.Orchestrator, md, dir string) string {
	c := orch.Comment(md)
	if c == "" {
		return ""
	}
	if err := os.WriteFile(filepath.Join(dir, "comment.txt"), []byte(c+"\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warn.session"), err)
	}
	return c
}

func withRequest(md string, turns []session.Turn) string {
	if strings.TrimSpace(md) == "" || len(turns) == 0 {
		return md
	}
	if last := turns[len(turns)-1]; clientDocument(last) || last.Mode == template.TicketIncident || last.Mode == template.TicketChange {
		return stripRequest(md)
	}
	var b strings.Builder
	for i, t := range turns {
		if i > 0 {
			b.WriteString(">\n")
		}
		for j, l := range strings.Split(strings.TrimSpace(t.Request), "\n") {
			if j == 0 && len(turns) > 1 {
				l = fmt.Sprintf("**%d.** %s", t.N, l)
			}
			b.WriteString(strings.TrimRight("> "+l, " \t\r") + "\n")
		}
	}
	return b.String() + "\n---\n\n" + stripRequest(md)
}

func (rt *app) clientsIn(reg *tools.Registry) []string {
	groups := reg.Groups()
	var out []string
	for _, in := range rt.instances {
		if in.Client != "" && slices.Contains(groups, in.ToolPrefix()) && !slices.Contains(out, in.Client) {
			out = append(out, in.Client)
		}
	}
	slices.Sort(out)
	return out
}

func (rt *app) projectsIn(reg *tools.Registry) []string {
	groups := reg.Groups()
	var out []string
	for _, in := range rt.instances {
		if in.Project != "" && slices.Contains(groups, in.ToolPrefix()) && !slices.Contains(out, in.Project) {
			out = append(out, in.Project)
		}
	}
	slices.Sort(out)
	return out
}

func scopeFromAudit(path string, instances []config.Instance) (clients, projects []string) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var ev struct {
			Kind     string              `json:"kind"`
			Clients  []string            `json:"clients"`
			Projects map[string][]string `json:"projects"`
			Offered  []string            `json:"offered"`
		}
		if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.Kind == "instances_scope" {
			for _, in := range instances {
				if in.Project != "" && slices.Contains(ev.Offered, in.Name) && !slices.Contains(projects, in.Project) {
					projects = append(projects, in.Project)
				}
			}
			for _, ps := range ev.Projects {
				for _, p := range ps {
					if !slices.Contains(projects, p) {
						projects = append(projects, p)
					}
				}
			}
			slices.Sort(ev.Clients)
			slices.Sort(projects)
			return ev.Clients, projects
		}
	}
	return nil, nil
}

func clientDocument(t session.Turn) bool {
	return t.DAT == dat.Clean || t.Mode == report.ModeMinutes
}

func stripRequest(md string) string {
	lines := strings.Split(md, "\n")
	quoted := false
	for i, l := range lines {
		switch t := strings.TrimSpace(l); {
		case t == "":
		case strings.HasPrefix(t, ">"):
			quoted = true
		case t == "---" && quoted:
			return strings.TrimLeft(strings.Join(lines[i+1:], "\n"), "\n")
		default:
			return md
		}
	}
	return md
}

func (o *options) fullReport(md, sessDir string) string {
	if md == "" {
		return md
	}
	if !o.withEvidence {
		for _, t := range i18n.All("evidence.title") {
			if body, ok := evidence.StripAnnex(md, t); ok {
				md = body + "\n"
			}
		}
		return report.StripEvidence(md)
	}
	titles, full, missing := i18n.All("evidence.title"), i18n.All("evidence.full"), i18n.All("evidence.missing")
	for i, t := range titles {
		if body, ok := evidence.StripAnnex(md, t); ok {
			return evidence.WithContent(body, sessDir, full[i], missing[i])
		}
	}
	return evidence.WithContent(md, sessDir, i18n.R("evidence.full"), i18n.R("evidence.missing"))
}

func writeReport(w io.Writer, path string, out []byte, runErr error) error {
	if path == "" {
		_, _ = w.Write(out)
		return runErr
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, i18n.T("cli.report"), path)
	return runErr
}

func writeMarkdown(w io.Writer, md string, raw bool) {
	f, ok := w.(*os.File)
	if raw || !ok || !term.IsTerminal(f.Fd()) {
		_, _ = io.WriteString(w, md+"\n")
		return
	}
	width, _, err := term.GetSize(f.Fd())
	if err != nil || width <= 0 {
		width = 100
	}
	dark := true
	if term.IsTerminal(os.Stdin.Fd()) {
		dark = lipgloss.HasDarkBackground(os.Stdin, f)
	}
	_, _ = io.WriteString(w, markdown.Render(md, min(width, 120), dark)+"\n")
}

func cmdChat(ctx context.Context, o *options, args []string) error {
	if o.json || o.output != "" || o.withEvidence || o.exportFmt != "" {
		return i18n.E("cli.err.chat_flags")
	}
	if !term.IsTerminal(os.Stdin.Fd()) || !term.IsTerminal(os.Stderr.Fd()) {
		return i18n.E("cli.err.chat_tty")
	}
	initial := strings.TrimSpace(strings.Join(args, " "))
	i18n.UIFrom(initial)
	sess, rt, err := openRun(ctx, o, initial)
	if err != nil {
		return err
	}
	defer rt.close()
	var sp *speech
	if o.speak {
		if sp, err = newSpeech(ctx, rt.cfg, sess.Confidential, warnLine); err != nil {
			return err
		}
		defer sp.close()
	}
	var hush func()
	if sp != nil {
		hush = sp.hush
	}
	err = progress.RunChat(ctx, os.Stderr, progress.ChatOptions{
		Hush:     hush,
		Title:    sess.Name,
		MaxSteps: rt.cfg.Limits.MaxSteps,
		Initial:  initial,
		OnStart:  func(suspend func() func()) { creds.Suspend = suspend },
		Turn: func(ctx context.Context, request string, events progress.Sink, answer func(string)) progress.TurnResult {
			i18n.UIFrom(request)
			if sp != nil {
				i18n.ReportFrom(o.lang, request)
				sp.begin()
				events = rt.startSpeech(ctx, sp, request, events)
				live := sp.live()
				shown := answer
				answer = func(text string) {
					live(text)
					shown(report.HideOral(text))
				}
			}
			res := rt.runTurn(ctx, o, sess, request, events, answer)
			if sp != nil {
				sp.finish(ctx, res.report)
			}
			out := progress.TurnResult{Info: res.info, Err: res.err}
			if res.report != nil && res.report.Markdown != "" {
				out.Markdown = res.report.Markdown
				out.Path = sess.ReportPath(res.n, "md")
				out.Info = append(out.Info, i18n.T("chat.report", out.Path))
			}
			return out
		},
	})
	creds.Suspend = nil
	if len(sess.Turns) > 0 {
		fmt.Fprintln(os.Stderr, i18n.T("session.line", o.sessName(sess.Name), len(sess.Turns), sess.Dir()))
		fmt.Fprintln(os.Stderr, i18n.T("session.refine", o.sessName(sess.Name)))
	}
	return err
}

func (rt *app) budgetRefresher(events progress.Sink) func(context.Context) {
	var busy atomic.Bool
	hc := &http.Client{Timeout: 15 * time.Second}
	return func(ctx context.Context) {
		used := rt.budget.Used()
		if len(used) == 0 || !busy.CompareAndSwap(false, true) {
			return
		}
		defer busy.Store(false)
		for _, ex := range rt.budget.Refresh(budget.FetchAll(ctx, hc, rt.cfg, used...)) {
			events.Emit(progress.Event{Task: "budget", Kind: "budget", Model: ex.Provider, Detail: i18n.T("budget.dropped", ex.Reason)})
			rt.audit.Log("budget_exhausted", map[string]any{"provider": ex.Provider, "reason": ex.Reason})
		}
	}
}

func (o *options) mode() string {
	if o.upgrade {
		return report.ModeUpgrade
	}
	if o.watch {
		return report.ModeWatch
	}
	if o.minutes {
		return report.ModeMinutes
	}
	return ""
}

func (o *options) inheritMode(sess *session.Session) {
	if o.incident || o.change || o.upgrade || o.watch || o.minutes || o.cveFlag != "" || o.chat || o.direct != "" || o.datVariant != "" {
		return
	}
	for i := len(sess.Turns) - 1; i >= 0; i-- {
		t := sess.Turns[i]
		if len(t.CVE) > 0 {
			return
		}
		if o.ticketFlag == "" && o.restoreDAT(t) {
			fmt.Fprintln(os.Stderr, i18n.T("session.mode_inherited", i18n.T("dat.mode."+t.Mode)+" ("+t.DAT+")", t.N))
			return
		}
		switch t.Mode {
		case template.TicketIncident:
			o.incident = true
		case template.TicketChange:
			o.change = true
		case report.ModeUpgrade:
			if o.ticketFlag == "" {
				o.upgrade = true
				fmt.Fprintln(os.Stderr, i18n.T("session.mode_inherited", i18n.T("upgrade.mode"), t.N))
			}
			return
		case report.ModeWatch:
			if o.ticketFlag == "" {
				o.watch = true
				fmt.Fprintln(os.Stderr, i18n.T("session.mode_inherited", i18n.T("watch.mode"), t.N))
			}
			return
		case report.ModeMinutes:
			if o.ticketFlag == "" {
				o.minutes = true
				fmt.Fprintln(os.Stderr, i18n.T("session.mode_inherited", i18n.T("minutes.mode"), t.N))
			}
			return
		default:
			continue
		}
		if o.ticketFlag == "" {
			o.prevTicket = t.Ticket
		}
		fmt.Fprintln(os.Stderr, i18n.T("session.mode_inherited", i18n.T("ticket.mode."+t.Mode), t.N))
		return
	}
}

func openSession(cfg *config.Config, o *options, request string) (*session.Session, error) {
	if o.session == "" {
		if err := o.applyCompliance(cfg, o.tools, request, false); err != nil {
			return nil, err
		}
		s := session.New(cfg.Sessions.Dir, o.confidential || o.sovereign == "require", o.sovereign)
		s.Language = o.lang
		return s, nil
	}
	sess, err := session.Open(cfg.Sessions.Dir, o.session)
	if err != nil {
		return nil, err
	}
	forced, text := sessionScope(sess, o.tools, request)
	if err := o.applyCompliance(cfg, forced, text, sess.Confidential); err != nil {
		return nil, err
	}
	confidential := o.confidential || o.sovereign == "require"
	if o.langFlag == "" && sess.Language != "" {
		o.lang = sess.Language
		i18n.SetReport(o.lang)
	}
	sess.Language = o.lang
	if sess.Confidential {
		if o.sovereign != "" && o.sovereign != "require" {
			return nil, i18n.E("cli.err.session_confidential", sess.Name, o.sovereign)
		}
		o.sovereign = "require"
	} else if confidential {
		sess.Confidential = true
	}
	if o.sovereign == "" && sess.Sovereign != "" {
		o.sovereign = sess.Sovereign
	}
	return sess, nil
}

func (o *options) applyCompliance(cfg *config.Config, forced []string, text string, confidential bool) error {
	if confidential || o.confidential || o.sovereign == "require" {
		return nil
	}
	for _, cl := range cfg.Clients {
		if !cfg.Confidential(cl.Name) || !clientCited(cfg, cl, forced, text) {
			continue
		}
		if o.sovereign != "" {
			return i18n.E("cli.err.compliance_sovereign", clientLabel(cl.Name), clientLabel(cl.Compliance), o.sovereign)
		}
		o.confidential, o.sovereign = true, "require"
		fmt.Fprintln(os.Stderr, i18n.T("compliance.confidential", clientLabel(cl.Name), clientLabel(cl.Compliance)))
		return nil
	}
	return nil
}

func clientCited(cfg *config.Config, cl config.Client, forced []string, text string) bool {
	terms := append([]string{cl.Name}, cl.Aliases...)
	groups := []string{cl.Name}
	for _, p := range cl.Projects {
		terms = append(append(terms, p.Name), p.Aliases...)
		groups = append(groups, p.Name)
	}
	for _, in := range cfg.Instances {
		if in.Client == cl.Name {
			terms = append(terms, in.Name)
			groups = append(groups, in.Name)
		}
	}
	return template.MentionTerm(text, terms) != "" || slices.ContainsFunc(forced, func(t string) bool { return slices.Contains(groups, toolGroup(t)) })
}

func (rt *app) resultSaver(sess *session.Session, dir string) func(orchestrator.Result) {
	var mu sync.Mutex
	var results []orchestrator.Result
	return func(r orchestrator.Result) {
		mu.Lock()
		defer mu.Unlock()
		results = append(results, r)
		if err := sess.WriteJSON(dir, "results.json", results); err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("cli.warn.session"), err)
		}
	}
}

func (rt *app) saveTurn(sess *session.Session, n int, dir string, report *orchestrator.Report, runErr error, used []usedModel, costs []budget.Line) {
	t := &sess.Turns[n-1]
	t.Status = "ok"
	if runErr != nil {
		t.Status, t.Error = "failed", runErr.Error()
	}
	for _, u := range used {
		t.Models = append(t.Models, u.Ref)
	}
	for _, c := range costs {
		t.Cost += c.RunCost
	}
	warn := func(err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("cli.warn.session"), err)
		}
	}
	if report != nil {
		if report.Plan != nil {
			warn(sess.WriteJSON(dir, "plan.json", report.Plan))
		}
		warn(sess.WriteJSON(dir, "results.json", report.Results))
		if report.Markdown != "" {
			report.Markdown = withRequest(report.Markdown, sess.Turns[:n])
			warn(sess.WriteReport(n, report.Markdown))
		} else if t.Status == "ok" {
			t.Status = "partial"
		}
	}
	warn(sess.WriteJSON(dir, "summary.json", map[string]any{"models_used": used, "costs": costs, "memory": rt.memory.Stats()}))
	warn(sess.SaveMemory(rt.memory))
	warn(sess.Save())
}

func cmdSessions(o *options, w io.Writer) error {
	cfg, err := loadConfig(o)
	if err != nil {
		return err
	}
	all, err := session.List(cfg.Sessions.Dir)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		fmt.Fprintln(w, i18n.T("sessions.none", cfg.Sessions.Dir))
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, i18n.T("sessions.head"))
	for _, s := range all {
		last := ""
		if n := len(s.Turns); n > 0 {
			last = strings.Join(strings.Fields(s.Turns[n-1].Request), " ")
			if len(last) > 70 {
				last = last[:70] + "…"
			}
		}
		conf := ""
		if s.Confidential {
			conf = i18n.T("yes")
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", s.Name, s.Updated.Local().Format("2006-01-02 15:04"), len(s.Turns), conf, last)
	}
	return tw.Flush()
}

func cmdResynthesize(ctx context.Context, o *options, name string, w io.Writer) error {
	if err := o.resolveExport(); err != nil {
		return err
	}
	cfg, err := loadConfig(o)
	if err != nil {
		return err
	}
	sess, err := session.Open(cfg.Sessions.Dir, name)
	if err != nil {
		return err
	}
	n := o.turn
	if n == 0 {
		n = len(sess.Turns)
	}
	if n < 1 || n > len(sess.Turns) {
		return i18n.E("cli.err.no_turn", n)
	}
	dir := sess.TurnDir(n)
	data, err := os.ReadFile(filepath.Join(dir, "results.json"))
	if err != nil {
		return i18n.E("cli.err.turn_results", n, err)
	}
	var results []orchestrator.Result
	if err := json.Unmarshal(data, &results); err != nil {
		return fmt.Errorf("results.json: %w", err)
	}
	if o.evidence, err = evidence.Reopen(filepath.Join(dir, "evidence"), n); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warn.evidence"), err)
		o.evidence = evidence.Open(filepath.Join(dir, "evidence"), n)
	}
	importPriorEvidence(sess, o.evidence, n)
	if len(o.tools) == 0 {
		o.tools = sess.Turns[n-1].Tools
	}
	if len(o.exclude) == 0 {
		o.exclude = sess.Turns[n-1].Exclude
	}
	if len(o.tools) == 0 {
		o.tools = toolFilterFromAudit(filepath.Join(dir, "audit.jsonl"))
	}
	o.cveIDs = sess.Turns[n-1].CVE
	o.resynth = true
	switch sess.Turns[n-1].Mode {
	case template.TicketIncident:
		o.incident = true
	case template.TicketChange:
		o.change = true
	case report.ModeUpgrade:
		o.upgrade = true
	case report.ModeWatch:
		o.watch = true
	case report.ModeMinutes:
		o.minutes = true
	default:
		o.restoreDAT(sess.Turns[n-1])
	}
	fmt.Fprintln(os.Stderr, i18n.T("session.resynth", o.sessName(sess.Name), n, i18n.N(len(o.tools), "connector")))
	rt, err := setup(ctx, o, true)
	if err != nil {
		return err
	}
	defer rt.close()
	prior, err := sess.LoadMemory()
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warn.memory"), err)
	}
	rt.memory.Load(prior)
	if rt.cves != nil {
		rt.cves.Restore(cveFromAudit(filepath.Join(dir, "audit.jsonl")))
	}
	if t := &sess.Turns[n-1]; len(t.Clients) == 0 || len(t.Projects) == 0 {
		clients, projects := scopeFromAudit(filepath.Join(dir, "audit.jsonl"), rt.cfg.Instances)
		if len(t.Clients) == 0 {
			t.Clients = clients
		}
		if len(t.Projects) == 0 {
			t.Projects = projects
		}
	}
	if rt.dat != nil {
		rt.dat.Restore(dir)
		rt.dat.Instances, rt.dat.IaCOnes = datScopeFromAudit(filepath.Join(dir, "audit.jsonl"))
	}
	if rt.tickets != nil {
		main, related := ticketsFromAudit(filepath.Join(dir, "audit.jsonl"))
		rt.tickets.Restore(main, related)
		rt.mainTicket = main
	}
	events := newProgress(o, rt.cfg.Limits.MaxSteps, sess.Name)
	defer events.Close()
	orch := rt.orchestrator(events, rt.registry, rt.environment)
	orch.Turn = n
	if n > 1 {
		orch.History = sess.History(20000)
	}
	orch.EvidenceDisplay = func(p string) string {
		if rel, err := filepath.Rel(sess.Dir(), p); err == nil {
			return rel
		}
		return p
	}
	rt.audit.Log("resynthesize", map[string]any{"session": sess.Name, "turn": n, "results": len(results)})
	md, model, err := orch.Synthesize(ctx, sess.Turns[n-1].Request, results)
	var comment string
	if err == nil && md != "" {
		comment = writeComment(orch, md, dir)
	}
	events.Close()
	if err != nil {
		return err
	}
	md = withRequest(md, sess.Turns[:n])
	if err := sess.WriteReport(n, md); err != nil {
		return err
	}
	if t := &sess.Turns[n-1]; t.Status == "partial" {
		t.Status = "ok"
	}
	if err := sess.Save(); err != nil {
		return err
	}
	writeRecap(o, rt.cfg, sess, n, md)
	fmt.Fprintln(os.Stderr, i18n.T("models.used", model))
	for _, c := range rt.budget.Summary() {
		fmt.Fprintln(os.Stderr, i18n.T("cost.line", c.String()))
	}
	md = o.fullReport(md, sess.Dir())
	if o.json {
		doc := rt.reportDoc(map[string]any{"results": results, "report": md, "model": model, "costs": rt.budget.Summary()}, comment)
		out, _ := json.MarshalIndent(doc, "", "  ")
		if err := writeReport(w, o.output, append(out, '\n'), nil); err != nil {
			return err
		}
	} else if o.output != "" {
		if err := os.WriteFile(o.output, []byte(md+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, i18n.T("cli.report"), o.output)
	} else {
		writeMarkdown(w, md, o.raw || o.withEvidence)
	}
	if comment != "" {
		fmt.Fprintln(os.Stderr, i18n.T("ticket.comment_saved", filepath.Join(dir, "comment.txt")))
	}
	if o.exportFmt == "" {
		return nil
	}
	return exportReport(ctx, o, rt.cfg, sess, n, md)
}

func importPriorEvidence(sess *session.Session, store *evidence.Store, turn int) {
	for n := 1; n < turn; n++ {
		dir := filepath.Join(sess.TurnDir(n), "evidence")
		if _, err := os.Stat(filepath.Join(dir, "index.json")); err != nil {
			continue
		}
		if err := store.Import(dir); err != nil {
			fmt.Fprint(os.Stderr, i18n.T("cli.warn.turn_evidence", n, err))
		}
	}
}

var internalPrefixes = []string{"memory", "cve", "ticket", "cause", "diagram", "watch"}

func toolFilterFromAudit(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	var out, hidden []string
	started := false
	for sc.Scan() {
		var ev struct {
			Kind   string   `json:"kind"`
			Tools  []string `json:"tools"`
			Hidden []string `json:"hidden"`
		}
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			continue
		}
		switch {
		case ev.Kind == "run_start" && !started:
			started = true
			for _, t := range ev.Tools {
				parts := strings.SplitN(t, "_", 3)
				prefix := parts[0]
				if prefix == "mcp" && len(parts) > 1 {
					prefix += "_" + parts[1]
				}
				if !slices.Contains(internalPrefixes, prefix) && !slices.Contains(out, prefix) {
					out = append(out, prefix)
				}
			}
		case ev.Kind == "instances_scope":
			hidden = append(hidden, ev.Hidden...)
		}
	}
	return slices.DeleteFunc(out, func(p string) bool { return slices.Contains(hidden, p) })
}

func ticketsFromAudit(path string) (*template.Ticket, []ticket.Related) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	var main *template.Ticket
	var related []ticket.Related
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var ev struct {
			Kind    string           `json:"kind"`
			Ticket  *template.Ticket `json:"ticket"`
			Related *ticket.Related  `json:"related"`
		}
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			continue
		}
		switch {
		case ev.Kind == "ticket_main" && ev.Ticket != nil:
			main = ev.Ticket
		case ev.Kind == "ticket_related" && ev.Related != nil:
			related = append(related, *ev.Related)
		}
	}
	return main, related
}

func cveFromAudit(path string) ([]cve.Advisory, []cve.Finding) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	var advisories []cve.Advisory
	var findings []cve.Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var ev struct {
			Kind     string        `json:"kind"`
			Advisory *cve.Advisory `json:"advisory"`
			Finding  *cve.Finding  `json:"finding"`
		}
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			continue
		}
		switch {
		case ev.Kind == "cve_advisory" && ev.Advisory != nil:
			advisories = append(advisories, *ev.Advisory)
		case ev.Kind == "cve_report" && ev.Finding != nil:
			findings = append(findings, *ev.Finding)
		}
	}
	return advisories, findings
}

func cmdSession(ctx context.Context, o *options, name string, w io.Writer) error {
	if err := o.resolveExport(); err != nil {
		return err
	}
	cfg, err := loadConfig(o)
	if err != nil {
		return err
	}
	s, err := session.Open(cfg.Sessions.Dir, name)
	if err != nil {
		return err
	}
	if o.showPath {
		fmt.Fprintln(w, s.Dir())
		return nil
	}
	if o.evidenceID != "" {
		return showEvidence(s.Dir(), o.evidenceID, w)
	}
	conf := ""
	if s.Confidential {
		conf = i18n.T("session.conf")
	}
	fmt.Fprintf(os.Stderr, "%s\n%s\n", i18n.T("session.header", s.Name, s.Created.Local().Format("2006-01-02 15:04"), len(s.Turns), conf), s.Dir())
	for _, t := range s.Turns {
		models := ""
		if len(t.Models) > 0 {
			models = " · " + strings.Join(t.Models, ", ")
		}
		fmt.Fprintf(os.Stderr, "%s\n    %s\n", i18n.T("session.turn", t.N, t.Time.Local().Format("2006-01-02 15:04"), t.Status, models), strings.Join(strings.Fields(t.Request), " "))
	}
	if o.turn > len(s.Turns) || o.turn < 0 {
		return i18n.E("cli.err.no_turn", o.turn)
	}
	report, err := s.Report(o.turn)
	if err != nil {
		return err
	}
	if report == "" {
		fmt.Fprintln(os.Stderr, i18n.T("session.noreport"))
		return nil
	}
	n := o.turn
	if n == 0 {
		n = len(s.Turns)
	}
	if stripRequest(report) == report || clientDocument(s.Turns[n-1]) {
		report = withRequest(report, s.Turns[:n])
	}
	report = o.fullReport(report, s.Dir())
	if o.output != "" {
		if err := writeReport(w, o.output, []byte(report+"\n"), nil); err != nil {
			return err
		}
	} else if o.exportFmt == "" {
		fmt.Fprintln(os.Stderr)
		writeMarkdown(w, report, o.raw || o.withEvidence)
	}
	if o.exportFmt == "" {
		return nil
	}
	if o.sovereign == "" {
		o.sovereign = s.Sovereign
	}
	writeRecap(o, cfg, s, n, report)
	return exportReport(ctx, o, cfg, s, n, report)
}

type usedModel struct {
	Ref       string `json:"ref"`
	Sovereign bool   `json:"sovereign"`
	Tasks     int    `json:"tasks"`
}

func (rt *app) usedModels(rep *orchestrator.Report) []usedModel {
	if rep == nil {
		return nil
	}
	var refs []string
	if rep.Plan != nil {
		refs = append(refs, rep.Plan.Model)
	}
	for _, r := range rep.Results {
		refs = append(refs, r.Model)
	}
	refs = append(refs, rep.Model)
	idx := map[string]int{}
	var out []usedModel
	for _, ref := range refs {
		if ref == "" {
			continue
		}
		if i, ok := idx[ref]; ok {
			out[i].Tasks++
			continue
		}
		sov := false
		if m, ok := rt.cat.Find(ref); ok {
			sov = m.Sovereign
		} else if prov, _, ok := catalog.SplitRef(ref); ok {
			if p, ok := rt.cfg.Provider(prov); ok {
				sov = p.Sovereign
			}
		}
		idx[ref] = len(out)
		out = append(out, usedModel{Ref: ref, Sovereign: sov, Tasks: 1})
	}
	return out
}

func yesNo(b bool) string {
	if b {
		return i18n.T("yesno.yes")
	}
	return i18n.T("yesno.no")
}

func newProgress(o *options, maxSteps int, title string) progress.Closer {
	if o.quiet {
		return progress.Nop{}
	}
	if o.progressJSON {
		return progress.NewJSON(os.Stderr)
	}
	if !o.plain && term.IsTerminal(os.Stderr.Fd()) {
		t := progress.NewTUI(os.Stderr, maxSteps, title)
		creds.Suspend = t.Suspend
		creds.Prompter = t.Prompt
		return t
	}
	return progress.NewPrinter(os.Stderr)
}

func (o *options) sessName(name string) string {
	if o.plain || o.progressJSON || !term.IsTerminal(os.Stderr.Fd()) {
		return name
	}
	return progress.Session(name)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func showEvidence(sessDir, id string, w io.Writer) error {
	path := evidence.Path(sessDir, id)
	data, err := os.ReadFile(path)
	if err != nil {
		return i18n.E("cli.err.evidence_missing", id, path)
	}
	_, err = w.Write(data)
	return err
}
