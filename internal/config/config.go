package config

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/agardenat/clotr/internal/access"
	"github.com/agardenat/clotr/internal/cve/sources"
	"github.com/agardenat/clotr/internal/i18n"
	"github.com/agardenat/clotr/internal/integrity"
	"github.com/agardenat/clotr/internal/report"
)

const (
	RolePlanner     = "planner"
	RoleSynthesizer = "synthesizer"
)

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

var mcpName = regexp.MustCompile(`^[a-zA-Z0-9-]+$`)

var tiers = map[string]int{"fast": 1, "balanced": 2, "deep": 3}

func TierRank(t string) int {
	return tiers[t]
}

type Duration struct {
	time.Duration
}

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return i18n.E("config.duration", n.Line, s)
	}
	d.Duration = v
	return nil
}

type Config struct {
	Providers    []Provider            `yaml:"providers"`
	Profiles     []Profile             `yaml:"profiles"`
	Roles        map[string]Role       `yaml:"roles"`
	Limits       Limits                `yaml:"limits"`
	Catalog      CatalogConf           `yaml:"catalog"`
	Audit        AuditConf             `yaml:"audit"`
	Files        *Files                `yaml:"files"`
	MCP          []MCPServer           `yaml:"mcp"`
	MinVersion   string                `yaml:"min_version"`
	UpdateHint   string                `yaml:"update_hint"`
	Templates    TemplatesConf         `yaml:"templates"`
	Params       map[string]any        `yaml:"params"`
	Instances    []Instance            `yaml:"instances"`
	Startup      []Startup             `yaml:"startup"`
	Tickets      *Tickets              `yaml:"tickets"`
	Secrets      []SecretSource        `yaml:"secrets"`
	Clients      []Client              `yaml:"-"`
	Routing      Routing               `yaml:"routing"`
	Sessions     SessionsConf          `yaml:"sessions"`
	Language     string                `yaml:"language"`
	UILang       string                `yaml:"ui_language"`
	WebSearch    WebSearch             `yaml:"web_search"`
	ExecReview   ExecReview            `yaml:"exec_review"`
	Export       ReportExport          `yaml:"report_export"`
	Diagram      DiagramConf           `yaml:"diagram"`
	Vault        VaultConf             `yaml:"vault"`
	Compliance   map[string]Compliance `yaml:"compliance"`
	CVE          CVEConf               `yaml:"cve"`
	ReportModels map[string]string     `yaml:"report_models"`
	Voice        *VoiceConf            `yaml:"voice"`
	RefVars      []RefVar              `yaml:"-"`
}

type Compliance struct {
	Confidential bool `yaml:"confidential"`
}

type DiagramConf struct {
	Template string         `yaml:"template"`
	Params   map[string]any `yaml:"params"`
}

type ReportExport struct {
	Template string         `yaml:"template"`
	Params   map[string]any `yaml:"params"`
	MCP      string         `yaml:"mcp"`
	Role     string         `yaml:"role"`
}

var ExportFormats = []string{"docx", "pdf"}

type VaultConf struct {
	Addr             string      `yaml:"addr"`
	Namespace        string      `yaml:"namespace"`
	Login            *VaultLogin `yaml:"login"`
	CredentialsCache string      `yaml:"credentials_cache"`
}

type VaultLogin struct {
	Method string   `yaml:"method"`
	Path   string   `yaml:"path"`
	Role   string   `yaml:"role"`
	Port   int      `yaml:"port"`
	MinTTL Duration `yaml:"min_ttl"`
}

type CVEConf struct {
	Sources []string `yaml:"sources"`
}

type WebSearch struct {
	Policy string `yaml:"policy"`
	MCP    string `yaml:"mcp"`
	Model  string `yaml:"model"`
	API    string `yaml:"api"`
}

var requestKeys = []string{"model", "messages", "tools", "temperature", "max_tokens", "reasoning_effort", "stream", "stream_options"}

type ExecReview struct {
	Model         string   `yaml:"model"`
	API           string   `yaml:"api"`
	Path          string   `yaml:"path"`
	Timeout       Duration `yaml:"timeout"`
	DenyAbove     float64  `yaml:"deny_above"`
	AllowBelow    float64  `yaml:"allow_below"`
	RelevantAbove float64  `yaml:"relevant_above"`
}

func ValidWebPolicy(p string) bool {
	return p == "ask" || p == "allow" || p == "deny"
}

func ValidLanguage(l string) bool {
	return l == "auto" || l == "fr" || l == "en"
}

func ValidUILanguage(l string) bool {
	return l == "en" || l == "fr" || l == "auto"
}

func PeekUILanguage(path string) string {
	for _, p := range []string{filepath.Join(LocalDir(path), "config.yaml"), path} {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var c struct {
			UILang string `yaml:"ui_language"`
		}
		if yaml.Unmarshal(data, &c) == nil && c.UILang != "" {
			return c.UILang
		}
	}
	return ""
}

type TemplatesConf struct {
	Dir      string   `yaml:"dir"`
	CacheDir string   `yaml:"cache_dir"`
	CacheTTL Duration `yaml:"cache_ttl"`
}

type Instance struct {
	Name      string         `yaml:"name"`
	Template  string         `yaml:"template"`
	Enabled   *bool          `yaml:"enabled"`
	Params    map[string]any `yaml:"params"`
	SSHPaths  PathRules      `yaml:"ssh_paths"`
	Commands  access.Rules   `yaml:"commands"`
	Shell     *Shell         `yaml:"shell"`
	Describes StringList     `yaml:"describes"`
	Platforms StringList     `yaml:"platforms"`
	Client    string         `yaml:"-"`
	Project   string         `yaml:"-"`
}

type StringList []string

var PlatformNames = []string{"linux", "windows", "macos", "other"}

func (l *StringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = StringList{n.Value}
		return nil
	}
	var list []string
	if err := n.Decode(&list); err != nil {
		return err
	}
	*l = list
	return nil
}

func (in Instance) DescribedInstances() []string {
	var out []string
	for _, d := range in.Describes {
		name, _, _ := strings.Cut(strings.TrimSpace(d), "/")
		if name != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

type Startup struct {
	Name     string         `yaml:"name"`
	Template string         `yaml:"template"`
	Enabled  *bool          `yaml:"enabled"`
	Params   map[string]any `yaml:"params"`
	Every    Duration       `yaml:"every"`
}

func (s Startup) IsEnabled() bool {
	return s.Enabled == nil || *s.Enabled
}

type Tickets struct {
	Template string         `yaml:"template"`
	Enabled  *bool          `yaml:"enabled"`
	Params   map[string]any `yaml:"params"`
}

type SecretSource struct {
	Name     string         `yaml:"name"`
	Template string         `yaml:"template"`
	Enabled  *bool          `yaml:"enabled"`
	Params   map[string]any `yaml:"params"`
}

func (s SecretSource) IsEnabled() bool {
	return s.Enabled == nil || *s.Enabled
}

func (t *Tickets) IsEnabled() bool {
	return t != nil && t.Template != "" && (t.Enabled == nil || *t.Enabled)
}

type Shell struct {
	Command     []string   `yaml:"command"`
	Then        []string   `yaml:"then"`
	Auth        *ShellAuth `yaml:"auth"`
	Ready       string     `yaml:"ready"`
	Prompt      string     `yaml:"prompt"`
	OpenTimeout int        `yaml:"open_timeout"`
	MaxConns    int        `yaml:"max_conns"`
}

type ShellAuth struct {
	User          string `yaml:"user"`
	UserEnv       string `yaml:"user_env"`
	UserVault     string `yaml:"user_vault"`
	PasswordEnv   string `yaml:"password_env"`
	PasswordVault string `yaml:"password_vault"`
	Label         string `yaml:"label"`
	Hint          string `yaml:"hint"`
}

type PathRules struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

type Client struct {
	Name       string            `yaml:"name"`
	Label      string            `yaml:"label"`
	Aliases    []string          `yaml:"aliases"`
	Context    string            `yaml:"context"`
	Vars       map[string]string `yaml:"vars"`
	Access     string            `yaml:"access"`
	Compliance string            `yaml:"compliance"`
	WebSearch  string            `yaml:"web_search"`
	ExecReview string            `yaml:"exec_review"`
	CVESources []string          `yaml:"cve_sources"`
	Params     map[string]any    `yaml:"params"`
	Tunnel     *Tunnel           `yaml:"tunnel"`
	Instances  []Instance        `yaml:"instances"`
	Projects   []Project         `yaml:"projects"`
}

type Tunnel struct {
	Hops          []string `yaml:"hops"`
	Port          int      `yaml:"port"`
	User          string   `yaml:"user"`
	KeyPath       string   `yaml:"key_path"`
	KeyVault      string   `yaml:"key_vault"`
	KeyField      string   `yaml:"key_field"`
	PasswordVault string   `yaml:"password_vault"`
	HostKey       string   `yaml:"host_key"`
}

type Project struct {
	Name      string            `yaml:"name"`
	Label     string            `yaml:"label"`
	Aliases   []string          `yaml:"aliases"`
	Context   string            `yaml:"context"`
	Vars      map[string]string `yaml:"vars"`
	Params    map[string]any    `yaml:"params"`
	Tunnel    *Tunnel           `yaml:"tunnel"`
	Instances []Instance        `yaml:"instances"`
}

func (c *Config) Client(name string) (Client, bool) {
	for _, cl := range c.Clients {
		if cl.Name == name {
			return cl, true
		}
	}
	return Client{}, false
}

func (c *Config) Confidential(client string) bool {
	cl, ok := c.Client(client)
	return ok && c.Compliance[cl.Compliance].Confidential
}

func (cl Client) Project(name string) (Project, bool) {
	for _, p := range cl.Projects {
		if p.Name == name {
			return p, true
		}
	}
	return Project{}, false
}

func (cl Client) TunnelFor(project string) (*Tunnel, string) {
	if pr, ok := cl.Project(project); ok && pr.Tunnel != nil {
		return pr.Tunnel, cl.Name + "/" + pr.Name
	}
	if cl.Tunnel != nil {
		return cl.Tunnel, cl.Name
	}
	return nil, ""
}

func (t *Tunnel) check(where string, ports map[int]string) []string {
	var out []string
	if len(t.Hops) == 0 {
		out = append(out, i18n.T("config.tunnel_hops", where))
	}
	for _, h := range t.Hops {
		if _, _, err := SplitHop(h); err != nil {
			out = append(out, i18n.T("config.tunnel_hop", where, h, err))
		}
	}
	if t.Port < 0 || t.Port > 65535 {
		out = append(out, i18n.T("config.tunnel_port", where, t.Port))
	} else if t.Port > 0 {
		if other, dup := ports[t.Port]; dup {
			out = append(out, i18n.T("config.tunnel_port_dup", where, t.Port, other))
		}
		ports[t.Port] = where
	}
	if !slices.Contains([]string{"", "accept-new", "accept-changed", "strict", "insecure"}, t.HostKey) {
		out = append(out, i18n.T("config.tunnel_host_key", where, t.HostKey))
	}
	return out
}

func SplitHop(h string) (string, int, error) {
	h = strings.TrimSpace(h)
	if h == "" {
		return "", 0, errors.New("empty")
	}
	host, port := h, 22
	if strings.Contains(h, "]") || strings.Count(h, ":") == 1 {
		hh, p, err := net.SplitHostPort(h)
		if err != nil {
			return "", 0, err
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, fmt.Errorf("port %q", p)
		}
		host, port = hh, n
	}
	if host == "" {
		return "", 0, errors.New("empty host")
	}
	return host, port, nil
}

func (i Instance) IsEnabled() bool {
	return i.Enabled == nil || *i.Enabled
}

var instanceName = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

var varName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

var reservedPrefixes = []string{"fs", "mcp", "memory", "evidence", "web", "cause", "dns", "cve", "ticket", "diagram", "watch"}

type SessionsConf struct {
	Dir string `yaml:"dir"`
}

type Routing struct {
	Sovereign string `yaml:"sovereign"`
}

var SovereignPolicies = []string{"any", "prefer", "require"}

func ValidSovereignPolicy(p string) bool {
	return slices.Contains(SovereignPolicies, p)
}

type Provider struct {
	Name                 string            `yaml:"name"`
	BaseURL              string            `yaml:"base_url"`
	Key                  string            `yaml:"api_key"`
	Weight               int               `yaml:"weight"`
	Sovereign            bool              `yaml:"sovereign"`
	Budget               *Budget           `yaml:"budget"`
	SessionHeader        string            `yaml:"session_header"`
	Stream               *bool             `yaml:"stream"`
	APIKeyEnv            string            `yaml:"api_key_env"`
	MaxConcurrency       int               `yaml:"max_concurrency"`
	MaxRequestsPerMinute int               `yaml:"max_requests_per_minute"`
	PersistentRetry      bool              `yaml:"persistent_retry"`
	ModelInfo            bool              `yaml:"model_info"`
	Headers              map[string]string `yaml:"headers"`
	WebOffHeaders        map[string]string `yaml:"web_off_headers"`
	WebOffParams         map[string]any    `yaml:"web_off_params"`
	InjectionHeader      string            `yaml:"injection_header"`
	InjectionReasoning   string            `yaml:"injection_reasoning"`
}

type Budget struct {
	InfoPath     string  `yaml:"info_path"`
	MinRemaining float64 `yaml:"min_remaining"`
	MaxRunCost   float64 `yaml:"max_run_cost"`
	Unlimited    bool    `yaml:"-"`
}

func (b *Budget) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		if n.Value != "unlimited" {
			return i18n.E("config.budget", n.Line, n.Value)
		}
		*b = Budget{Unlimited: true}
		return nil
	}
	type plain Budget
	var p plain
	if err := n.Decode(&p); err != nil {
		return err
	}
	*b = Budget(p)
	return nil
}

func (b *Budget) Limited() bool {
	return b != nil && !b.Unlimited
}

func (p Provider) BudgetStatus() string {
	switch {
	case p.Budget == nil:
		return i18n.T("config.budget.undeclared")
	case p.Budget.Unlimited:
		return i18n.T("config.budget.unlimited")
	}
	return i18n.T("config.budget.limited")
}

func (p Provider) APIKey() string {
	if p.Key != "" {
		return os.ExpandEnv(p.Key)
	}
	if p.APIKeyEnv == "" {
		return ""
	}
	return os.Getenv(p.APIKeyEnv)
}

type Profile struct {
	Match     string `yaml:"match"`
	Tier      string `yaml:"tier"`
	Context   int    `yaml:"context"`
	Tools     *bool  `yaml:"tools"`
	Exclude   bool   `yaml:"exclude"`
	Priority  int    `yaml:"priority"`
	Sovereign *bool  `yaml:"sovereign"`

	ReasoningEffort map[string]string `yaml:"reasoning_effort"`
}

type Role struct {
	Description string `yaml:"description"`
	Tier        string `yaml:"tier"`
	Tools       bool   `yaml:"tools"`
	MinContext  int    `yaml:"min_context"`
	Sovereign   string `yaml:"sovereign"`
}

type Limits struct {
	MaxAgents          int      `yaml:"max_agents"`
	MaxTasks           int      `yaml:"max_tasks"`
	MaxSteps           int      `yaml:"max_steps"`
	Continuations      *int     `yaml:"continuations"`
	AgentTimeout       Duration `yaml:"agent_timeout"`
	RequestTimeout     Duration `yaml:"request_timeout"`
	IdleTimeout        Duration `yaml:"idle_timeout"`
	ConfirmTimeout     Duration `yaml:"confirm_timeout"`
	ToolOutputMaxChars int      `yaml:"tool_output_max_chars"`
	StallSteps         *int     `yaml:"stall_steps"`
	VerifyFindings     *bool    `yaml:"verify_findings"`
	HistoryKeepSteps   *int     `yaml:"history_keep_steps"`
	HistoryToolChars   *int     `yaml:"history_tool_chars"`
}

type CatalogConf struct {
	CacheTTL Duration `yaml:"cache_ttl"`
}

type AuditConf struct {
	Dir string `yaml:"dir"`
}

type Files struct {
	Roots        []string `yaml:"roots"`
	MaxFileBytes int      `yaml:"max_file_bytes"`
}

type MCPServer struct {
	Name      string            `yaml:"name"`
	Command   string            `yaml:"command"`
	Args      []string          `yaml:"args"`
	Env       map[string]string `yaml:"env"`
	URL       string            `yaml:"url"`
	Transport string            `yaml:"transport"`
	Headers   map[string]string `yaml:"headers"`
	Auth      string            `yaml:"auth"`
	Allow     []string          `yaml:"allow"`
	Deny      []string          `yaml:"deny"`
	Timeout   Duration          `yaml:"timeout"`
	Enabled   *bool             `yaml:"enabled"`
	Servers   []MCPAlias        `yaml:"servers"`

	InteractiveOnly bool `yaml:"interactive_only"`

	HeadersVault map[string]string `yaml:"-"`
}

type MCPAlias struct {
	Alias   string            `yaml:"alias"`
	Name    string            `yaml:"name"`
	Headers map[string]string `yaml:"headers"`
	Auth    string            `yaml:"auth"`
	Allow   []string          `yaml:"allow"`
	Deny    []string          `yaml:"deny"`
	Timeout Duration          `yaml:"timeout"`
	Enabled *bool             `yaml:"enabled"`

	InteractiveOnly *bool `yaml:"interactive_only"`
}

const (
	MCPAuthOAuth    = "oauth"
	MCPAliasMarker  = "{alias}"
	MCPSelectHeader = "x-mcp-servers"
)

func (c *Config) expandMCP() error {
	var out []MCPServer
	for i, m := range c.MCP {
		if len(m.Servers) == 0 {
			out = append(out, m)
			continue
		}
		if m.URL == "" || m.Command != "" {
			return i18n.E("config.mcp_servers_url", i)
		}
		for j, a := range m.Servers {
			if a.Alias == "" {
				return i18n.E("config.mcp_alias", i, j)
			}
			e := m
			e.Servers = nil
			e.Name = a.Name
			if e.Name == "" {
				e.Name = strings.ReplaceAll(a.Alias, "_", "-")
			}
			e.Headers = maps.Clone(m.Headers)
			if e.Headers == nil {
				e.Headers = map[string]string{}
			}
			maps.Copy(e.Headers, a.Headers)
			if strings.Contains(m.URL, MCPAliasMarker) {
				e.URL = strings.ReplaceAll(m.URL, MCPAliasMarker, a.Alias)
			} else {
				e.Headers[MCPSelectHeader] = a.Alias
			}
			if a.Auth != "" {
				e.Auth = a.Auth
			}
			e.Allow = append(slices.Clone(m.Allow), a.Allow...)
			e.Deny = append(slices.Clone(m.Deny), a.Deny...)
			if a.Timeout.Duration > 0 {
				e.Timeout = a.Timeout
			}
			if a.Enabled != nil {
				e.Enabled = a.Enabled
			}
			if a.InteractiveOnly != nil {
				e.InteractiveOnly = *a.InteractiveOnly
			}
			out = append(out, e)
		}
	}
	c.MCP = out
	return nil
}

func (m MCPServer) IsEnabled() bool {
	return m.Enabled == nil || *m.Enabled
}

func DefaultRoles() map[string]Role {
	return map[string]Role{
		RolePlanner:     {Description: "décompose la demande en tâches", Tier: "deep"},
		"collector":     {Description: "collecte factuelle via les outils, sans interprétation poussée", Tier: "fast", Tools: true},
		"analyst":       {Description: "analyse approfondie d'un périmètre via les outils, détection d'anomalies et de mauvaises pratiques", Tier: "balanced", Tools: true, MinContext: 32000},
		RoleSynthesizer: {Description: "rédige le rapport final", Tier: "deep"},
	}
}

func Resolve(flag string) (string, error) {
	if flag != "" {
		return ExpandHome(flag), nil
	}
	if env := os.Getenv("CLOTR_CONFIG"); env != "" {
		return ExpandHome(env), nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "clotr", "config.yaml"), nil
}

type LocalError struct {
	Err error
}

func (e *LocalError) Error() string { return e.Err.Error() }

func (e *LocalError) Unwrap() error { return e.Err }

func Load(path string) (*Config, error) {
	data, err := integrity.ReadFile(path)
	if err != nil {
		return nil, err
	}
	local := LocalDir(path)
	over, err := readOverlay(filepath.Join(local, "config.yaml"), &Config{})
	if err != nil {
		return nil, localError(data, path, err)
	}
	merged := data
	if over != nil {
		if merged, err = mergeYAML(data, over); err != nil {
			return nil, localError(data, path, i18n.E("config.local", filepath.Join(local, "config.yaml"), err))
		}
	}
	c, err := parse(merged, ClientsDir(path), local)
	if err == nil {
		return c, nil
	}
	if _, plain := parse(data, ClientsDir(path), ""); plain != nil {
		return nil, err
	}
	if !strings.Contains(err.Error(), local) {
		err = i18n.E("config.local_merged", err, local)
	}
	return nil, &LocalError{Err: err}
}

func localError(data []byte, path string, err error) error {
	if _, plain := parse(data, ClientsDir(path), ""); plain != nil {
		return err
	}
	return &LocalError{Err: err}
}

func LoadShared(path string) (*Config, error) {
	data, err := integrity.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parse(data, ClientsDir(path), "")
}

func ClientsDir(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "clients")
}

func Parse(data []byte) (*Config, error) {
	return parse(data, "", "")
}

func parse(data []byte, clientsDir, localDir string) (*Config, error) {
	if min, hint := PeekVersion(data); min != "" {
		if err := RequireVersion("config", min, hint); err != nil {
			return nil, err
		}
	}
	data, refs, err := expandRefVars(data)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c.RefVars = refs
	if ValidUILanguage(c.UILang) {
		i18n.DefaultUI(c.UILang)
	}
	if clientsDir != "" {
		if err := c.loadClients(clientsDir, localDir); err != nil {
			return nil, err
		}
	}
	if err := c.expandMCP(); err != nil {
		return nil, err
	}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) loadClients(dir, localDir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return err
	}
	var locals []string
	if localDir != "" {
		if locals, err = filepath.Glob(filepath.Join(localDir, "clients", "*.yaml")); err != nil {
			return err
		}
	}
	for _, l := range locals {
		if !slices.ContainsFunc(files, func(f string) bool { return filepath.Base(f) == filepath.Base(l) }) {
			files = append(files, l)
		}
	}
	slices.SortFunc(files, func(a, b string) int { return strings.Compare(filepath.Base(a), filepath.Base(b)) })
	for _, f := range files {
		var data []byte
		if l := filepath.Join(localDir, "clients", filepath.Base(f)); localDir != "" && l == f {
			data, err = readOverlay(f, &Client{})
		} else {
			data, err = integrity.ReadFile(f)
		}
		if err != nil {
			return err
		}
		if l := filepath.Join(localDir, "clients", filepath.Base(f)); localDir != "" && l != f {
			over, err := readOverlay(l, &Client{})
			if err != nil {
				return err
			}
			if over != nil {
				if data, err = mergeYAML(data, over); err != nil {
					return i18n.E("config.local", l, err)
				}
				f = f + " + " + l
			}
		}
		data, refs, err := expandRefVars(data)
		if err != nil {
			return fmt.Errorf("client %s: %w", f, err)
		}
		c.RefVars = append(c.RefVars, refs...)
		var cl Client
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&cl); err != nil {
			return fmt.Errorf("client %s: %w", f, err)
		}
		if base := strings.TrimSuffix(filepath.Base(f), ".yaml"); cl.Name != base {
			return i18n.E("config.client_file", f, cl.Name, base)
		}
		for _, in := range cl.Instances {
			in.Client = cl.Name
			c.Instances = append(c.Instances, in)
		}
		cl.Instances = nil
		for i, p := range cl.Projects {
			for _, in := range p.Instances {
				in.Client, in.Project = cl.Name, p.Name
				c.Instances = append(c.Instances, in)
			}
			cl.Projects[i].Instances = nil
		}
		c.Clients = append(c.Clients, cl)
	}
	return nil
}

func (c *Config) applyDefaults() {
	if len(c.Roles) == 0 {
		c.Roles = DefaultRoles()
	}
	for i := range c.Providers {
		if c.Providers[i].MaxConcurrency <= 0 {
			c.Providers[i].MaxConcurrency = 4
		}
		c.Providers[i].BaseURL = strings.TrimRight(c.Providers[i].BaseURL, "/")
		if b := c.Providers[i].Budget; b.Limited() && b.InfoPath == "" {
			b.InfoPath = "/key/info"
		}
	}
	l := &c.Limits
	if l.MaxAgents <= 0 {
		l.MaxAgents = 6
	}
	if l.MaxTasks <= 0 {
		l.MaxTasks = 12
	}
	if l.Continuations == nil {
		one := 1
		l.Continuations = &one
	}
	if l.MaxSteps <= 0 {
		l.MaxSteps = 100
	}
	if l.VerifyFindings == nil {
		v := true
		l.VerifyFindings = &v
	}
	if l.StallSteps == nil {
		v := 3
		l.StallSteps = &v
	}
	if l.RequestTimeout.Duration <= 0 {
		l.RequestTimeout.Duration = 10 * time.Minute
	}
	if l.IdleTimeout.Duration <= 0 {
		l.IdleTimeout.Duration = 2 * time.Minute
	}
	if l.ConfirmTimeout.Duration == 0 {
		l.ConfirmTimeout.Duration = time.Minute
	}
	if l.ToolOutputMaxChars <= 0 {
		l.ToolOutputMaxChars = 20000
	}
	if l.HistoryKeepSteps == nil {
		v := 2
		l.HistoryKeepSteps = &v
	}
	if l.HistoryToolChars == nil {
		v := 1500
		l.HistoryToolChars = &v
	}
	if c.Language == "" {
		c.Language = "auto"
	}
	if c.UILang == "" {
		c.UILang = "en"
	}
	if c.Routing.Sovereign == "" {
		c.Routing.Sovereign = "any"
	}
	if c.Voice != nil {
		c.Voice.applyDefaults()
	}
	if c.WebSearch.Policy == "" {
		c.WebSearch.Policy = "ask"
	}
	if r := &c.ExecReview; r.Model != "" {
		if r.Timeout.Duration == 0 {
			r.Timeout.Duration = 20 * time.Second
		}
		if r.API == "" {
			r.API = "chat"
		}
		if r.API == "decisions" {
			if r.Path == "" {
				r.Path = "/decisions"
			}
			if r.DenyAbove == 0 {
				r.DenyAbove = 0.9
			}
			if r.AllowBelow == 0 {
				r.AllowBelow = 0.1
			}
			if r.RelevantAbove == 0 {
				r.RelevantAbove = 0.5
			}
		}
	}
	if c.Catalog.CacheTTL.Duration <= 0 {
		c.Catalog.CacheTTL.Duration = time.Hour
	}
	if c.Audit.Dir == "" {
		c.Audit.Dir = filepath.Join(StateDir(), "clotr", "audit")
	}
	c.Audit.Dir = ExpandHome(c.Audit.Dir)
	if c.Sessions.Dir == "" {
		c.Sessions.Dir = filepath.Join(StateDir(), "clotr", "sessions")
	}
	c.Sessions.Dir = ExpandHome(c.Sessions.Dir)
	for mode, path := range c.ReportModels {
		c.ReportModels[mode] = ExpandHome(path)
	}
	if l := c.Vault.Login; l != nil {
		if l.Path == "" {
			l.Path = "oidc"
		}
		if l.Port == 0 {
			l.Port = 8250
		}
		if l.MinTTL.Duration == 0 {
			l.MinTTL.Duration = 4 * time.Hour
		}
	}
	for i := range c.MCP {
		m := &c.MCP[i]
		if m.Transport == "" {
			if m.Command != "" {
				m.Transport = "stdio"
			} else {
				m.Transport = "http"
			}
		}
		if m.Timeout.Duration <= 0 {
			m.Timeout.Duration = time.Minute
		}
		m.Command = ExpandHome(m.Command)
	}
	if c.Templates.Dir == "" {
		if dir, err := os.UserConfigDir(); err == nil {
			c.Templates.Dir = filepath.Join(dir, "clotr", "templates")
		}
	}
	c.Templates.Dir = ExpandHome(c.Templates.Dir)
	if c.Templates.CacheDir == "" {
		if dir, err := os.UserCacheDir(); err == nil {
			c.Templates.CacheDir = filepath.Join(dir, "clotr", "inventory")
		}
	}
	c.Templates.CacheDir = ExpandHome(c.Templates.CacheDir)
	for i := range c.Startup {
		if c.Startup[i].Every.Duration == 0 {
			c.Startup[i].Every.Duration = time.Hour
		}
	}
	if c.Templates.CacheTTL.Duration == 0 {
		c.Templates.CacheTTL.Duration = 15 * time.Minute
	}
	if c.Files != nil {
		if c.Files.MaxFileBytes <= 0 {
			c.Files.MaxFileBytes = 1 << 20
		}
		for i, r := range c.Files.Roots {
			c.Files.Roots[i] = ExpandHome(r)
		}
	}
}

func (c *Config) validate() error {
	var errs []error
	fail := func(msg string) {
		errs = append(errs, errors.New(msg))
	}
	if len(c.Providers) == 0 {
		fail(i18n.T("config.providers"))
	}
	seen := map[string]bool{}
	for i, p := range c.Providers {
		if p.Name == "" {
			fail(i18n.T("config.provider_name", i))
		}
		if strings.Contains(p.Name, "/") {
			fail(i18n.T("config.provider_slash", i, p.Name))
		}
		if seen[p.Name] {
			fail(i18n.T("config.provider_dup", i, p.Name))
		}
		seen[p.Name] = true
		if p.APIKeyEnv != "" && !envName.MatchString(p.APIKeyEnv) {
			fail(i18n.T("config.api_key_env", i))
		}
		if b := p.Budget; b.Limited() && (b.MinRemaining < 0 || b.MaxRunCost < 0 || !strings.HasPrefix(b.InfoPath, "/")) {
			fail(i18n.T("config.provider_budget", i))
		}
		if p.MaxRequestsPerMinute < 0 {
			fail(i18n.T("config.provider_rpm", i))
		}
		if p.APIKeyEnv != "" && p.Key != "" {
			fail(i18n.T("config.api_key_both", i))
		}
		if u, err := url.Parse(p.BaseURL); err != nil || u.Scheme == "" || u.Host == "" {
			fail(i18n.T("config.base_url", i, p.BaseURL))
		}
		if p.InjectionReasoning != "" {
			if _, err := regexp.Compile(p.InjectionReasoning); err != nil {
				fail(i18n.T("config.injection_reasoning", p.Name, err))
			}
		}
		for k := range p.WebOffParams {
			if slices.Contains(requestKeys, k) {
				fail(i18n.T("config.web_off_param", p.Name, k))
			}
		}
	}
	for i, p := range c.Profiles {
		if p.Match == "" {
			fail(i18n.T("config.profile_match", i))
		}
		if p.Tier != "" && TierRank(p.Tier) == 0 {
			fail(i18n.T("config.profile_tier", i, p.Tier))
		}
	}
	if !ValidLanguage(c.Language) {
		fail(i18n.T("config.language", c.Language))
	}
	if !ValidUILanguage(c.UILang) {
		fail(i18n.T("config.ui_language", c.UILang))
	}
	if !ValidSovereignPolicy(c.Routing.Sovereign) {
		fail(i18n.T("config.sovereign", c.Routing.Sovereign))
	}
	for name, r := range c.Roles {
		if TierRank(r.Tier) == 0 {
			fail(i18n.T("config.role_tier", name, r.Tier))
		}
		if r.Sovereign != "" && !ValidSovereignPolicy(r.Sovereign) {
			fail(i18n.T("config.role_sovereign", name, r.Sovereign))
		}
	}
	for i, p := range c.Profiles {
		for role, effort := range p.ReasoningEffort {
			if _, ok := c.Roles[role]; !ok {
				fail(i18n.T("config.profile_reasoning_role", i, role))
			}
			if effort == "" {
				fail(i18n.T("config.profile_reasoning_value", i, role))
			}
		}
	}
	for _, req := range []string{RolePlanner, RoleSynthesizer} {
		if _, ok := c.Roles[req]; !ok {
			fail(i18n.T("config.role_required", req))
		}
	}
	if len(c.WorkerRoles()) == 0 {
		fail(i18n.T("config.worker_role"))
	}
	if c.Files != nil && len(c.Files.Roots) == 0 {
		fail(i18n.T("config.roots"))
	}
	mcpNames := map[string]bool{}
	for i, m := range c.MCP {
		if !mcpName.MatchString(m.Name) {
			fail(i18n.T("config.mcp_name", i, m.Name))
		}
		if mcpNames[m.Name] {
			fail(i18n.T("config.mcp_dup", i, m.Name))
		}
		mcpNames[m.Name] = true
		if (m.Command == "") == (m.URL == "") {
			fail(i18n.T("config.mcp_cmd_url", i))
		}
		switch m.Transport {
		case "", "stdio", "http", "sse":
		default:
			fail(i18n.T("config.mcp_transport", i, m.Transport))
		}
		if m.Command != "" && m.Transport != "" && m.Transport != "stdio" {
			fail(i18n.T("config.mcp_transport_cmd", i, m.Transport))
		}
		if m.URL != "" && m.Transport == "stdio" {
			fail(i18n.T("config.mcp_stdio_url", i))
		}
		switch m.Auth {
		case "":
		case MCPAuthOAuth:
			if m.Transport != "http" {
				fail(i18n.T("config.mcp_oauth_transport", i))
			}
			for k := range m.Headers {
				if strings.EqualFold(k, "Authorization") {
					fail(i18n.T("config.mcp_oauth_header", i))
				}
			}
		default:
			fail(i18n.T("config.mcp_auth", i, m.Auth))
		}
	}
	if *c.Limits.StallSteps < 0 {
		fail(i18n.T("config.stall_steps"))
	}
	if *c.Limits.HistoryKeepSteps < 0 || *c.Limits.HistoryToolChars < 0 {
		fail(i18n.T("config.history"))
	}
	if !ValidWebPolicy(c.WebSearch.Policy) {
		fail(i18n.T("config.web_policy", c.WebSearch.Policy))
	}
	if c.WebSearch.MCP != "" && !mcpNames[c.WebSearch.MCP] {
		fail(i18n.T("config.web_mcp", c.WebSearch.MCP))
	}
	if c.WebSearch.Model != "" {
		prov, id, ok := strings.Cut(c.WebSearch.Model, "/")
		if _, known := c.Provider(prov); !ok || id == "" || !known {
			fail(i18n.T("config.web_model", c.WebSearch.Model))
		}
		if c.WebSearch.API != "messages" && c.WebSearch.API != "responses" {
			fail(i18n.T("config.web_api", c.WebSearch.API))
		}
	} else if c.WebSearch.API != "" {
		fail(i18n.T("config.web_api_model"))
	}
	if c.ExecReview.Model != "" {
		prov, id, ok := strings.Cut(c.ExecReview.Model, "/")
		if _, known := c.Provider(prov); !ok || id == "" || !known {
			fail(i18n.T("config.review_model", c.ExecReview.Model))
		}
	}
	if c.ExecReview.Timeout.Duration < 0 {
		fail(i18n.T("config.review_timeout"))
	}
	if r := c.ExecReview; r.Model != "" {
		switch r.API {
		case "chat":
			if r.Path != "" || r.DenyAbove != 0 || r.AllowBelow != 0 || r.RelevantAbove != 0 {
				fail(i18n.T("config.review_chat_keys"))
			}
		case "decisions":
			if !strings.HasPrefix(r.Path, "/") {
				fail(i18n.T("config.review_path", r.Path))
			}
			for _, v := range []float64{r.DenyAbove, r.AllowBelow, r.RelevantAbove} {
				if v <= 0 || v >= 1 {
					fail(i18n.T("config.review_threshold", v))
				}
			}
			if r.AllowBelow >= r.DenyAbove {
				fail(i18n.T("config.review_thresholds", r.AllowBelow, r.DenyAbove))
			}
		default:
			fail(i18n.T("config.review_api", r.API))
		}
	}
	for _, name := range c.CVE.Sources {
		if !sources.Known(name) {
			fail(i18n.T("config.cve_source", name, strings.Join(sources.Distros, ", ")))
		}
	}
	for mode, path := range c.ReportModels {
		if !slices.Contains(report.Modes, mode) {
			fail(i18n.T("config.report_mode", mode, strings.Join(report.Modes, ", ")))
		} else if _, err := os.Stat(path); err != nil {
			fail(i18n.T("config.report_model", mode, err))
		}
	}
	instNames := map[string]bool{}
	for i, in := range c.Instances {
		if !instanceName.MatchString(in.Name) {
			fail(i18n.T("config.instance_name", i, in.Name))
		}
		if slices.Contains(reservedPrefixes, in.Name) {
			fail(i18n.T("config.instance_reserved", i, in.Name, strings.Join(reservedPrefixes, ", ")))
		}
		if instNames[in.Name] {
			fail(i18n.T("config.instance_dup", i, in.Name))
		}
		instNames[in.Name] = true
		if in.Template == "" {
			fail(i18n.T("config.instance_template", i))
		}
		for _, p := range in.Platforms {
			if !slices.Contains(PlatformNames, p) {
				fail(i18n.T("config.instance_platform", in.Name, p, strings.Join(PlatformNames, "|")))
			}
		}
	}
	for _, in := range c.Instances {
		for _, d := range in.Describes {
			name, target, _ := strings.Cut(strings.TrimSpace(d), "/")
			if name == "" || name == in.Name || !instNames[name] || strings.Contains(target, "/") {
				fail(i18n.T("config.instance_describes", in.Name, d))
			}
		}
	}
	startNames := map[string]bool{}
	for i, st := range c.Startup {
		if !instanceName.MatchString(st.Name) {
			fail(i18n.T("config.startup_name", i, st.Name))
		}
		if startNames[st.Name] {
			fail(i18n.T("config.startup_dup", i, st.Name))
		}
		startNames[st.Name] = true
		if st.Template == "" {
			fail(i18n.T("config.startup_template", i))
		}
		if st.Every.Duration < 0 {
			fail(i18n.T("config.startup_every", i))
		}
	}
	if c.Tickets != nil && c.Tickets.Template == "" {
		fail(i18n.T("config.tickets_template"))
	}
	secretNames := map[string]bool{}
	for i, s := range c.Secrets {
		switch {
		case !instanceName.MatchString(s.Name):
			fail(i18n.T("config.secrets_name", i, s.Name))
		case s.Name == "vault":
			fail(i18n.T("config.secrets_reserved", i, s.Name))
		case secretNames[s.Name]:
			fail(i18n.T("config.secrets_dup", i, s.Name))
		}
		secretNames[s.Name] = true
		if s.Template == "" {
			fail(i18n.T("config.secrets_template", i))
		}
	}
	terms := map[string]string{}
	tunnelPorts := map[int]string{}
	for _, cl := range c.Clients {
		if !instanceName.MatchString(cl.Name) {
			fail(i18n.T("config.client_name", cl.Name))
		}
		if slices.Contains(reservedPrefixes, cl.Name) || instNames[cl.Name] {
			fail(i18n.T("config.client_taken", cl.Name))
		}
		for _, t := range append([]string{cl.Name}, cl.Aliases...) {
			key := strings.ToLower(strings.TrimSpace(t))
			if key == "" {
				fail(i18n.T("config.client_alias", cl.Name))
				continue
			}
			if other, dup := terms[key]; dup {
				fail(i18n.T("config.client_alias_dup", cl.Name, t, other))
			}
			terms[key] = cl.Name
		}
		if _, err := access.Parse(cl.Access); err != nil {
			fail(i18n.T("config.client_access", cl.Name, err))
		}
		if _, ok := c.Compliance[cl.Compliance]; cl.Compliance != "" && !ok {
			fail(i18n.T("config.client_compliance", cl.Name, cl.Compliance))
		}
		if cl.WebSearch != "" && !ValidWebPolicy(cl.WebSearch) {
			fail(i18n.T("config.client_web", cl.Name, cl.WebSearch))
		}
		if cl.ExecReview != "" && cl.ExecReview != "off" {
			fail(i18n.T("config.client_review", cl.Name, cl.ExecReview))
		}
		for _, name := range cl.CVESources {
			if !sources.Known(name) {
				fail(i18n.T("config.client_cve_source", cl.Name, name, strings.Join(sources.Distros, ", ")))
			}
		}
		if cl.Tunnel != nil {
			for _, m := range cl.Tunnel.check(cl.Name, tunnelPorts) {
				fail(m)
			}
		}
		for k, v := range cl.Vars {
			if !varName.MatchString(k) {
				fail(i18n.T("config.client_var", cl.Name, k))
			}
			if strings.TrimSpace(v) == "" {
				fail(i18n.T("config.client_var_empty", cl.Name, k))
			}
		}
		for _, p := range cl.Projects {
			if strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.Name) != p.Name {
				fail(i18n.T("config.project_name", cl.Name, p.Name))
				continue
			}
			for _, t := range append([]string{p.Name}, p.Aliases...) {
				key := strings.ToLower(strings.TrimSpace(t))
				if key == "" {
					fail(i18n.T("config.project_alias", cl.Name, p.Name))
					continue
				}
				if other, dup := terms[key]; dup {
					fail(i18n.T("config.project_alias_dup", cl.Name, p.Name, t, other))
				}
				terms[key] = cl.Name + "/" + p.Name
			}
			if p.Tunnel != nil {
				for _, m := range p.Tunnel.check(cl.Name+"/"+p.Name, tunnelPorts) {
					fail(m)
				}
			}
			for k, v := range p.Vars {
				if !varName.MatchString(k) {
					fail(i18n.T("config.project_var", cl.Name, p.Name, k))
				}
				if strings.TrimSpace(v) == "" {
					fail(i18n.T("config.project_var_empty", cl.Name, p.Name, k))
				}
			}
		}
	}
	if c.Vault.Addr != "" {
		if u, err := url.Parse(c.Vault.Addr); err != nil || u.Scheme == "" || u.Host == "" {
			fail(i18n.T("config.vault_addr", c.Vault.Addr))
		}
	}
	if cc := strings.Trim(strings.TrimSpace(c.Vault.CredentialsCache), "/"); cc != "" && (!strings.HasPrefix(cc, "cubbyhole/") || strings.Contains(cc, "..")) {
		fail(i18n.T("config.vault_cache", c.Vault.CredentialsCache))
	}
	if l := c.Vault.Login; l != nil {
		if l.Method != "oidc" {
			fail(i18n.T("config.vault_login_method", l.Method))
		}
		if l.Port < 1 || l.Port > 65535 {
			fail(i18n.T("config.vault_login_port", l.Port))
		}
		if l.MinTTL.Duration < 0 {
			fail(i18n.T("config.vault_login_ttl"))
		}
	}
	if *c.Limits.Continuations < 0 || *c.Limits.Continuations > 3 {
		fail(i18n.T("config.continuations"))
	}
	if c.Templates.CacheTTL.Duration < 0 {
		fail(i18n.T("config.cache_ttl"))
	}
	if c.Voice != nil {
		c.Voice.validate(fail)
	}
	return errors.Join(errs...)
}

func (c *Config) WorkerRoles() []string {
	var out []string
	for name := range c.Roles {
		if name != RolePlanner && name != RoleSynthesizer {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func (c *Config) Provider(name string) (Provider, bool) {
	for _, p := range c.Providers {
		if p.Name == name {
			return p, true
		}
	}
	return Provider{}, false
}

func StateDir() string {
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return d
	}
	if runtime.GOOS == "windows" {
		if d, err := os.UserCacheDir(); err == nil {
			return d
		}
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state")
}

func ExpandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~"+string(filepath.Separator)) {
		home, err := os.UserHomeDir()
		if err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}
