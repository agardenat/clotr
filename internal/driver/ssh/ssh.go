package ssh

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/agardenat/clotr/internal/i18n"
	"github.com/agardenat/clotr/internal/netx"
)

type HostKeyPolicy string

const (
	AcceptNew     HostKeyPolicy = "accept-new"
	AcceptChanged HostKeyPolicy = "accept-changed"
	Strict        HostKeyPolicy = "strict"
	Insecure      HostKeyPolicy = "insecure"
)

type Endpoint struct {
	Host     string
	Port     int
	User     string
	KeyPath  string
	KeyVault string
	KeyField string
	Password func(ctx context.Context) (string, error)
	Refused  func(pass string)
}

const passwordAttempts = 3

var ErrAuth error = i18n.Key("ssh.auth")

func (e Endpoint) key() string {
	return e.User + "@" + net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) + "#" + e.KeyPath + "#" + e.KeyVault + "#" + e.KeyField
}

type Options struct {
	Proxy      *url.URL
	KnownHosts string
	HostKey    HostKeyPolicy
	MaxConns   int
	Timeout    time.Duration
	ReadVault  func(ctx context.Context, ref string) (string, error)
	OnReplace  func(host, old, new string)
}

type Pool struct {
	opts    Options
	dialer  netx.ContextDialer
	sem     chan struct{}
	mu      sync.Mutex
	clients map[string]*gossh.Client
	signers map[string]gossh.Signer
	khMu    sync.Mutex
}

func NewPool(o Options) (*Pool, error) {
	d, err := netx.Dialer(o.Proxy)
	if err != nil {
		return nil, err
	}
	if o.MaxConns <= 0 {
		o.MaxConns = 4
	}
	if o.Timeout <= 0 {
		o.Timeout = 20 * time.Second
	}
	switch o.HostKey {
	case "":
		o.HostKey = AcceptNew
	case AcceptNew, AcceptChanged, Strict, Insecure:
	default:
		return nil, i18n.E("ssh.host_key", o.HostKey)
	}
	return &Pool{opts: o, dialer: d, sem: make(chan struct{}, o.MaxConns), clients: map[string]*gossh.Client{}, signers: map[string]gossh.Signer{}}, nil
}

func (p *Pool) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, c := range p.clients {
		_ = c.Close()
		delete(p.clients, k)
	}
}

func (p *Pool) signer(ctx context.Context, e Endpoint) (gossh.Signer, error) {
	path := e.KeyPath
	if e.KeyVault != "" {
		path = "vault:" + KeyRef(e.KeyVault, e.KeyField)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if s, ok := p.signers[path]; ok {
		return s, nil
	}
	var data []byte
	if e.KeyVault != "" {
		if p.opts.ReadVault == nil {
			return nil, i18n.E("ssh.vault_unavailable")
		}
		var err error
		if data, err = readVaultKey(ctx, p.opts.ReadVault, KeyRef(e.KeyVault, e.KeyField)); err != nil {
			return nil, err
		}
	} else {
		var err error
		if data, err = os.ReadFile(path); err != nil {
			return nil, i18n.E("ssh.key", err)
		}
	}
	s, err := parseKey(data, path)
	if err != nil {
		return nil, err
	}
	p.signers[path] = s
	return s, nil
}

const DefaultKeyField = "private_key"

func keyLabel(e Endpoint) string {
	if e.KeyVault != "" {
		return "vault:" + KeyRef(e.KeyVault, e.KeyField)
	}
	return e.KeyPath
}

func KeyRef(ref, field string) string {
	if strings.Contains(ref, "#") {
		return ref
	}
	if field == "" {
		field = DefaultKeyField
	}
	return ref + "#" + field
}

func CheckVaultKey(ctx context.Context, read func(context.Context, string) (string, error), ref, field string) error {
	ref = KeyRef(ref, field)
	data, err := readVaultKey(ctx, read, ref)
	if err == nil {
		_, err = parseKey(data, "vault:"+ref)
	}
	return err
}

func readVaultKey(ctx context.Context, read func(context.Context, string) (string, error), ref string) ([]byte, error) {
	pem, err := read(ctx, ref)
	if err != nil {
		return nil, i18n.E("ssh.vault_key", ref, err)
	}
	return decodeKey(pem), nil
}

func parseKey(data []byte, path string) (gossh.Signer, error) {
	s, err := gossh.ParsePrivateKey(data)
	if err != nil {
		var pp *gossh.PassphraseMissingError
		if errors.As(err, &pp) {
			return nil, i18n.E("ssh.passphrase", path)
		}
		return nil, i18n.E("ssh.key_path", path, err)
	}
	return s, nil
}

func decodeKey(v string) []byte {
	if strings.Contains(v, "-----BEGIN") {
		return []byte(v)
	}
	if d, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(v), "")); err == nil && bytes.Contains(d, []byte("-----BEGIN")) {
		return d
	}
	return []byte(v)
}

type hostKeyChange struct {
	host     string
	old, new gossh.PublicKey
}

func (p *Pool) hostKeyCallback(replace bool, change *hostKeyChange) (gossh.HostKeyCallback, error) {
	if p.opts.HostKey == Insecure {
		return gossh.InsecureIgnoreHostKey(), nil
	}
	path := p.opts.KnownHosts
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	replace = replace && p.opts.HostKey == AcceptChanged
	return func(hostname string, remote net.Addr, key gossh.PublicKey) error {
		p.khMu.Lock()
		defer p.khMu.Unlock()
		cb, err := knownhosts.New(path)
		if err != nil {
			return err
		}
		err = cb(hostname, remote, key)
		var ke *knownhosts.KeyError
		if !errors.As(err, &ke) {
			return err
		}
		host := knownhosts.Normalize(hostname)
		switch {
		case len(ke.Want) == 0 && (p.opts.HostKey == AcceptNew || p.opts.HostKey == AcceptChanged):
			return appendKnownHost(path, host, key)
		case len(ke.Want) > 0 && replace && change != nil:
			*change = hostKeyChange{host: host, old: ke.Want[0].Key, new: key}
			return nil
		case len(ke.Want) > 0:
			return i18n.E("ssh.host_changed", hostname, path)
		}
		return err
	}, nil
}

func (p *Pool) commitHostKey(c hostKeyChange) error {
	p.khMu.Lock()
	defer p.khMu.Unlock()
	if err := replaceKnownHost(p.opts.KnownHosts, c.host, c.new); err != nil {
		return err
	}
	if p.opts.OnReplace != nil {
		p.opts.OnReplace(c.host, gossh.FingerprintSHA256(c.old), gossh.FingerprintSHA256(c.new))
	}
	return nil
}

func appendKnownHost(path, host string, key gossh.PublicKey) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintln(f, knownhosts.Line([]string{host}, key))
	return err
}

func replaceKnownHost(path, host string, key gossh.PublicKey) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var out []string
	for _, l := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if f := strings.Fields(l); len(f) > 0 && !strings.HasPrefix(f[0], "#") && slices.Contains(strings.Split(f[0], ","), host) {
			continue
		}
		if l != "" {
			out = append(out, l)
		}
	}
	out = append(out, knownhosts.Line([]string{host}, key))
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(out, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (p *Pool) client(ctx context.Context, e Endpoint) (*gossh.Client, error) {
	k := e.key()
	p.mu.Lock()
	c, ok := p.clients[k]
	p.mu.Unlock()
	if ok {
		return c, nil
	}
	if e.KeyPath == "" && e.KeyVault == "" && e.Password == nil {
		return nil, i18n.E("ssh.no_auth")
	}
	keyRefused := false
	if e.KeyPath != "" || e.KeyVault != "" {
		signer, err := p.signer(ctx, e)
		if err != nil {
			return nil, err
		}
		var change hostKeyChange
		hk, err := p.hostKeyCallback(true, &change)
		if err != nil {
			return nil, err
		}
		c, err = p.connect(ctx, e, hk, gossh.PublicKeys(signer))
		switch {
		case err == nil && change.new != nil:
			if err := p.commitHostKey(change); err != nil {
				c.Close()
				return nil, err
			}
		case err != nil && change.new != nil:
			return nil, i18n.E("ssh.host_key_refused", net.JoinHostPort(e.Host, strconv.Itoa(e.Port)), p.opts.KnownHosts, err)
		case err != nil && (e.Password == nil || !errors.Is(err, ErrAuth)):
			return nil, err
		}
		keyRefused = err != nil
	}
	hk, err := p.hostKeyCallback(false, nil)
	if err != nil {
		return nil, err
	}
	for attempt := 1; c == nil; attempt++ {
		pw, err := e.Password(ctx)
		if err != nil {
			if keyRefused && attempt == 1 {
				return nil, i18n.E("ssh.key_refused", e.User, net.JoinHostPort(e.Host, strconv.Itoa(e.Port)), keyLabel(e), err)
			}
			return nil, err
		}
		answer := func(_, _ string, questions []string, echos []bool) ([]string, error) {
			out := make([]string, len(questions))
			for i := range questions {
				if !echos[i] {
					out[i] = pw
				}
			}
			return out, nil
		}
		c, err = p.connect(ctx, e, hk, gossh.Password(pw), gossh.KeyboardInteractive(answer))
		if err != nil && errors.Is(err, ErrAuth) && e.Refused != nil && attempt < passwordAttempts && ctx.Err() == nil {
			e.Refused(pw)
			continue
		}
		if err != nil {
			return nil, err
		}
	}
	p.mu.Lock()
	if old, ok := p.clients[k]; ok {
		p.mu.Unlock()
		c.Close()
		return old, nil
	}
	p.clients[k] = c
	p.mu.Unlock()
	return c, nil
}

func (p *Pool) connect(ctx context.Context, e Endpoint, hk gossh.HostKeyCallback, auth ...gossh.AuthMethod) (*gossh.Client, error) {
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	dctx, cancel := context.WithTimeout(ctx, p.opts.Timeout)
	defer cancel()
	conn, err := p.dialer.DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, i18n.E("ssh.connect", addr, err)
	}
	if dl, ok := dctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(dctx, func() { conn.Close() })
	cc, chans, reqs, err := gossh.NewClientConn(conn, addr, &gossh.ClientConfig{
		User:            e.User,
		Auth:            auth,
		HostKeyCallback: hk,
		Timeout:         p.opts.Timeout,
	})
	if !stop() && err == nil {
		cc.Close()
		err = dctx.Err()
	}
	if err != nil {
		conn.Close()
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, i18n.E("ssh.handshake_auth", e.User, addr, ErrAuth, err)
		}
		return nil, i18n.E("ssh.handshake", e.User, addr, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return gossh.NewClient(cc, chans, reqs), nil
}

func (p *Pool) drop(e Endpoint) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.clients[e.key()]; ok {
		c.Close()
		delete(p.clients, e.key())
	}
}

type Result struct {
	Stdout    string
	Stderr    string
	Exit      int
	Truncated bool
}

func (p *Pool) Exec(ctx context.Context, e Endpoint, cmd string, maxBytes int) (Result, error) {
	return p.ExecInput(ctx, e, cmd, "", maxBytes)
}

func (p *Pool) ExecInput(ctx context.Context, e Endpoint, cmd, stdin string, maxBytes int) (Result, error) {
	select {
	case p.sem <- struct{}{}:
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	defer func() { <-p.sem }()
	res, err := p.exec(ctx, e, cmd, stdin, maxBytes)
	var oe *gossh.OpenChannelError
	if err != nil && (errors.Is(err, io.EOF) || errors.As(err, &oe)) {
		p.drop(e)
		res, err = p.exec(ctx, e, cmd, stdin, maxBytes)
	}
	for _, wait := range missingExitRetries {
		var me *gossh.ExitMissingError
		if !errors.As(err, &me) {
			break
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return Result{}, ctx.Err()
		}
		res, err = p.exec(ctx, e, cmd, stdin, maxBytes)
	}
	return res, err
}

var missingExitRetries = []time.Duration{300 * time.Millisecond, time.Second, 3 * time.Second}

func (p *Pool) exec(ctx context.Context, e Endpoint, cmd, stdin string, maxBytes int) (Result, error) {
	c, err := p.client(ctx, e)
	if err != nil {
		return Result{}, err
	}
	s, err := c.NewSession()
	if err != nil {
		return Result{}, err
	}
	defer s.Close()
	stdout := &limitBuffer{max: maxBytes}
	stderr := &limitBuffer{max: 8 << 10}
	s.Stdout, s.Stderr = stdout, stderr
	if stdin != "" {
		s.Stdin = strings.NewReader(stdin)
	}
	done := make(chan error, 1)
	go func() { done <- s.Run(cmd) }()
	select {
	case <-ctx.Done():
		_ = s.Signal(gossh.SIGKILL)
		_ = s.Close()
		return Result{}, ctx.Err()
	case err = <-done:
	}
	r := Result{Stdout: stdout.String(), Stderr: stderr.String(), Truncated: stdout.truncated}
	var ee *gossh.ExitError
	if errors.As(err, &ee) {
		r.Exit = ee.ExitStatus()
		return r, nil
	}
	return r, err
}

type limitBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (b *limitBuffer) Write(p []byte) (int, error) {
	if b.max > 0 && b.buf.Len()+len(p) > b.max {
		if room := b.max - b.buf.Len(); room > 0 {
			b.buf.Write(p[:room])
		}
		b.truncated = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *limitBuffer) String() string {
	return b.buf.String()
}
