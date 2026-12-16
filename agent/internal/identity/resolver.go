package identity

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	SourceLocal   = "local"
	SourceAD      = "ad"
	SourceNSS     = "nss"
	SourceUnknown = "unknown"

	DefaultLookupTimeout = time.Second
	DefaultLocalTTL      = time.Minute
	DefaultDirectoryTTL  = 5 * time.Minute
	DefaultNegativeTTL   = 30 * time.Second

	maxPasswdBytes   = 4 << 20
	maxNSSwitchBytes = 1 << 20
	maxUsernameBytes = 256
)

// Account is a resolved operating-system identity. Known is false when no
// passwd entry could be resolved; callers should retain the numeric uid form
// and mark the account source as unknown.
type Account struct {
	UID      uint32
	Username string
	Source   string
	Known    bool
}

// Lookup resolves locally managed and directory-backed accounts. Implementations
// must not expose password hashes or directory credentials to callers.
type Lookup interface {
	ResolveUID(uid uint32) Account
	ResolveUsername(username string) Account
}

// CommandRunner is injectable so directory lookup bounds and parsing can be
// tested without consulting the host's NSS configuration.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

type Options struct {
	PasswdPath       string
	NSSwitchPath     string
	Runner           CommandRunner
	Timeout          time.Duration
	Now              func() time.Time
	LocalTTL         time.Duration
	DirectoryTTL     time.Duration
	NegativeCacheTTL time.Duration
}

type cacheEntry struct {
	account Account
	expires time.Time
}

// Resolver reads only the account name and UID columns from passwd entries. It
// never reads shadow files or stores getent output beyond the sanitized fields.
type Resolver struct {
	options     Options
	directoryOK bool

	mu            sync.Mutex
	localByUID    map[uint32]string
	localByName   map[string]uint32
	localLoadedAt time.Time
	nssCheckedAt  time.Time
	nssUsesAD     bool
	uidCache      map[uint32]cacheEntry
	usernameCache map[string]cacheEntry
}

// NewResolver resolves local accounts first and then the host account
// directory through a bounded getent lookup.
func NewResolver(options Options) *Resolver {
	return newResolver(options, true)
}

// NewLocalResolver resolves only accounts present in the configured passwd
// file. Production wiring uses NewResolver; this constructor keeps isolated
// tests and deliberately local-only callers from consulting host NSS state.
func NewLocalResolver(options Options) *Resolver {
	return newResolver(options, false)
}

func newResolver(options Options, directoryOK bool) *Resolver {
	if options.PasswdPath == "" {
		options.PasswdPath = "/etc/passwd"
	}
	if options.NSSwitchPath == "" {
		options.NSSwitchPath = "/etc/nsswitch.conf"
	}
	if options.Runner == nil {
		options.Runner = execRunner{}
	}
	if options.Timeout <= 0 {
		options.Timeout = DefaultLookupTimeout
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.LocalTTL <= 0 {
		options.LocalTTL = DefaultLocalTTL
	}
	if options.DirectoryTTL <= 0 {
		options.DirectoryTTL = DefaultDirectoryTTL
	}
	if options.NegativeCacheTTL <= 0 {
		options.NegativeCacheTTL = DefaultNegativeTTL
	}
	return &Resolver{
		options:       options,
		directoryOK:   directoryOK,
		localByUID:    make(map[uint32]string),
		localByName:   make(map[string]uint32),
		uidCache:      make(map[uint32]cacheEntry),
		usernameCache: make(map[string]cacheEntry),
	}
}

func (r *Resolver) ResolveUID(uid uint32) Account {
	now := r.now()
	r.mu.Lock()
	r.refreshLocalLocked(now)
	if username, ok := r.localByUID[uid]; ok {
		r.mu.Unlock()
		return Account{UID: uid, Username: username, Source: SourceLocal, Known: true}
	}
	if !r.directoryOK {
		r.mu.Unlock()
		return unknownUID(uid)
	}
	if cached, ok := r.uidCache[uid]; ok && now.Before(cached.expires) {
		r.mu.Unlock()
		return cached.account
	}
	r.mu.Unlock()

	account := r.lookupUID(uid, now)
	r.mu.Lock()
	r.uidCache[uid] = cacheEntry{
		account: account,
		expires: now.Add(r.cacheTTL(account.Source)),
	}
	r.mu.Unlock()
	return account
}

func (r *Resolver) ResolveUsername(username string) Account {
	username = cleanUsername(username)
	if username == "" || strings.HasPrefix(username, "-") || strings.ContainsAny(username, " \t:/") {
		return Account{Source: SourceUnknown}
	}
	now := r.now()
	r.mu.Lock()
	r.refreshLocalLocked(now)
	if uid, ok := r.localByName[username]; ok {
		r.mu.Unlock()
		return Account{UID: uid, Username: username, Source: SourceLocal, Known: true}
	}
	if !r.directoryOK {
		r.mu.Unlock()
		return Account{Username: username, Source: SourceUnknown}
	}
	if cached, ok := r.usernameCache[username]; ok && now.Before(cached.expires) {
		r.mu.Unlock()
		return cached.account
	}
	r.mu.Unlock()

	account := r.lookupUsername(username, now)
	r.mu.Lock()
	r.usernameCache[username] = cacheEntry{
		account: account,
		expires: now.Add(r.cacheTTL(account.Source)),
	}
	r.mu.Unlock()
	return account
}

func (r *Resolver) lookupUID(uid uint32, now time.Time) Account {
	ctx, cancel := context.WithTimeout(context.Background(), r.options.Timeout)
	defer cancel()
	raw, err := r.options.Runner.Run(ctx, "getent", "passwd", strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return unknownUID(uid)
	}
	account, ok := parsePasswdEntry(raw, &uid)
	if !ok {
		return unknownUID(uid)
	}
	account.Source = r.directorySource(now)
	account.Known = true
	return account
}

func (r *Resolver) lookupUsername(username string, now time.Time) Account {
	ctx, cancel := context.WithTimeout(context.Background(), r.options.Timeout)
	defer cancel()
	raw, err := r.options.Runner.Run(ctx, "getent", "passwd", username)
	if err != nil {
		return Account{Username: username, Source: SourceUnknown}
	}
	account, ok := parsePasswdEntry(raw, nil)
	if !ok || !strings.EqualFold(account.Username, username) {
		return Account{Username: username, Source: SourceUnknown}
	}
	account.Source = r.directorySource(now)
	account.Known = true
	return account
}

func (r *Resolver) directorySource(now time.Time) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refreshNSSwitchLocked(now)
	if r.nssUsesAD {
		return SourceAD
	}
	return SourceNSS
}

func (r *Resolver) refreshLocalLocked(now time.Time) {
	if !r.localLoadedAt.IsZero() {
		age := now.Sub(r.localLoadedAt)
		if age >= 0 && age < r.options.LocalTTL {
			return
		}
	}
	raw, err := readLimitedFile(r.options.PasswdPath, maxPasswdBytes)
	byUID := make(map[uint32]string)
	byName := make(map[string]uint32)
	if err == nil {
		parsePasswdFile(raw, byUID, byName)
	}
	r.localByUID = byUID
	r.localByName = byName
	r.localLoadedAt = now
}

func (r *Resolver) refreshNSSwitchLocked(now time.Time) {
	if !r.nssCheckedAt.IsZero() {
		age := now.Sub(r.nssCheckedAt)
		if age >= 0 && age < r.options.LocalTTL {
			return
		}
	}
	raw, err := readLimitedFile(r.options.NSSwitchPath, maxNSSwitchBytes)
	r.nssUsesAD = err == nil && nsswitchUsesAD(raw)
	r.nssCheckedAt = now
}

func (r *Resolver) cacheTTL(source string) time.Duration {
	if source == SourceUnknown {
		return r.options.NegativeCacheTTL
	}
	return r.options.DirectoryTTL
}

func (r *Resolver) now() time.Time {
	return r.options.Now().UTC()
}

func parsePasswdFile(raw []byte, byUID map[uint32]string, byName map[string]uint32) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) < 3 {
			continue
		}
		name := cleanUsername(fields[0])
		parsed, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil || name == "" || parsed > uint64(^uint32(0)) {
			continue
		}
		uid := uint32(parsed)
		byUID[uid] = name
		byName[name] = uid
	}
}

func parsePasswdEntry(raw []byte, expectedUID *uint32) (Account, bool) {
	line, _, _ := strings.Cut(string(raw), "\n")
	fields := strings.Split(line, ":")
	if len(fields) < 3 {
		return Account{}, false
	}
	name := cleanUsername(fields[0])
	parsed, err := strconv.ParseUint(strings.TrimSpace(fields[2]), 10, 32)
	if err != nil || name == "" || parsed > uint64(^uint32(0)) {
		return Account{}, false
	}
	uid := uint32(parsed)
	if expectedUID != nil && uid != *expectedUID {
		return Account{}, false
	}
	return Account{UID: uid, Username: name}, true
}

func nsswitchUsesAD(raw []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		if index := strings.IndexByte(line, '#'); index >= 0 {
			line = line[:index]
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "passwd") {
			continue
		}
		for _, token := range strings.Fields(value) {
			if index := strings.IndexByte(token, '['); index >= 0 {
				token = token[:index]
			}
			switch strings.ToLower(strings.Trim(token, "[]")) {
			case "sss", "ldap":
				return true
			}
		}
		return false
	}
	return false
}

func cleanUsername(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
	if len(value) > maxUsernameBytes {
		value = value[:maxUsernameBytes]
	}
	return value
}

func unknownUID(uid uint32) Account {
	return Account{
		UID:      uid,
		Username: fmt.Sprintf("uid:%d", uid),
		Source:   SourceUnknown,
	}
}

func readLimitedFile(path string, limit int64) ([]byte, error) {
	// RHEL family systems commonly manage /etc/nsswitch.conf as a root-owned
	// symlink into authselect. Follow the configured system file, but reject
	// devices and FIFOs and verify the opened file is the same regular file.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%s changed or is not a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s exceeds size limit", path)
	}
	return raw, nil
}
