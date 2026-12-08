package adg_filter

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/pkg/matcher/domain"
)

const DefaultRuleBufSize = 1024

// downloadConcurrency 限制并发下载数：列表很多时也不要把启动刷新打成连接风暴。
const downloadConcurrency = 4

// downloadTimeout 是单个列表单次下载的超时。
const downloadTimeout = 30 * time.Second

// listEnabled reports whether a filter list entry is enabled.
// A missing `enabled` means enabled.
func listEnabled(lc FilterListConfig) bool {
	return lc.Enabled == nil || *lc.Enabled
}

// anyListDisabled reports whether any entry is explicitly disabled.
func anyListDisabled(lists []FilterListConfig) bool {
	for _, lc := range lists {
		if !listEnabled(lc) {
			return true
		}
	}
	return false
}

// enabledLists returns the enabled entries.
func enabledLists(lists []FilterListConfig) []FilterListConfig {
	out := make([]FilterListConfig, 0, len(lists))
	for _, lc := range lists {
		if listEnabled(lc) {
			out = append(out, lc)
		}
	}
	return out
}

// DedupRules deduplicates actual filtering rules across multiple byte sources.
// Comments (!, #) and empty lines are stripped.
func DedupRules(sources ...[]byte) []byte {
	total := 0
	for _, s := range sources {
		total += len(s)
	}
	buf := bytes.NewBuffer(make([]byte, 0, total*3/4))
	seen := make(map[string]struct{}, total/64)

	for _, src := range sources {
		for _, line := range bytes.Split(src, []byte{'\n'}) {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 || trimmed[0] == '!' || trimmed[0] == '#' {
				continue
			}
			key := string(trimmed)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			buf.Write(trimmed)
			buf.WriteByte('\n')
		}
	}

	return buf.Bytes()
}

// extractDomains returns unique domain strings from deduplicated rules.
func extractDomains(rules []byte) []string {
	seen := make(map[string]struct{}, 100000)
	var domains []string
	for _, line := range bytes.Split(rules, []byte{'\n'}) {
		d, ok := extractDomainFromRule(string(bytes.TrimSpace(line)))
		if !ok {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		domains = append(domains, d)
	}
	return domains
}

// loadCachedDomains returns whatever is already on disk, ignoring cache expiry,
// and never touches the network. It lets a restart serve (possibly stale)
// filtering immediately instead of waiting for downloads.
// The aggregate cache wins; otherwise the per-list caches are merged.
// The bool reports whether any cache source existed: an empty result with
// cached == true means the source parsed to nothing, not that nothing was read.
func (f *adgFilter) loadCachedDomains(lists []FilterListConfig, cacheBaseName string) ([]byte, bool) {
	if f.args.CacheDir == "" {
		return nil, false
	}

	// 聚合缓存不记录来源列表：有列表被禁用时改走逐列表缓存合并，
	// 让 enabled:false 在热身阶段也生效。
	if !anyListDisabled(lists) {
		aggPath := filepath.Join(f.args.CacheDir, cacheBaseName)
		if data, err := os.ReadFile(aggPath); err == nil && len(data) > 0 {
			f.L().Info("domain cache loaded (expiry ignored)",
				zap.String("file", cacheBaseName),
				zap.Int("bytes", len(data)),
			)
			return data, true
		}
	}

	sources := f.readListCaches(lists)
	if len(sources) == 0 {
		return nil, false
	}
	f.L().Info("per-list caches merged (expiry ignored)", zap.Int("lists", len(sources)))
	return f.buildDomainData(sources, cacheBaseName), true
}

// readListCaches returns raw cached list bodies for enabled entries, ignoring expiry.
func (f *adgFilter) readListCaches(lists []FilterListConfig) [][]byte {
	sources := make([][]byte, 0, len(lists))
	for _, lc := range lists {
		if !listEnabled(lc) {
			continue
		}
		path := f.cachePath(lc.ID)
		if path == "" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			continue
		}
		sources = append(sources, data)
	}
	return sources
}

// buildDomainData dedups rules, extracts domains and refreshes the aggregate
// cache. It returns nil when no domain survived, so callers never replace a
// working matcher with an empty one.
func (f *adgFilter) buildDomainData(sources [][]byte, cacheBaseName string) []byte {
	deduped := DedupRules(sources...)
	domains := extractDomains(deduped)
	f.L().Info("domain extraction done", zap.Int("rule_count", len(domains)))
	if len(domains) == 0 {
		return nil
	}

	data := []byte(strings.Join(domains, "\n"))
	if f.args.CacheDir != "" {
		if err := f.cacheDomainList(cacheBaseName, data); err != nil {
			f.L().Warn("failed to cache domain list", zap.Error(err))
		}
	}
	return data
}

// refreshDomains loads every enabled list concurrently (bounded by
// downloadConcurrency), falling back to any cached copy per list. A deadline
// on ctx bounds the whole batch: when it fires, pending requests are cancelled
// and the lists that already resolved are used.
func (f *adgFilter) refreshDomains(
	ctx context.Context,
	lists []FilterListConfig,
	cacheBaseName string,
) ([]byte, error) {
	active := enabledLists(lists)
	if len(active) == 0 {
		return nil, fmt.Errorf("no enabled lists for %s", cacheBaseName)
	}

	results := make([][]byte, len(active))
	sem := make(chan struct{}, downloadConcurrency)
	var wg sync.WaitGroup
	for i, lc := range active {
		wg.Add(1)
		go func(i int, lc FilterListConfig) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			data, err := f.loadList(ctx, lc)
			if err != nil {
				f.L().Warn("failed to load filter list, skipping",
					zap.Int("id", lc.ID),
					zap.String("url", lc.URL),
					zap.String("name", lc.Name),
					zap.Error(err),
				)
				return
			}
			results[i] = data
		}(i, lc)
	}
	wg.Wait()

	sources := make([][]byte, 0, len(results))
	for _, data := range results {
		if len(data) > 0 {
			sources = append(sources, data)
		}
	}
	if len(sources) == 0 {
		return nil, fmt.Errorf("no sources available for %s", cacheBaseName)
	}
	if len(sources) < len(active) {
		f.L().Warn("filter lists partially available",
			zap.String("cache", cacheBaseName),
			zap.Int("ok", len(sources)),
			zap.Int("total", len(active)),
		)
	}
	return f.buildDomainData(sources, cacheBaseName), nil
}

// loadList loads one filter list from a local file or a remote URL.
func (f *adgFilter) loadList(ctx context.Context, lc FilterListConfig) ([]byte, error) {
	if lc.URL == "" {
		return nil, fmt.Errorf("filter list entry has no url")
	}
	if strings.HasPrefix(lc.URL, "file://") {
		path := strings.TrimPrefix(lc.URL, "file://")
		data, err := os.ReadFile(path)
		if err != nil {
			return f.tryCache(f.cachePath(lc.ID), fmt.Errorf("read %s: %w", path, err))
		}
		f.L().Info("local filter file loaded",
			zap.Int("id", lc.ID),
			zap.String("path", path),
			zap.Int("bytes", len(data)),
		)
		return data, nil
	}
	data, err := f.downloadURL(ctx, lc.URL, lc.ID)
	if err != nil {
		return nil, err
	}
	f.L().Info("filter list loaded", zap.Int("id", lc.ID), zap.Int("bytes", len(data)))
	return data, nil
}

// ── parser funcs for DynamicMatcher ───────────────────────────────

// domainTextParser parses plain text (one domain per line) into a MixMatcher.
func domainTextParser(b []byte) (domain.Matcher[struct{}], error) {
	m := domain.NewDomainMixMatcher()
	if err := domain.LoadFromTextReader[struct{}](m, bytes.NewReader(b), nil); err != nil {
		return nil, err
	}
	return m, nil
}

// ── domain cache helpers ──────────────────────────────────────────

func (f *adgFilter) cacheDomainList(baseName string, data []byte) error {
	if err := os.MkdirAll(f.args.CacheDir, 0755); err != nil {
		return fmt.Errorf("mkdir cache: %w", err)
	}
	path := filepath.Join(f.args.CacheDir, baseName)
	return os.WriteFile(path, data, 0644)
}

// ── rule parsing ──────────────────────────────────────────────────

func extractDomainFromRule(line string) (string, bool) {
	if line == "" {
		return "", false
	}
	if strings.HasPrefix(line, "@@") {
		return "", false
	}
	if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
		return "", false
	}

	// ||domain.com^… (AdBlock domain pattern)
	if strings.HasPrefix(line, "||") {
		rest := line[2:]
		idx := strings.IndexAny(rest, "^$/")
		if idx < 0 {
			idx = len(rest)
		}
		return strings.ToLower(rest[:idx]), true
	}

	// IP domain (hosts format)
	fields := strings.Fields(line)
	if len(fields) >= 2 {
		if net.ParseIP(fields[0]) != nil {
			return strings.ToLower(fields[1]), true
		}
	}

	// Plain domain or keyword.
	if strings.ContainsAny(line, "*[]{}()/^$@") {
		return "", false
	}
	if len(line) < 3 || len(line) > 253 {
		return "", false
	}
	if strings.Contains(line, " ") {
		return "", false
	}
	return strings.ToLower(line), true
}

// ── download helpers ─────────────────────────────────────────────

func (f *adgFilter) downloadURL(ctx context.Context, rawURL string, id int) ([]byte, error) {
	path := f.cachePath(id)
	if path != "" && f.isCacheValid(path) {
		data, err := f.readCacheFile(path)
		if err == nil {
			f.L().Info("loaded filter list from cache",
				zap.Int("id", id),
				zap.String("url", rawURL),
			)
			return data, nil
		}
	}
	return f.downloadAndCache(ctx, rawURL, path, id)
}

func (f *adgFilter) downloadAndCache(ctx context.Context, rawURL, path string, id int) ([]byte, error) {
	f.L().Info("downloading filter list", zap.Int("id", id), zap.String("url", rawURL))

	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return f.tryCache(path, fmt.Errorf("create request: %w", err))
	}

	client := &http.Client{Timeout: downloadTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return f.tryCache(path, fmt.Errorf("download: %w", err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return f.tryCache(path, fmt.Errorf("status %d", resp.StatusCode))
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return f.tryCache(path, fmt.Errorf("read body: %w", err))
	}

	if path != "" {
		if err := f.writeCacheFile(path, data); err != nil {
			f.L().Warn("failed to cache filter file", zap.Int("id", id), zap.Error(err))
		}
	}
	return data, nil
}

// tryCache returns the cached copy of a list when a download fails, whatever
// its age: a stale blocklist beats no blocklist.
func (f *adgFilter) tryCache(path string, origErr error) ([]byte, error) {
	if path == "" {
		return nil, origErr
	}
	data, err := f.readCacheFile(path)
	if err != nil {
		return nil, origErr
	}
	f.L().Info("using cached filter list (source unavailable)",
		zap.String("file", filepath.Base(path)),
	)
	return data, nil
}

// ── cache helpers ────────────────────────────────────────────────

func (f *adgFilter) cachePath(id int) string {
	if f.args.CacheDir == "" {
		return ""
	}
	return filepath.Join(f.args.CacheDir, fmt.Sprintf("%d.txt", id))
}

func (f *adgFilter) isCacheValid(path string) bool {
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	interval := time.Duration(f.args.UpdateInterval) * time.Second
	return st.ModTime().Add(interval).After(time.Now())
}

func (f *adgFilter) readCacheFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (f *adgFilter) writeCacheFile(path string, data []byte) error {
	if err := os.MkdirAll(f.args.CacheDir, 0755); err != nil {
		return fmt.Errorf("mkdir cache: %w", err)
	}
	return os.WriteFile(path, data, 0644)
}
