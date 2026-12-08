package adg_filter

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/matcher/domain"
)

func newTestFilter(t *testing.T, cacheDir string, updateInterval int) *adgFilter {
	t.Helper()
	return &adgFilter{
		BP:   coremain.NewBP("test_adg_filter", PluginType, zap.NewNop(), nil),
		args: &Args{CacheDir: cacheDir, UpdateInterval: updateInterval},
	}
}

// 重启时聚合缓存即使过期也必须立即生效（旧规则优于无规则）。
func TestLoadCachedDomainsIgnoresExpiry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "adg_filter_block.domains")
	if err := os.WriteFile(path, []byte("ads.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}

	f := newTestFilter(t, dir, 3600)
	lists := []FilterListConfig{{ID: 1, URL: "https://example.invalid/list.txt"}}
	got, cached := f.loadCachedDomains(lists, "adg_filter_block.domains")
	if !cached || string(got) != "ads.example.com\n" {
		t.Fatalf("loadCachedDomains() = %q, cached=%v, want cached data", got, cached)
	}
}

// 聚合缓存缺失时，合并各列表的原始缓存（同样忽略过期）。
func TestLoadCachedDomainsMergesListCaches(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "1.txt"), []byte("||ads.example.com^\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "2.txt"), []byte("||tracker.example.net^\n"), 0644); err != nil {
		t.Fatal(err)
	}

	f := newTestFilter(t, dir, 3600)
	lists := []FilterListConfig{
		{ID: 1, URL: "https://example.invalid/1.txt"},
		{ID: 2, URL: "https://example.invalid/2.txt"},
	}
	merged, _ := f.loadCachedDomains(lists, "adg_filter_block.domains")
	got := string(merged)
	for _, want := range []string{"ads.example.com", "tracker.example.net"} {
		if !strings.Contains(got, want) {
			t.Fatalf("merged cache %q is missing %q", got, want)
		}
	}
}

// enabled: false 的列表不得读取缓存或下载；聚合缓存里残留的域名也必须忽略。
func TestDisabledListIsSkipped(t *testing.T) {
	dir := t.TempDir()
	// 聚合缓存是旧配置的合并结果，仍含被禁用列表的域名。
	if err := os.WriteFile(filepath.Join(dir, "adg_filter_block.domains"), []byte("disabled.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "1.txt"), []byte("||enabled.example.com^\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "2.txt"), []byte("||disabled.example.com^\n"), 0644); err != nil {
		t.Fatal(err)
	}

	disabled := false
	f := newTestFilter(t, dir, 3600)
	lists := []FilterListConfig{
		{ID: 1, URL: "https://example.invalid/1.txt"},
		{ID: 2, URL: "https://example.invalid/2.txt", Enabled: &disabled},
	}
	merged, _ := f.loadCachedDomains(lists, "adg_filter_block.domains")
	got := string(merged)
	if strings.Contains(got, "disabled.example.com") {
		t.Fatalf("disabled list leaked into warm cache: %q", got)
	}
	if !strings.Contains(got, "enabled.example.com") {
		t.Fatalf("enabled list missing from warm cache: %q", got)
	}
}

// allow 列表只有 @@ 例外（解析后 0 个域名）时，block 缓存仍然必须立即热身：
// 就绪与否取决于缓存是否读到，而不是 matcher 的长度。
func TestAllowListWithOnlyExceptionsDoesNotDeferBlock(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(release)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "adg_filter_allow.domains"), []byte("@@||qpic.cn\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "adg_filter_block.domains"), []byte("ads.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}

	args := &Args{
		AllowLists:     []FilterListConfig{{ID: 1, URL: slow.URL}},
		BlockLists:     []FilterListConfig{{ID: 2, URL: slow.URL}},
		CacheDir:       dir,
		UpdateInterval: 3600,
		StartupTimeout: 5,
	}
	bp := coremain.NewBP("test_adg_filter", PluginType, zap.NewNop(), nil)
	p, err := Init(bp, args)
	if err != nil {
		t.Fatal(err)
	}
	f := p.(*adgFilter)
	defer f.Close()

	if _, ok := f.blockMG.Match("ads.example.com"); !ok {
		t.Fatal("block cache was deferred even though the allow cache existed")
	}
}

// file:// 源不可读时同样回退到该列表的缓存。
func TestFileListFallsBackToCache(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "7.txt"), []byte("||cached.example.com^\n"), 0644); err != nil {
		t.Fatal(err)
	}

	f := newTestFilter(t, dir, 3600)
	data, err := f.loadList(context.Background(), FilterListConfig{
		ID:  7,
		URL: "file:///nonexistent/mosdns-list.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "cached.example.com") {
		t.Fatalf("file list did not fall back to cache: %q", data)
	}
}

// allow 与 block 两组共享同一个总超时，而不是各自一份。
func TestUpdateMatchersSharesDeadline(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(10 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()

	f := newTestFilter(t, t.TempDir(), 3600)
	f.args.AllowLists = []FilterListConfig{{ID: 1, URL: slow.URL}}
	f.args.BlockLists = []FilterListConfig{{ID: 2, URL: slow.URL}}
	f.allowListsDM = domain.NewDynamicMatcher[struct{}](domainTextParser)
	f.blockListsDM = domain.NewDynamicMatcher[struct{}](domainTextParser)

	start := time.Now()
	f.updateMatchers(context.Background(), 500*time.Millisecond)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("updateMatchers took %v, allow and block did not share one deadline", elapsed)
	}
}

// 整批超时后必须用已就绪的列表返回，而不是一直等慢列表。
func TestRefreshDomainsDeadlineUsesPartialResults(t *testing.T) {
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "||fast.example.com^\n")
	}))
	defer fast.Close()

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(10 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()

	f := newTestFilter(t, t.TempDir(), 3600)
	lists := []FilterListConfig{
		{ID: 1, URL: fast.URL},
		{ID: 2, URL: slow.URL},
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	data, err := f.refreshDomains(ctx, lists, "adg_filter_block.domains")
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("refresh took %v, deadline was not honored", elapsed)
	}
	if !strings.Contains(string(data), "fast.example.com") {
		t.Fatalf("partial result %q is missing the fast list", data)
	}
}

// Init 不得等待网络：慢列表也必须立即返回，服务器才能马上监听。
func TestInitReturnsWithoutWaitingForDownloads(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)

	args := &Args{
		BlockLists:     []FilterListConfig{{ID: 1, URL: srv.URL}},
		CacheDir:       t.TempDir(),
		UpdateInterval: 3600,
		StartupTimeout: 60,
	}
	bp := coremain.NewBP("test_adg_filter", PluginType, zap.NewNop(), nil)

	start := time.Now()
	p, err := Init(bp, args)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Init blocked for %v on a slow download", elapsed)
	}
	if err := p.(*adgFilter).Close(); err != nil {
		t.Fatal(err)
	}
}

// 后台首轮下载完成后必须热重载到 matcher，无需重启。
func TestBackgroundUpdateEnablesBlocking(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "||ads.example.com^\n")
	}))
	defer srv.Close()

	args := &Args{
		BlockLists:     []FilterListConfig{{ID: 1, URL: srv.URL}},
		CacheDir:       t.TempDir(),
		UpdateInterval: 3600,
		StartupTimeout: 5,
	}
	bp := coremain.NewBP("test_adg_filter", PluginType, zap.NewNop(), nil)
	p, err := Init(bp, args)
	if err != nil {
		t.Fatal(err)
	}
	f := p.(*adgFilter)
	defer f.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := f.blockMG.Match("ads.example.com"); ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("blocklist was not hot-loaded into the matcher")
}
