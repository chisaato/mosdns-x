package adg_filter

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/dnsutils"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/matcher/domain"
	"github.com/pmkol/mosdns-x/pkg/query_context"
)

const PluginType = "adg_filter"

func init() {
	var err error
	BlockedMark, err = query_context.AllocateMark()
	if err != nil {
		panic(fmt.Sprintf("adg_filter: %v", err))
	}
	coremain.RegNewPluginFunc(PluginType, Init, func() interface{} { return new(Args) })
}

var BlockedMark uint
var _ coremain.ExecutablePlugin = (*adgFilter)(nil)

type FilterListConfig struct {
	URL     string `yaml:"url"`
	Name    string `yaml:"name"`
	ID      int    `yaml:"id"`
	Enabled *bool  `yaml:"enabled,omitempty"`
}

type Args struct {
	BlockLists    []FilterListConfig `yaml:"block_lists"`
	BlockProvider []string           `yaml:"block_provider"`

	AllowLists    []FilterListConfig `yaml:"allow_lists"`
	AllowProvider []string           `yaml:"allow_provider"`

	BlockMode      string `yaml:"block_mode"`
	BlockingIPv4   string `yaml:"blocking_ipv4"`
	BlockingIPv6   string `yaml:"blocking_ipv6"`
	UpdateInterval int    `yaml:"update_interval"`
	CacheDir       string `yaml:"cache_dir"`

	// StartupTimeout 是首次下载过滤列表的总超时（秒）。启动时先用本地缓存
	// （忽略过期）热身，缓存为空则先不过滤；后台下载完成或超时后热重载启用
	// 拦截。默认 60；0 也表示默认值；负数表示不设总超时，只受单条超时约束。
	StartupTimeout int `yaml:"startup_timeout"`
}

type adgFilter struct {
	*coremain.BP
	args *Args

	blockMG *domain.MatcherGroup[struct{}]
	allowMG *domain.MatcherGroup[struct{}]

	blockListsDM *domain.DynamicMatcher[struct{}] // lists+inline, bg updater
	allowListsDM *domain.DynamicMatcher[struct{}]

	blockProvMG *domain.MatcherGroup[struct{}] // provider entries
	allowProvMG *domain.MatcherGroup[struct{}]

	blockingIPv4 netip.Addr
	blockingIPv6 netip.Addr

	cancel context.CancelFunc
	done   chan struct{}
}

func (f *adgFilter) Close() error {
	if f.cancel != nil {
		f.cancel()
		if f.done != nil {
			<-f.done
		}
	}
	if f.blockProvMG != nil {
		f.blockProvMG.Close()
	}
	if f.allowProvMG != nil {
		f.allowProvMG.Close()
	}
	return nil
}

func Init(bp *coremain.BP, args interface{}) (coremain.Plugin, error) {
	a := args.(*Args)

	if a.BlockMode == "" {
		a.BlockMode = "nxdomain"
	}
	if a.BlockingIPv4 == "" {
		a.BlockingIPv4 = "0.0.0.0"
	}
	if a.BlockingIPv6 == "" {
		a.BlockingIPv6 = "::"
	}
	if a.UpdateInterval <= 0 {
		a.UpdateInterval = 86400
	}
	if a.StartupTimeout == 0 {
		a.StartupTimeout = 60
	}
	if a.StartupTimeout < 0 {
		a.StartupTimeout = 0
	}

	ipv4, err := netip.ParseAddr(a.BlockingIPv4)
	if err != nil {
		return nil, fmt.Errorf("invalid blocking_ipv4 %s: %w", a.BlockingIPv4, err)
	}
	if !ipv4.Is4() {
		return nil, fmt.Errorf("blocking_ipv4 %s is not a valid IPv4 address", a.BlockingIPv4)
	}
	ipv6, err := netip.ParseAddr(a.BlockingIPv6)
	if err != nil {
		return nil, fmt.Errorf("invalid blocking_ipv6 %s: %w", a.BlockingIPv6, err)
	}
	if !ipv6.Is6() {
		return nil, fmt.Errorf("blocking_ipv6 %s is not a valid IPv6 address", a.BlockingIPv6)
	}

	f := &adgFilter{
		BP:           bp,
		args:         a,
		blockingIPv4: ipv4,
		blockingIPv6: ipv6,
	}

	// ── Allow MatcherGroup ─────────────────────────────────────
	// 先构造 allow：block 的热身加载要等它就绪，避免重启首屏误杀。
	allowMG := &domain.MatcherGroup[struct{}]{}

	// allowReady 表示 allow 已从缓存热身过（或根本没有启用的 allow 列表）。
	// 不能用 matcher 的长度判断：allow 列表常只含 @@ 例外，解析后就是 0 个域名。
	allowReady := false
	if len(a.AllowLists) > 0 {
		f.allowListsDM = domain.NewDynamicMatcher[struct{}](domainTextParser)
		// 先注入空 matcher：空载时直接放行，也避免 DynamicMatcher 解引用 nil。
		if uErr := f.allowListsDM.Update(nil); uErr != nil {
			f.L().Warn("failed to init empty allow matcher", zap.Error(uErr))
		}
		data, cached := f.loadCachedDomains(a.AllowLists, "adg_filter_allow.domains")
		allowReady = cached || len(enabledLists(a.AllowLists)) == 0
		if len(data) > 0 {
			if uErr := f.allowListsDM.Update(data); uErr != nil {
				f.L().Warn("failed to load allow domains", zap.Error(uErr))
			}
		}
		allowMG.Append(f.allowListsDM)
	}

	if len(a.AllowProvider) > 0 {
		var err error
		f.allowProvMG, err = domain.BatchLoadDomainProvider(a.AllowProvider, bp.M().GetDataManager())
		if err != nil {
			return nil, fmt.Errorf("allow_provider: %w", err)
		}
		allowMG.Append(f.allowProvMG)
		f.L().Info("allow provider loaded", zap.Int("providers", len(a.AllowProvider)))
	}

	// 始终赋值：DM 稍后会被后台热更新，不能以初始 Len()==0 决定是否接管。
	f.allowMG = allowMG

	// ── Block MatcherGroup ──────────────────────────────────────
	// 启动阶段绝不联网：先从本地缓存（忽略过期）热身，空载就先不过滤，
	// 下载与热重载全部交给 runBackground，服务器因此能立即监听。
	blockMG := &domain.MatcherGroup[struct{}]{}

	if len(a.BlockLists) > 0 {
		f.blockListsDM = domain.NewDynamicMatcher[struct{}](domainTextParser)
		// 先注入空 matcher：空载时直接放行，也避免 DynamicMatcher 解引用 nil。
		if uErr := f.blockListsDM.Update(nil); uErr != nil {
			f.L().Warn("failed to init empty block matcher", zap.Error(uErr))
		}
		// allow 列表配置了却连缓存都没有时，先不套用 block 缓存，
		// 等后台刷新把 allow 就绪后再一起启用。
		if f.allowListsDM == nil || allowReady {
			if data, _ := f.loadCachedDomains(a.BlockLists, "adg_filter_block.domains"); len(data) > 0 {
				if uErr := f.blockListsDM.Update(data); uErr != nil {
					f.L().Warn("failed to load block domains", zap.Error(uErr))
				}
			}
		} else {
			f.L().Info("allow lists are not warmed up yet, deferring block cache until background update")
		}
		blockMG.Append(f.blockListsDM)
	}

	if len(a.BlockProvider) > 0 {
		var err error
		f.blockProvMG, err = domain.BatchLoadDomainProvider(a.BlockProvider, bp.M().GetDataManager())
		if err != nil {
			return nil, fmt.Errorf("block_provider: %w", err)
		}
		blockMG.Append(f.blockProvMG)
		f.L().Info("block provider loaded", zap.Int("providers", len(a.BlockProvider)))
	}

	// 始终赋值：DM 稍后会被后台热更新，不能以初始 Len()==0 决定是否接管。
	f.blockMG = blockMG

	if len(a.BlockLists) > 0 || len(a.AllowLists) > 0 {
		ctx, cancel := context.WithCancel(context.Background())
		f.cancel = cancel
		f.done = make(chan struct{})
		go f.runBackground(ctx)
	}

	return f, nil
}

func (f *adgFilter) Exec(ctx context.Context, qCtx *query_context.Context, next executable_seq.ExecutableChainNode) error {
	q := qCtx.Q()
	if len(q.Question) != 1 {
		return executable_seq.ExecChainNode(ctx, qCtx, next)
	}

	question := q.Question[0]
	hostname := strings.TrimSuffix(question.Name, ".")
	qtype := question.Qtype

	if hostname == "" {
		return executable_seq.ExecChainNode(ctx, qCtx, next)
	}

	if f.blockMG != nil {
		if _, matched := f.blockMG.Match(hostname); matched {
			if f.allowMG != nil {
				if _, allowed := f.allowMG.Match(hostname); allowed {
					f.L().Info("adg_filter: allowlist hit, pass through",
						zap.String("host", hostname),
						zap.String("qtype", dns.Type(qtype).String()),
					)
					return executable_seq.ExecChainNode(ctx, qCtx, next)
				}
			}
			f.L().Info("adg_filter: blocklist hit, blocked",
				zap.String("host", hostname),
				zap.String("qtype", dns.Type(qtype).String()),
			)
			qCtx.AddMark(BlockedMark)
			f.applyBlock(qCtx, q, qtype)
			return nil
		}
	}

	f.L().Debug("adg_filter: no match, pass through",
		zap.String("host", hostname),
		zap.String("qtype", dns.Type(qtype).String()),
	)
	return executable_seq.ExecChainNode(ctx, qCtx, next)
}

func (f *adgFilter) applyBlock(qCtx *query_context.Context, q *dns.Msg, qtype uint16) {
	qName := q.Question[0].Name

	switch f.args.BlockMode {
	case "nxdomain":
		r := dnsutils.GenEmptyReply(q, dns.RcodeNameError)
		qCtx.SetResponse(r)

	case "refused":
		r := dnsutils.GenEmptyReply(q, dns.RcodeRefused)
		qCtx.SetResponse(r)

	case "zero_ip", "custom_ip":
		switch qtype {
		case dns.TypeA:
			r := new(dns.Msg)
			r.SetRcode(q, dns.RcodeSuccess)
			r.RecursionAvailable = true
			rr := &dns.A{
				Hdr: dns.RR_Header{
					Name:   qName,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				A: f.blockingIPv4.AsSlice(),
			}
			r.Answer = append(r.Answer, rr)
			qCtx.SetResponse(r)

		case dns.TypeAAAA:
			r := new(dns.Msg)
			r.SetRcode(q, dns.RcodeSuccess)
			r.RecursionAvailable = true
			rr := &dns.AAAA{
				Hdr: dns.RR_Header{
					Name:   qName,
					Rrtype: dns.TypeAAAA,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				AAAA: f.blockingIPv6.AsSlice(),
			}
			r.Answer = append(r.Answer, rr)
			qCtx.SetResponse(r)

		default:
			r := dnsutils.GenEmptyReply(q, dns.RcodeNameError)
			qCtx.SetResponse(r)
		}

	default:
		r := dnsutils.GenEmptyReply(q, dns.RcodeNameError)
		qCtx.SetResponse(r)
	}
}

func (f *adgFilter) runBackground(ctx context.Context) {
	defer close(f.done)

	f.L().Info("adg_filter: starting background filter update")
	// 首轮带 startup_timeout：冷启动先空载服务，下载完成或超时后再启用拦截。
	f.updateMatchers(ctx, time.Duration(f.args.StartupTimeout)*time.Second)

	ticker := time.NewTicker(time.Duration(f.args.UpdateInterval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// 常规刷新不设总超时，只受单列表超时与并发上限约束。
			f.updateMatchers(ctx, 0)
		}
	}
}

// updateMatchers 刷新 allow/block matcher。两组列表并发下载并共享同一个
// 总超时；全部返回后先应用 allow 再应用 block，拦截首次生效时白名单永远
// 不会比黑名单旧，避免误杀。
func (f *adgFilter) updateMatchers(ctx context.Context, deadline time.Duration) {
	if deadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, deadline)
		defer cancel()
	}

	var (
		wg                   sync.WaitGroup
		allowData, blockData []byte
		allowErr, blockErr   error
	)
	if f.allowListsDM != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			allowData, allowErr = f.refreshDomains(ctx, f.args.AllowLists, "adg_filter_allow.domains")
		}()
	}
	if f.blockListsDM != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			blockData, blockErr = f.refreshDomains(ctx, f.args.BlockLists, "adg_filter_block.domains")
		}()
	}
	wg.Wait()

	if f.allowListsDM != nil {
		f.applyOne(f.allowListsDM, allowData, allowErr, "allow")
	}
	if f.blockListsDM != nil {
		f.applyOne(f.blockListsDM, blockData, blockErr, "block")
	}
}

func (f *adgFilter) applyOne(dm *domain.DynamicMatcher[struct{}], data []byte, err error, label string) {
	if err != nil {
		f.L().Warn(label+" lists rebuild failed", zap.Error(err))
		return
	}
	if len(data) == 0 {
		return
	}
	if uErr := dm.Update(data); uErr != nil {
		f.L().Warn(label+" lists update failed", zap.Error(uErr))
		return
	}
	f.L().Info(label + " lists updated")
}
