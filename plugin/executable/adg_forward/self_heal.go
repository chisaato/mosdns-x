package adg_forward

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"go.uber.org/zap"

	dnsproxy_upstream "github.com/AdguardTeam/dnsproxy/upstream"
)

// errUpstreamClosed 表示 wrapper 已关闭（或重建期间被关闭），不可再用。
var errUpstreamClosed = errors.New("adg_forward: upstream closed")

// selfHealUpstream 修复 DoQ/DoH3 上游在服务端重启后的持续 0-RTT 拒绝：
//
// 服务端重启丢会话票据密钥后，客户端带着旧票据尝试 0-RTT 会被拒绝
// （quic.Err0RTTRejected）。dnsproxy v0.82.0 对该错误只重置 QUIC TokenStore
// 并立即关闭连接，既不清 TLS ClientSessionCache 也不调 quic.Conn.NextConnection，
// 新会话票据因此丢失，后续每个新连接继续被拒，单个 upstream 持续不可用。
//
// 处理：Exchange 返回该错误时按原参数重建 upstream（全新会话缓存与 TokenStore，
// 证书校验等安全参数不变），并在新实例上重试同一请求一次。重建按实例身份
// 单飞同步：同一旧实例上的并发失败共用一次重建，等待者直接复用新实例。
// 旧实例恰好关闭一次、不保留引用；Close 后不可能复活。
//
// 限制：dnsproxy Upstream.Exchange 不带 context，单次交换不可取消；本 wrapper
// 的重试是替换后的一次完整 Exchange（受上游自身超时约束），查询级取消与
// 总耗时预算由 execLoadBalance 在两次尝试之间检查。
type selfHealUpstream struct {
	mu      sync.Mutex
	current dnsproxy_upstream.Upstream

	closed   bool
	healDone chan struct{} // 非 nil 表示重建进行中；关闭时广播
	rebuild  func() (dnsproxy_upstream.Upstream, error)
	logger   *zap.Logger
}

func newSelfHealUpstream(
	u dnsproxy_upstream.Upstream,
	rebuild func() (dnsproxy_upstream.Upstream, error),
	logger *zap.Logger,
) *selfHealUpstream {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &selfHealUpstream{current: u, rebuild: rebuild, logger: logger}
}

func (s *selfHealUpstream) Exchange(req *dns.Msg) (*dns.Msg, error) {
	u, err := s.load()
	if err != nil {
		return nil, err
	}
	r, err := u.Exchange(req)
	if err == nil || !errors.Is(err, quic.Err0RTTRejected) {
		return r, err
	}

	nu, healErr := s.heal(u)
	if healErr != nil {
		// 已关闭或重建失败：保持原始错误返回（load_balance 会去试其它上游）。
		return r, err
	}
	return nu.Exchange(req)
}

// heal 确保失败实例 failed 被替换一次（按实例身份单飞同步），返回替换后的
// 实例。并发失败者要么直接拿到已替换好的新实例，要么等待进行中的重建完成。
func (s *selfHealUpstream) heal(failed dnsproxy_upstream.Upstream) (dnsproxy_upstream.Upstream, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errUpstreamClosed
	}
	if s.current != failed {
		// 其它请求已完成替换，直接复用新实例。
		nu := s.current
		s.mu.Unlock()
		return nu, nil
	}
	if s.healDone != nil {
		ch := s.healDone
		s.mu.Unlock()
		<-ch
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed || s.current == failed {
			// 重建期间被关闭，或重建失败（实例未替换）。
			return nil, errUpstreamClosed
		}
		return s.current, nil
	}

	ch := make(chan struct{})
	s.healDone = ch
	s.mu.Unlock()

	// 锁外执行：重建只是按原参数构建对象，不拨号，可能较慢的只有 bootstrap。
	nu, rebuildErr := s.rebuild()

	s.mu.Lock()
	if rebuildErr != nil || s.closed {
		// 重建失败或期间被关闭：丢弃新实例并释放，不替换。
		s.mu.Unlock()
		if nu != nil {
			_ = nu.Close()
		}
		s.mu.Lock()
		s.healDone = nil
		close(ch)
		s.mu.Unlock()
		if rebuildErr != nil {
			return nil, rebuildErr
		}
		return nil, errUpstreamClosed
	}
	old := s.current
	s.current = nu
	s.healDone = nil
	close(ch)
	s.mu.Unlock()

	// 旧实例恰好关闭一次，不保留引用；同步关闭保证确定性。
	_ = old.Close()
	s.logger.Info("adg_forward: upstream rebuilt after 0-RTT rejection",
		zap.String("upstream", nu.Address()))
	return nu, nil
}

// load 返回当前实例；已关闭时返回错误，杜绝关闭后复活。
func (s *selfHealUpstream) load() (dnsproxy_upstream.Upstream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errUpstreamClosed
	}
	return s.current, nil
}

func (s *selfHealUpstream) Address() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current.Address()
}

// Close 关闭当前实例并置位 closed：进行中的重建完成后会自行丢弃并关闭新
// 实例，之后的 heal/Exchange 一律返回 errUpstreamClosed。
func (s *selfHealUpstream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ch := s.healDone
	cur := s.current
	s.mu.Unlock()

	err := cur.Close()
	if ch != nil {
		// 有重建在等待完成：等它收尾（丢弃/关闭新实例）再返回。
		<-ch
	}
	return err
}

// can0RTT 判断该上游是否可能产生 quic.Err0RTTRejected：DoQ（quic://）、
// HTTP/3（h3://，或开启 http3 的 https://）以及 sdns://（可能编码 DoQ）。
// 普通 DoH/DoT/明文上游不包装，行为不变。
func can0RTT(addr string, c UpstreamConfig) bool {
	u, err := url.Parse(addr)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "quic", "h3", "sdns":
		return true
	case "https":
		return c.HTTP3
	}
	return false
}

// buildSelfHealRebuild 返回用相同参数重建 upstream 的闭包。opts 仅在构建期
// 被 dnsproxy 读取，闭包共享是安全的。
func buildSelfHealRebuild(addr string, opts *dnsproxy_upstream.Options) func() (dnsproxy_upstream.Upstream, error) {
	return func() (dnsproxy_upstream.Upstream, error) {
		u, err := dnsproxy_upstream.AddressToUpstream(addr, opts)
		if err != nil {
			return nil, fmt.Errorf("rebuild upstream %s: %w", addr, err)
		}
		return u, nil
	}
}
