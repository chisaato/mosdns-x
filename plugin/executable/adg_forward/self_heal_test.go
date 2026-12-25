package adg_forward

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"go.uber.org/zap/zaptest"

	dnsproxy_upstream "github.com/AdguardTeam/dnsproxy/upstream"
)

// ── 确定性注入测试：不依赖 dnsproxy 内部行为 ──────────────────────────

// fnUpstream 完全由测试函数控制行为的 stub。
type fnUpstream struct {
	addr     string
	exchange func(req *dns.Msg) (*dns.Msg, error)
	calls    atomic.Int64
	closes   atomic.Int64
}

func (u *fnUpstream) Exchange(req *dns.Msg) (*dns.Msg, error) {
	u.calls.Add(1)
	return u.exchange(req)
}
func (u *fnUpstream) Address() string { return u.addr }
func (u *fnUpstream) Close() error {
	u.closes.Add(1)
	return nil
}

func rejectErr() error {
	return fmt.Errorf("injected: %w", quic.Err0RTTRejected)
}

func okReply() *dns.Msg {
	r := new(dns.Msg)
	r.SetQuestion("example.com.", dns.TypeA)
	r.Response = true
	return r
}

// TestSelfHealRebuildRetryOnce：0-RTT 拒绝 → 重建一次 → 新实例重试成功；
// 旧实例恰好关闭一次；后续查询直接走新实例；Close 后不可再用。
func TestSelfHealRebuildRetryOnce(t *testing.T) {
	a := &fnUpstream{addr: "a", exchange: func(*dns.Msg) (*dns.Msg, error) { return nil, rejectErr() }}
	b := &fnUpstream{addr: "b", exchange: func(req *dns.Msg) (*dns.Msg, error) { r := okReply(); r.Id = req.Id; return r, nil }}

	var rebuilds atomic.Int64
	w := newSelfHealUpstream(a, func() (dnsproxy_upstream.Upstream, error) {
		rebuilds.Add(1)
		return b, nil
	}, zaptest.NewLogger(t))

	r, err := w.Exchange(testQuery())
	if err != nil {
		t.Fatalf("Exchange() error = %v, want nil (heal + retry must succeed)", err)
	}
	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %d, want NOERROR", r.Rcode)
	}
	if got := rebuilds.Load(); got != 1 {
		t.Fatalf("rebuilds = %d, want 1", got)
	}
	if got := a.closes.Load(); got != 1 {
		t.Fatalf("old upstream closes = %d, want exactly 1", got)
	}
	if got := b.calls.Load(); got != 1 {
		t.Fatalf("new upstream calls = %d, want 1 (the in-place retry)", got)
	}

	// 后续查询直接走新实例，不再触发重建。
	if _, err := w.Exchange(testQuery()); err != nil {
		t.Fatalf("second Exchange() error = %v", err)
	}
	if got := rebuilds.Load(); got != 1 {
		t.Fatalf("rebuilds after second query = %d, want 1", got)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got := b.closes.Load(); got != 1 {
		t.Fatalf("current upstream closes = %d, want 1", got)
	}
	if got := a.closes.Load(); got != 1 {
		t.Fatalf("old upstream closes after Close = %d, want 1 (no double close)", got)
	}
	if _, err := w.Exchange(testQuery()); !errors.Is(err, errUpstreamClosed) {
		t.Fatalf("Exchange after Close = %v, want errUpstreamClosed", err)
	}
	if got := b.calls.Load(); got != 2 {
		t.Fatalf("new upstream calls after Close = %d, want 2", got)
	}
}

// TestSelfHealConcurrentHealSingleRebuild：同一旧实例上的并发失败共用一次
// 重建（单飞同步），等待者复用新实例，无人因冷却窗口直接失败。
func TestSelfHealConcurrentHealSingleRebuild(t *testing.T) {
	a := &fnUpstream{addr: "a", exchange: func(*dns.Msg) (*dns.Msg, error) { return nil, rejectErr() }}
	b := &fnUpstream{addr: "b", exchange: func(req *dns.Msg) (*dns.Msg, error) { r := okReply(); r.Id = req.Id; return r, nil }}

	release := make(chan struct{})
	var rebuilds atomic.Int64
	w := newSelfHealUpstream(a, func() (dnsproxy_upstream.Upstream, error) {
		rebuilds.Add(1)
		<-release // 拉长重建窗口，让并发请求都撞上同一次重建
		return b, nil
	}, zaptest.NewLogger(t))

	const n = 8
	start := make(chan struct{})
	errCh := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := w.Exchange(testQuery()); err != nil {
				errCh <- err
			}
		}()
	}
	close(start)

	time.Sleep(50 * time.Millisecond) // 让并发请求先落在旧实例上
	close(release)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Exchange failed: %v", err)
	}

	if got := rebuilds.Load(); got != 1 {
		t.Fatalf("rebuilds = %d, want exactly 1 (singleflight)", got)
	}
	if got := b.calls.Load(); got != n {
		t.Fatalf("new upstream calls = %d, want %d", got, n)
	}
	if got := a.closes.Load(); got != 1 {
		t.Fatalf("old upstream closes = %d, want 1", got)
	}
}

// TestSelfHealCloseDuringHeal：重建进行中 Close，不得复活——新实例被丢弃并
// 关闭，旧实例恰好关闭一次，Exchange 返回原始错误，之后不可再用。
func TestSelfHealCloseDuringHeal(t *testing.T) {
	a := &fnUpstream{addr: "a", exchange: func(*dns.Msg) (*dns.Msg, error) { return nil, rejectErr() }}
	b := &fnUpstream{addr: "b", exchange: func(req *dns.Msg) (*dns.Msg, error) { r := okReply(); r.Id = req.Id; return r, nil }}

	healStarted := make(chan struct{})
	release := make(chan struct{})
	var rebuilds atomic.Int64
	w := newSelfHealUpstream(a, func() (dnsproxy_upstream.Upstream, error) {
		rebuilds.Add(1)
		close(healStarted)
		<-release
		return b, nil
	}, zaptest.NewLogger(t))

	exchErr := make(chan error, 1)
	go func() {
		_, err := w.Exchange(testQuery())
		exchErr <- err
	}()
	<-healStarted

	closeDone := make(chan error, 1)
	go func() { closeDone <- w.Close() }()
	time.Sleep(20 * time.Millisecond) // 确保 Close 已置位 closed 并进入等待
	close(release)

	if err := <-closeDone; err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := <-exchErr; !errors.Is(err, quic.Err0RTTRejected) {
		t.Fatalf("Exchange during close-heal = %v, want original injected rejection", err)
	}

	if got := rebuilds.Load(); got != 1 {
		t.Fatalf("rebuilds = %d, want 1", got)
	}
	if got := a.closes.Load(); got != 1 {
		t.Fatalf("old upstream closes = %d, want 1", got)
	}
	if got := b.closes.Load(); got != 1 {
		t.Fatalf("discarded new instance closes = %d, want 1 (must not leak)", got)
	}
	if got := b.calls.Load(); got != 0 {
		t.Fatalf("discarded new instance calls = %d, want 0 (must not be resurrected)", got)
	}
	if _, err := w.Exchange(testQuery()); !errors.Is(err, errUpstreamClosed) {
		t.Fatalf("Exchange after Close = %v, want errUpstreamClosed", err)
	}
}

// TestSelfHealOtherErrorsNoRebuild：非 0-RTT 拒绝错误不触发重建。
func TestSelfHealOtherErrorsNoRebuild(t *testing.T) {
	boom := errors.New("stub: plain transport error")
	a := &fnUpstream{addr: "a", exchange: func(*dns.Msg) (*dns.Msg, error) { return nil, boom }}
	var rebuilds atomic.Int64
	w := newSelfHealUpstream(a, func() (dnsproxy_upstream.Upstream, error) {
		rebuilds.Add(1)
		return nil, errors.New("must not be called")
	}, zaptest.NewLogger(t))

	if _, err := w.Exchange(testQuery()); !errors.Is(err, boom) {
		t.Fatalf("Exchange = %v, want original error", err)
	}
	if got := rebuilds.Load(); got != 0 {
		t.Fatalf("rebuilds = %d, want 0", got)
	}
}

// TestCan0RTT：仅 QUIC/HTTP3/sdns 上游参与自愈包装。
func TestCan0RTT(t *testing.T) {
	cases := []struct {
		addr  string
		http3 bool
		want  bool
	}{
		{"quic://223.5.5.5:853", false, true},
		{"h3://dns.example/dns-query", false, true},
		{"https://dns.example/dns-query", true, true},
		{"https://dns.example/dns-query", false, false},
		{"tls://dns.example:853", false, false},
		{"https://dns.example/dns-query/client-id", false, false},
		{"udp://8.8.8.8:53", false, false},
		{"sdns://AgcAAAAAAAAAAA", false, true},
	}
	for _, tc := range cases {
		if got := can0RTT(tc.addr, UpstreamConfig{HTTP3: tc.http3}); got != tc.want {
			t.Fatalf("can0RTT(%q, http3=%v) = %v, want %v", tc.addr, tc.http3, got, tc.want)
		}
	}
}

// ── 真实 loopback 测试：服务端重启 / 会话恢复 ─────────────────────────
//
// 行为对齐 pkg/server：ListenEarly + Allow0RTT + "doq" ALPN。每个实例用全新
// tls.Config（Go 为每个 Config 生成独立随机会话票据密钥），重启后旧票据必然
// 无法解密，与真实进程重启等价。

func newLoopbackCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "doq-test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"doq.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

type doqTestServer struct {
	t    *testing.T
	addr *net.UDPAddr

	mu    sync.Mutex
	ln    *quic.EarlyListener
	pc    net.PacketConn
	conns []*quic.Conn

	exchanges atomic.Int64
}

func newDoQTestServer(t *testing.T) *doqTestServer {
	t.Helper()
	s := &doqTestServer{t: t}
	s.start()
	return s
}

func (s *doqTestServer) start() {
	s.t.Helper()
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{newLoopbackCert(s.t)},
		NextProtos:   []string{"doq"},
	}
	qcfg := &quic.Config{Allow0RTT: true}

	var pc net.PacketConn
	var ln *quic.EarlyListener
	var err error
	bind := s.addr
	if bind == nil {
		bind = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	}
	for i := 0; i < 40; i++ {
		pc, err = net.ListenUDP("udp", bind)
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		ln, err = quic.ListenEarly(pc, tlsCfg, qcfg)
		if err != nil {
			pc.Close()
			time.Sleep(50 * time.Millisecond)
			continue
		}
		break
	}
	if err != nil {
		s.t.Fatalf("start DoQ test server: %v", err)
	}
	if s.addr == nil {
		s.addr = pc.LocalAddr().(*net.UDPAddr)
	}

	s.mu.Lock()
	s.ln = ln
	s.pc = pc
	s.conns = nil
	s.mu.Unlock()

	go s.serve(ln)
}

// restart 关闭旧监听与全部旧连接，并在同一端口上以全新 tls.Config 重启。
func (s *doqTestServer) restart() {
	s.mu.Lock()
	old, oldPC := s.ln, s.pc
	conns := append([]*quic.Conn(nil), s.conns...)
	s.mu.Unlock()

	old.Close()
	// quic-go 对外部传入的 PacketConn 不负责关闭，须显式关闭才能重绑端口。
	oldPC.Close()
	for _, c := range conns {
		c.CloseWithError(0, "")
	}

	s.start()
}

func (s *doqTestServer) Close() {
	s.mu.Lock()
	ln, pc := s.ln, s.pc
	conns := append([]*quic.Conn(nil), s.conns...)
	s.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	if pc != nil {
		pc.Close()
	}
	for _, c := range conns {
		c.CloseWithError(0, "")
	}
}

func (s *doqTestServer) serve(ln *quic.EarlyListener) {
	for {
		c, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		go s.serveConn(c)
	}
}

func (s *doqTestServer) serveConn(c *quic.Conn) {
	for {
		st, err := c.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func(st *quic.Stream) {
			defer st.Close()
			var l [2]byte
			if _, err := io.ReadFull(st, l[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint16(l[:])
			buf := make([]byte, n)
			if _, err := io.ReadFull(st, buf); err != nil {
				return
			}
			m := new(dns.Msg)
			if err := m.Unpack(buf); err != nil {
				return
			}
			r := new(dns.Msg)
			r.SetReply(m)
			r.Id = 0
			b, err := r.Pack()
			if err != nil {
				return
			}
			out := make([]byte, 2+len(b))
			binary.BigEndian.PutUint16(out[:2], uint16(len(b)))
			copy(out[2:], b)
			if _, err := st.Write(out); err == nil {
				s.exchanges.Add(1)
			}
		}(st)
	}
}

func newDoQUpstream(t *testing.T, addr string) dnsproxy_upstream.Upstream {
	t.Helper()
	u, err := dnsproxy_upstream.AddressToUpstream("quic://"+addr, &dnsproxy_upstream.Options{
		Timeout:            500 * time.Millisecond,
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("AddressToUpstream(%s): %v", addr, err)
	}
	t.Cleanup(func() { u.Close() })
	return u
}

func testQuery() *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	return q
}

// TestDoQRestartPersistentRepro 记录 dnsproxy v0.82.0 的缺陷现象：服务端重启
// 后客户端带旧票据走 0-RTT 被拒（Err0RTTRejected 只在真的尝试过 0-RTT 且被
// 拒绝时出现），且持续无法自愈。若未来依赖修复了自愈，本测试自动跳过而不是
// 失败（不硬要求依赖永远存在 bug）。
func TestDoQRestartPersistentRepro(t *testing.T) {
	srv := newDoQTestServer(t)
	defer srv.Close()

	u := newDoQUpstream(t, srv.addr.String())
	q := testQuery()

	if _, err := u.Exchange(q.Copy()); err != nil {
		t.Fatalf("E1 (fresh server) failed: %v", err)
	}
	time.Sleep(300 * time.Millisecond) // 等服务端 NST 落到客户端会话缓存

	srv.restart()

	_, err2 := u.Exchange(q.Copy())
	if err2 == nil {
		t.Skip("dnsproxy self-healed after restart; the 0-RTT rejection defect no longer reproduces")
	}
	t.Logf("E2 after restart: err=%v", err2)
	if !errors.Is(err2, quic.Err0RTTRejected) {
		t.Fatalf("E2 err = %v, want quic.Err0RTTRejected", err2)
	}
	for i := 3; i <= 5; i++ {
		_, err := u.Exchange(q.Copy())
		t.Logf("E%d: err=%v", i, err)
	}
}

// TestDoQRestartSelfHeal：修复回归契约——同样的重启场景下，selfHealUpstream
// 包装的 upstream 必须自愈并成功应答（不依赖 dnsproxy 缺陷是否仍存在）。
func TestDoQRestartSelfHeal(t *testing.T) {
	srv := newDoQTestServer(t)
	defer srv.Close()

	raw := newDoQUpstream(t, srv.addr.String())
	wrapped := newSelfHealUpstream(
		newDoQUpstream(t, srv.addr.String()),
		buildSelfHealRebuild("quic://"+srv.addr.String(), &dnsproxy_upstream.Options{
			Timeout:            500 * time.Millisecond,
			InsecureSkipVerify: true,
		}),
		zaptest.NewLogger(t),
	)
	t.Cleanup(func() { wrapped.Close() })

	q := testQuery()
	before := srv.exchanges.Load()

	if _, err := raw.Exchange(q.Copy()); err != nil {
		t.Fatalf("E1 (raw) failed: %v", err)
	}
	if _, err := wrapped.Exchange(q.Copy()); err != nil {
		t.Fatalf("E1 (wrapped) failed: %v", err)
	}
	time.Sleep(300 * time.Millisecond)

	srv.restart()

	// 观察项（不作为通过条件）：raw 直连 upstream 的表现取决于依赖版本。
	if _, err := raw.Exchange(q.Copy()); err != nil {
		t.Logf("raw E2 failed (observation): %v", err)
	} else {
		t.Logf("raw E2 succeeded (dependency may have self-heal now)")
	}

	// 修复契约：包装后的 upstream 必须自愈成功。
	r2, err2 := wrapped.Exchange(q.Copy())
	if err2 != nil {
		t.Fatalf("wrapped E2 err = %v, want nil (self-heal must rebuild and retry)", err2)
	}
	if r2.Rcode != dns.RcodeSuccess {
		t.Fatalf("wrapped E2 rcode = %d, want NOERROR", r2.Rcode)
	}
	if got := srv.exchanges.Load() - before; got < 3 {
		t.Fatalf("server served %d exchanges, want >= 3 (E1raw, E1wrapped, E2wrapped)", got)
	}
}
