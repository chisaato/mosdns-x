/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package adg_forward

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"

	dnsproxy_upstream "github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/pmkol/mosdns-x/coremain"
)

// stubUpstream 是可控时延/结果的 fake upstream，用于 load_balance 行为测试。
type stubUpstream struct {
	addr  string
	delay time.Duration
	resp  *dns.Msg
	err   error

	callsMu sync.Mutex
	calls   int
}

func (u *stubUpstream) Exchange(req *dns.Msg) (*dns.Msg, error) {
	u.callsMu.Lock()
	u.calls++
	u.callsMu.Unlock()

	if u.delay > 0 {
		time.Sleep(u.delay)
	}
	if u.err != nil {
		return nil, u.err
	}
	r := u.resp.Copy()
	r.Id = req.Id
	return r, nil
}

func (u *stubUpstream) numCalls() int {
	u.callsMu.Lock()
	defer u.callsMu.Unlock()
	return u.calls
}

func (u *stubUpstream) Address() string { return u.addr }
func (u *stubUpstream) Close() error    { return nil }

func newLBTestForward(timeout time.Duration) *adgForward {
	return &adgForward{
		BP:      coremain.NewBP("test", PluginType, zap.NewNop(), nil),
		args:    &Args{},
		mode:    ModeLoadBalance,
		timeout: timeout,
		// 初始化时 rttStatsMap 为 nil 会被 newAdgForward 填充；这里手动补上。
		rttStatsMap: make(map[string]*rttStats),
	}
}

func (f *adgForward) weightOf(addr string) float64 {
	f.rttLock.Lock()
	defer f.rttLock.Unlock()
	if s := f.rttStatsMap[addr]; s != nil {
		return s.weight()
	}
	return 1
}

func replyMsg() *dns.Msg {
	r := new(dns.Msg)
	r.SetQuestion("example.com.", dns.TypeA)
	r.Response = true
	r.Rcode = dns.RcodeSuccess
	r.Answer = append(r.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.IP{1, 2, 3, 4},
	})
	return r
}

func nodataMsg() *dns.Msg {
	r := new(dns.Msg)
	r.SetQuestion("example.com.", dns.TypeA)
	r.Response = true
	r.Rcode = dns.RcodeSuccess
	// 0 answers：NODATA
	return r
}

// TestLoadBalanceRetryOnTransportErrorNotRewarded：
// 选中 upstream 传输失败时，在预算内必须改试另一个 upstream，而不是快失败；
// 失败必须以罚样本记账，不能让"失败得越快权重越高"。
//
// 修前行为（两条断言都命中失败）：
//   - execLoadBalance 直接把 failer 的错误抛出（约 100% 首选 failer）；
//   - failer 1ms 的失败被当作好 RTT 记账，weight(failer) ≥ weight(healthy)。
func TestLoadBalanceRetryOnTransportErrorNotRewarded(t *testing.T) {
	f := newLBTestForward(5 * time.Second)
	// 预置 healthy 的统计：平均 RTT 1s → weight 1e-6，确保 failer（无统计，
	// weight=1）几乎必然先被选中，使断言接近确定论。
	f.rttStatsMap["healthy"] = &rttStats{rttSum: 1_000_000, reqNum: 1}

	boom := errors.New("stub: transport error")
	failer := &stubUpstream{addr: "failer", delay: time.Millisecond, err: boom}
	healthy := &stubUpstream{addr: "healthy", delay: 10 * time.Millisecond, resp: replyMsg()}
	ups := []dnsproxy_upstream.Upstream{failer, healthy}
	q := testQuery()

	const iters = 20
	want := replyMsg()
	for i := 0; i < iters; i++ {
		r, err := f.execLoadBalance(context.Background(), q, ups)
		if err != nil {
			t.Fatalf("iter %d: execLoadBalance returned error %v (fast failure must be retried on another upstream)", i, err)
		}
		if r.Rcode != want.Rcode || len(r.Answer) != 1 {
			t.Fatalf("iter %d: unexpected response %v", i, r)
		}
	}

	if healthy.numCalls() != iters {
		t.Fatalf("healthy.numCalls() = %d, want %d (every query must be served by the healthy upstream)", healthy.numCalls(), iters)
	}
	if failer.numCalls() < 1 {
		t.Fatalf("failer.numCalls() = 0, want >= 1")
	}

	wf, wh := f.weightOf("failer"), f.weightOf("healthy")
	if wf >= wh {
		t.Fatalf("fast-failure reward: weight(failer)=%v >= weight(healthy)=%v; failures must be penalized", wf, wh)
	}
}

// TestLoadBalanceNodataIsSuccess：NODATA（NOERROR + 0 answer）是正常应答，
// 不是传输失败，不得触发换 upstream 重试，也不得被记罚样本。
func TestLoadBalanceNodataIsSuccess(t *testing.T) {
	f := newLBTestForward(5 * time.Second)
	// 两个上游都返回空答案，不对随机首选做假设。
	nodata := &stubUpstream{addr: "nodata", delay: 2 * time.Millisecond, resp: nodataMsg()}
	other := &stubUpstream{addr: "other", delay: 2 * time.Millisecond, resp: nodataMsg()}
	ups := []dnsproxy_upstream.Upstream{nodata, other}
	q := testQuery()

	for i := 0; i < 20; i++ {
		r, err := f.execLoadBalance(context.Background(), q, ups)
		if err != nil {
			t.Fatalf("iter %d: unexpected error %v", i, err)
		}
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
			t.Fatalf("iter %d: expected NODATA, got %v", i, r)
		}
		if calls := nodata.numCalls() + other.numCalls(); calls != i+1 {
			t.Fatalf("after %d queries got %d calls; NODATA must not trigger fallback", i+1, calls)
		}
	}
	for _, u := range []*stubUpstream{nodata, other} {
		if u.numCalls() > 0 && f.weightOf(u.addr) <= 1.0/100_000 {
			t.Fatalf("%s: NODATA sample was recorded as a penalty", u.addr)
		}
	}
}

// TestLoadBalanceBoundedTotalTime：所有上游都以慢速失败时，重试必须在时间
// 预算内截断。timeout=1s、每次失败 600ms：第一次尝试必然执行，第二次尝试
// 在剩余预算 < minRetryWindow(300ms) 前仍允许（600ms 剩余），第三次不再
// 尝试 —— 期望恰好 2 次尝试、总耗时约 1.2s，而不是 3×600ms 无界叠加。
//
// 修前：单次尝试即返回，calls=1，calls>=2 断言失败。
func TestLoadBalanceBoundedTotalTime(t *testing.T) {
	f := newLBTestForward(1 * time.Second)

	boom := errors.New("stub: transport error")
	var ups []dnsproxy_upstream.Upstream
	for _, name := range []string{"f1", "f2", "f3"} {
		ups = append(ups, &stubUpstream{addr: name, delay: 600 * time.Millisecond, err: boom})
	}
	q := testQuery()

	start := time.Now()
	_, err := f.execLoadBalance(context.Background(), q, ups)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected error when all upstreams fail")
	}

	totalCalls := 0
	for _, u := range ups {
		totalCalls += u.(*stubUpstream).numCalls()
	}
	if totalCalls < 2 {
		t.Fatalf("totalCalls = %d, want >= 2 (must retry on another upstream within budget)", totalCalls)
	}
	if totalCalls > 2 {
		t.Fatalf("totalCalls = %d, want <= 2 (budget must cut off retries)", totalCalls)
	}
	if elapsed < 1100*time.Millisecond || elapsed > 1900*time.Millisecond {
		t.Fatalf("elapsed = %v, want ~1.2s (bounded by the timeout budget)", elapsed)
	}
}

// TestLoadBalanceContextCancelStopsRetry：ctx 已取消后不再发起下一次重试
// （取消只在两次尝试之间检查，单次 Exchange 不可取消）。
func TestLoadBalanceContextCancelStopsRetry(t *testing.T) {
	f := newLBTestForward(5 * time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	boom := errors.New("stub: transport error")
	f1 := &stubUpstream{addr: "f1", delay: 5 * time.Millisecond, err: boom}
	f2 := &stubUpstream{addr: "f2", delay: 5 * time.Millisecond, err: boom}
	ups := []dnsproxy_upstream.Upstream{f1, f2}
	q := testQuery()

	if _, err := f.execLoadBalance(ctx, q, ups); err == nil {
		t.Fatal("expected error when ctx is canceled and upstreams fail")
	}
	total := f1.numCalls() + f2.numCalls()
	if total != 1 {
		t.Fatalf("totalCalls = %d, want 1 (canceled ctx must stop retries)", total)
	}
}

// TestLoadBalanceConcurrentQueries：并发安全。并发查询共享 rttStatsMap 与
// 失败重试路径，必须在 -race 下无数据竞争且全部成功。
func TestLoadBalanceConcurrentQueries(t *testing.T) {
	f := newLBTestForward(5 * time.Second)

	boom := errors.New("stub: transport error")
	failer := &stubUpstream{addr: "failer", delay: time.Millisecond, err: boom}
	healthy := &stubUpstream{addr: "healthy", delay: 5 * time.Millisecond, resp: replyMsg()}
	ups := []dnsproxy_upstream.Upstream{failer, healthy}
	q := testQuery()

	const workers = 8
	const iters = 20
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if _, err := f.execLoadBalance(context.Background(), q, ups); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent execLoadBalance failed: %v", err)
	}
	if healthy.numCalls() != workers*iters {
		t.Fatalf("healthy.numCalls() = %d, want %d", healthy.numCalls(), workers*iters)
	}
}
