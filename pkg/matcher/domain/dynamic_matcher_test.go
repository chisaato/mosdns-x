package domain

import (
	"bytes"
	"testing"
)

// 空 DynamicMatcher（尚未 Update 过）必须安全：adg_filter 现在先注入空 matcher，
// 冷启动时列表还没下载完也会走到 Match/Len。
func TestDynamicMatcherEmptyIsSafe(t *testing.T) {
	dm := NewDynamicMatcher[struct{}](func(b []byte) (Matcher[struct{}], error) {
		m := NewDomainMixMatcher()
		if err := LoadFromTextReader[struct{}](m, bytes.NewReader(b), nil); err != nil {
			return nil, err
		}
		return m, nil
	})

	if _, ok := dm.Match("example.com"); ok {
		t.Fatal("empty dynamic matcher must not match")
	}
	if n := dm.Len(); n != 0 {
		t.Fatalf("empty dynamic matcher Len() = %d, want 0", n)
	}
}
