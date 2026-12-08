package query_context

import "testing"

func TestClientIDsKey(t *testing.T) {
	if got, want := ClientIDsKey([]string{"accel", "intl"}), "accel/intl"; got != want {
		t.Fatalf("ClientIDsKey = %q, want %q", got, want)
	}
	if a, b := ClientIDsKey([]string{"accel", "intl"}), ClientIDsKey([]string{"intl", "accel"}); a != b {
		t.Fatalf("key should be order-insensitive: %q != %q", a, b)
	}
	if a, b := ClientIDsKey([]string{"accel"}), ClientIDsKey([]string{"intl"}); a == b {
		t.Fatalf("different id sets must not collide: %q == %q", a, b)
	}
	if got := ClientIDsKey(nil); got != "" {
		t.Fatalf("empty ids key = %q, want empty", got)
	}
}
