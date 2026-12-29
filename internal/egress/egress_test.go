package egress

import (
	"net/url"
	"testing"
	"time"
)

func mustPool(t *testing.T, raw ...string) *Pool {
	t.Helper()
	p, errs := New(raw)
	if len(errs) != 0 {
		t.Fatalf("unexpected parse errors: %v", errs)
	}
	if p == nil {
		t.Fatal("nil pool")
	}
	return p
}

func hosts(urls []*url.URL) []string {
	out := make([]string, len(urls))
	for i, u := range urls {
		out[i] = u.Host
	}
	return out
}

func TestRoundRobinRotation(t *testing.T) {
	p := mustPool(t, "http://a:8080", "http://b:8080", "http://c:8080")
	want := [][]string{
		{"a:8080", "b:8080", "c:8080"},
		{"b:8080", "c:8080", "a:8080"},
		{"c:8080", "a:8080", "b:8080"},
		{"a:8080", "b:8080", "c:8080"},
	}
	for i, w := range want {
		got := hosts(p.Candidates())
		if len(got) != len(w) {
			t.Fatalf("call %d: got %v want %v", i, got, w)
		}
		for j := range w {
			if got[j] != w[j] {
				t.Fatalf("call %d: got %v want %v", i, got, w)
			}
		}
	}
}

func TestReportFailureParksProxy(t *testing.T) {
	p := mustPool(t, "http://a:8080", "http://b:8080")
	bad, _ := url.Parse("http://a:8080")
	p.ReportFailure(bad)
	if !p.IsParked(bad) {
		t.Fatal("a should be parked")
	}
	// Only b is offered while a is parked.
	for _, u := range p.Candidates() {
		if u.Host == "a:8080" {
			t.Fatal("parked proxy offered as candidate")
		}
	}
	// Park the other one too: all parked falls back to the full rotation.
	b, _ := url.Parse("http://b:8080")
	p.ReportFailure(b)
	if got := p.Candidates(); len(got) != 2 {
		t.Fatalf("all-parked fallback: got %d candidates want 2", len(got))
	}
}

func TestParkExpires(t *testing.T) {
	p := mustPool(t, "http://a:8080", "http://b:8080")
	p.cooldown = 20 * time.Millisecond
	a, _ := url.Parse("http://a:8080")
	p.ReportFailure(a)
	time.Sleep(30 * time.Millisecond)
	if p.IsParked(a) {
		t.Fatal("park should have expired")
	}
	if got := p.Candidates(); len(got) != 2 {
		t.Fatalf("after expiry: got %d candidates want 2", len(got))
	}
}

func TestNewSkipsInvalidAndDuplicates(t *testing.T) {
	p, errs := New([]string{"http://a:8080", "not a url", "ftp://x:21", "", "http://a:8080", "http://user:pass@b:3128"})
	if p == nil || p.Len() != 2 {
		t.Fatalf("pool = %v (len %d), want 2 valid unique proxies", p, p.Len())
	}
	if len(errs) != 2 {
		t.Fatalf("errors = %v, want 2", errs)
	}
}

func TestNilPool(t *testing.T) {
	var p *Pool
	if p.Len() != 0 || p.Candidates() != nil {
		t.Fatal("nil pool must be inert")
	}
	p.ReportFailure(nil) // must not panic
	if _, errs := New(nil); len(errs) != 0 {
		t.Fatalf("empty input errors: %v", errs)
	}
	if p2, _ := New([]string{"bogus"}); p2 != nil {
		t.Fatal("all-invalid input must yield nil pool")
	}
}
