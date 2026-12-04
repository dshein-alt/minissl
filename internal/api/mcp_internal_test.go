package api

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"minissl/internal/ca"
)

// The bucket is a fixed amount of work per second, and the clock is an argument
// so that the refill is a fact a test names rather than a delay it waits for.
func TestMCPBucketRefill(t *testing.T) {
	t0 := time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
	b := newMCPBucket(t0)

	for i := 0; i < mcpBurst; i++ {
		if !b.allow(t0) {
			t.Fatalf("call %d of a full bucket was refused", i+1)
		}
	}
	if b.allow(t0) {
		t.Fatal("the burst is larger than it is documented to be")
	}

	// A tenth of a second at ten tokens a second is one token.
	if !b.allow(t0.Add(100 * time.Millisecond)) {
		t.Error("a tenth of a second refilled nothing")
	}
	if b.allow(t0.Add(100 * time.Millisecond)) {
		t.Error("the same instant refilled twice")
	}
	if !b.allow(t0.Add(11 * time.Second)) {
		t.Error("ten seconds of refill bought nothing")
	}

	// A long idle period refills the burst and no more.
	before := b.available()
	b.allow(t0.Add(time.Hour))
	if got := b.available(); got > mcpBurst {
		t.Errorf("after an hour the bucket holds %v tokens, at most %d", got, mcpBurst)
	}
	if before < 0 {
		t.Fatal("the bucket went negative")
	}
}

// Concurrent spenders must not conjure tokens out of a race.
func TestMCPBucketConcurrency(t *testing.T) {
	t0 := time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
	b := newMCPBucket(t0)

	var wg sync.WaitGroup
	var mu sync.Mutex
	yes := 0
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if b.allow(t0) {
				mu.Lock()
				yes++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if yes != mcpBurst {
		t.Errorf("%d calls were granted at one instant, want the burst of %d", yes, mcpBurst)
	}
}

// A call that arrives with no tokens left is refused before the CA is touched:
// the limit is the front door, not a report of work already done.
func TestMCPRateLimitRefusesTheCall(t *testing.T) {
	c, err := ca.Init(t.TempDir(), ca.InitOptions{PublicURL: "http://localhost:19080", Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	s := New(c, Options{Token: "tok", Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	frozen := time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
	s.mcpNow = func() time.Time { return frozen }
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	call := func(id string) *http.Response {
		req, err := http.NewRequest("POST", ts.URL+"/v1/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":"1","method":"tools/call",`+
				`"params":{"_meta":{"`+metaVersion+`":"`+mcpRevModern+`","`+metaCapabilities+`":{}},`+
				`"name":"cert_issue","arguments":{"sans":["dns:`+id+`"],"id":"`+id+`"}}}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer tok")
		req.Header.Set("MCP-Protocol-Version", mcpRevModern)
		req.Header.Set("Mcp-Method", "tools/call")
		req.Header.Set("Mcp-Name", "cert_issue")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}

	// Every call asks for its own id, so a granted call cannot be mistaken for a
	// refused one, and a refused one can be proved to have left nothing behind.
	granted := 0
	for i := 0; i < 40; i++ {
		id := fmt.Sprintf("grant-%d.local", i)
		if resp := call(id); resp.StatusCode == http.StatusOK {
			granted++
			if _, err := c.Get(id); err != nil {
				t.Errorf("a granted call issued nothing: %v", err)
			}
		} else if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("a call was answered with %d, not 200 or 429", resp.StatusCode)
		}
	}
	if granted != mcpBurst {
		t.Errorf("%d calls were granted, want the burst of %d", granted, mcpBurst)
	}
	resp := call("refused.local")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("an over-limit call = %d, want 429", resp.StatusCode)
	}
	if got := resp.Header.Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After = %q, want 1", got)
	}
	if _, err := c.Get("refused.local"); err == nil {
		t.Error("a refused call issued a certificate")
	}

	// Discovery and the tool list are outside the bucket: a client that has run
	// out of calls still has to be able to find out what it may call.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":"1","method":"tools/list","params":{"_meta":{"` + metaVersion +
			`":"` + mcpRevModern + `","` + metaCapabilities + `":{}}}}`,
		`{"jsonrpc":"2.0","id":"1","method":"server/discover","params":{"_meta":{"` + metaVersion +
			`":"` + mcpRevModern + `","` + metaCapabilities + `":{}}}}`,
	} {
		req, _ := http.NewRequest("POST", ts.URL+"/v1/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer tok")
		req.Header.Set("MCP-Protocol-Version", mcpRevModern)
		req.Header.Set("Mcp-Method", body[strings.Index(body, `"method":"`)+10:strings.Index(body, `","params"`)])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s with an empty bucket = %d, want 200", req.Header.Get("Mcp-Method"), resp.StatusCode)
		}
	}
}

// The origin normaliser, on its own: the shapes an Origin header arrives in, and
// the handful of them that are this server's.
func TestMCPOriginNormalisation(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"http://localhost:19080", "http://localhost:19080", true},
		{"HTTP://LocalHost:19080", "http://localhost:19080", true},
		{"http://localhost:80", "http://localhost", true},
		{"https://localhost:443", "https://localhost", true},
		{"https://ca.example", "https://ca.example", true},
		{"http://127.0.0.1:19080", "http://127.0.0.1:19080", true},
		{"http://[::1]:19080", "http://[::1]:19080", true},
		{"http://[0:0:0:0:0:0:0:1]:19080", "http://[::1]:19080", true},
		// An IPv6 literal is bracketed when there is no port to separate it
		// from and bare when the port was split off, and the brackets are not
		// part of the host: an origin that spells it twice names no server.
		{"https://[::1]", "https://[::1]", true},
		{"https://[::1]:443", "https://[::1]", true},
		{"https://[0:0:0:0:0:0:0:1]", "https://[::1]", true},
		{"http://[::1]", "http://[::1]", true},
		{"http://[::1]:80", "http://[::1]", true},
		{"https://[::1]:8443", "https://[::1]:8443", true},
		{"https://[::1]:0443", "https://[::1]", true},
		{"http://127.0.0.1:19080/", "", false},
		{"http://127.0.0.1:19080/v1", "", false},
		{"http://127.0.0.1:19080?x=1", "", false},
		{"http://127.0.0.1:19080#f", "", false},
		{"http://tok@127.0.0.1:19080", "", false},
		{"http://127.0.0.1:19080, http://evil", "", false},
		{"null", "", false},
		{"", "", false},
		{"ftp://localhost", "", false},
		{"//localhost", "", false},
		{"http://[::1%25eth0]:19080", "", false},
		{"http://localhost:", "", false},
		{"http://localhost:0", "", false},
		{"http://localhost:65536", "", false},
		{"http://localhost:abc", "", false},
	}
	for _, tc := range cases {
		got, ok := mcpOrigin(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("mcpOrigin(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// The configured public URL is read for its origin and nothing else: it may name
// the path the server is mounted behind, which is exactly what a value a client
// sent is not allowed to do.
func TestMCPPublicOrigin(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"https://ca.example/pki", "https://ca.example", true},
		{"https://ca.example:19443/pki/", "https://ca.example:19443", true},
		{"https://ca.example", "https://ca.example", true},
		{"https://ca.example:443", "https://ca.example", true},
		{"http://[::1]:19080/crl", "http://[::1]:19080", true},
		{"http://[::1]", "http://[::1]", true},
		{"https://ca.example/pki?x=1#f", "https://ca.example", true},
		{"https://ca.example/pki", "https://ca.example", true},
		// A value that is not a URL has no origin to contribute.
		{"ca.example", "", false},
		{"ftp://ca.example/pki", "", false},
		{"https://tok@ca.example/pki", "", false},
		{"", "", false},
		{"https://", "", false},
		{"https://ca.example:0", "", false},
		{"https://ca.example:abc", "", false},
	}
	for _, tc := range cases {
		got, ok := mcpPublicOrigin(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("mcpPublicOrigin(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}

	// The two readers agree on the origin and disagree only on a path: a header
	// that carries one is refused, the operator's URL with the same path is not.
	for _, raw := range []string{"https://ca.example", "https://ca.example:19443", "http://[::1]:19080"} {
		strict, ok1 := mcpOrigin(raw)
		lenient, ok2 := mcpPublicOrigin(raw)
		if !ok1 || !ok2 || strict != lenient {
			t.Errorf("%q: header form %q/%v, URL form %q/%v; want the same origin", raw, strict, ok1, lenient, ok2)
		}
	}
}

// A field written over several field lines means one value, comma-joined: reading
// the first line only is reading half of what the client sent.
func TestMCPHeaderFieldLines(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/mcp", nil)
	r.Header.Add("Accept", "text/event-stream")
	r.Header.Add("Accept", "application/json")
	if got := mcpHeader(r, "Accept"); got != "text/event-stream,application/json" {
		t.Errorf("mcpHeader = %q, want both lines", got)
	}
	if !mcpAcceptAllowsJSON(mcpHeader(r, "Accept")) {
		t.Errorf("an Accept split over two lines, the second JSON, is not accepted: %q", mcpHeader(r, "Accept"))
	}
	// One line is read as before.
	one := httptest.NewRequest("POST", "/v1/mcp", nil)
	one.Header.Set("Accept", "application/json, text/event-stream")
	if got := mcpHeader(one, "Accept"); got != "application/json, text/event-stream" {
		t.Errorf("mcpHeader of one line = %q", got)
	}
	// Absent is empty, not the empty string of a zero value map read.
	none := httptest.NewRequest("POST", "/v1/mcp", nil)
	if got := mcpHeader(none, "Accept"); got != "" {
		t.Errorf("mcpHeader of an absent field = %q, want empty", got)
	}
}

// The advice a refused call carries is the interface an agent acts on, so it is
// worth a check of its own: no answer about a revoked certificate may tell the
// caller to take it off the CRL, because renewal reuses the key that is already
// deployed.
func TestMCPAdviceForARevokedCertificate(t *testing.T) {
	if strings.Contains(mcpFixedMessages["already_revoked"], "cert_unrevoke") {
		t.Errorf("the generic answer for a revoked certificate advises un-revoking: %q",
			mcpFixedMessages["already_revoked"])
	}
	for tool, byCode := range mcpToolMessages {
		for code, message := range byCode {
			if message == "" {
				t.Errorf("%s/%s: an empty message", tool, code)
			}
			if code == "already_revoked" && strings.Contains(message, "cert_unrevoke") {
				t.Errorf("%s: the answer for a revoked certificate advises un-revoking: %q", tool, message)
			}
			if len(message) > 400 {
				t.Errorf("%s/%s: the message is long: %q", tool, code, message)
			}
		}
	}
	// A renewal of a revoked certificate points at the way out that exists: a
	// replacement, under a new id, with the fresh key cert_issue generates.
	renew := mcpToolMessages["cert_renew"]["already_revoked"]
	for _, want := range []string{"cert_issue", "key"} {
		if !strings.Contains(renew, want) {
			t.Errorf("the renewal advice does not name %q: %q", want, renew)
		}
	}
	// Every code the CA can answer with has an answer, so a tool cannot fall back
	// to a message that is not about it.
	for _, code := range []string{"not_found", "already_exists", "already_revoked", "reserved_id",
		"ca_not_initialized", "ca_expired", "forbidden", "invalid_request"} {
		if _, ok := mcpFixedMessages[code]; !ok {
			t.Errorf("no fixed message for %q", code)
		}
	}
}

// The Accept reader, on its own: the most specific range decides, and q=0 on it
// excludes the type.
func TestMCPAccept(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"", true},
		{"application/json", true},
		{"application/json, text/event-stream", true},
		{"text/event-stream, application/json", true},
		{"*/*", true},
		{"application/*", true},
		{"text/event-stream", false},
		{"text/html", false},
		{"application/json;q=0", false},
		{"application/json;q=0, */*", false},
		{"*/*, application/json;q=0", false},
		{"text/event-stream;q=0, application/json;q=1", true},
		{"application/json;charset=utf-8", true},
	}
	for _, tc := range cases {
		if got := mcpAcceptAllowsJSON(tc.in); got != tc.want {
			t.Errorf("Accept %q: %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestMCPContentType(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"application/json", true},
		{"APPLICATION/JSON", true},
		{"application/json; charset=utf-8", true},
		{"application/json;charset=UTF-8", true},
		{`application/json; charset="utf-8"`, true},
		{"application/json; charset=latin-1", false},
		{"text/plain", false},
		{"application/jsonx", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := mcpIsJSON(tc.in); got != tc.want {
			t.Errorf("Content-Type %q: %v, want %v", tc.in, got, tc.want)
		}
	}
}

// The mirrored name header arrives plain, or as the sentinel a client uses for a
// name that is not printable ASCII.
func TestMCPSentinel(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"ca_status", "ca_status", true},
		{"=?base64?Y2Ffc3RhdHVz?=", "ca_status", true},
		{"=?base64?Y2E=?=", "ca", true},
		{"=?base64?Y2FjYQ==?=", "caca", true},
		{"=?base64?###?=", "", false},
		{"=?base64??=", "", true},
		{"plain value", "plain value", true},
		{"tab\tinside", "", false},
	} {
		got, ok := mcpDecodeSentinel(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("mcpDecodeSentinel(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// The id reader, on its own: a string or a decimal integer, and nothing else.
func TestMCPIDLiteral(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{`"a"`, true},
		{`""`, true},
		{"1", true},
		{"-1", true},
		{"0", true},
		{"9007199254740993", true},
		{"null", false},
		{"1.0", false},
		{"1e3", false},
		{"true", false},
		{"[]", false},
		{"{}", false},
		{"", false},
		{`"unterminated`, false},
	} {
		if got := mcpValidID([]byte(tc.in)); got != tc.want {
			t.Errorf("mcpValidID(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
