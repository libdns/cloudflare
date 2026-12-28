package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"testing"

	"github.com/libdns/libdns"
)

// fakeClient returns a fixed response body for every request, so getDNSRecords'
// TXT matching can be exercised deterministically without network or creds.
type fakeClient struct{ body string }

func (f fakeClient) Do(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: 200,
		Body:       io.NopCloser(bytes.NewBufferString(f.body)),
		Header:     make(http.Header),
	}, nil
}

func TestGetDNSRecordsTXTMatching(t *testing.T) {
	// Two TXT records at the same name with distinct decoded values.
	const body = `{"success":true,"result":[` +
		`{"id":"a","type":"TXT","name":"foo.example.com","content":"\"hello\""},` +
		`{"id":"b","type":"TXT","name":"foo.example.com","content":"\"world\""}` +
		`]}`
	p := &Provider{APIToken: "test", HTTPClient: fakeClient{body: body}}
	zone := cfZone{ID: "zone123", Name: "example.com"}
	ctx := context.Background()

	cases := []struct {
		name    string
		text    string
		wantIDs []string
	}{
		{"specific-match", "hello", []string{"a"}},
		{"other-specific-match", "world", []string{"b"}},
		{"empty-matches-all", "", []string{"a", "b"}}, // libdns empty-value contract
		{"no-match", "nope", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := p.getDNSRecords(ctx, zone, libdns.TXT{Name: "foo", Text: c.text}, true)
			if err != nil {
				t.Fatalf("getDNSRecords: %v", err)
			}
			var ids []string
			for _, r := range got {
				ids = append(ids, r.ID)
			}
			if !equalStrings(ids, c.wantIDs) {
				t.Fatalf("text=%q: want IDs %v, got %v", c.text, c.wantIDs, ids)
			}
		})
	}
}

func TestGetDNSRecordsTXTMatchingMalformed(t *testing.T) {
	// A candidate whose stored content cannot be decoded (here, an unterminated
	// quoted string) must surface an error rather than be silently skipped.
	const body = `{"success":true,"result":[` +
		`{"id":"x","type":"TXT","name":"foo.example.com","content":"\"abc"}` +
		`]}`
	p := &Provider{APIToken: "test", HTTPClient: fakeClient{body: body}}
	zone := cfZone{ID: "zone123", Name: "example.com"}
	ctx := context.Background()

	// Non-empty value forces a decode, which must fail loudly.
	if _, err := p.getDNSRecords(ctx, zone, libdns.TXT{Name: "foo", Text: "abc"}, true); err == nil {
		t.Fatal("expected error for malformed TXT content, got nil")
	}

	// Empty value ("match any") never decodes, so it still matches the
	// undecodable record without error.
	got, err := p.getDNSRecords(ctx, zone, libdns.TXT{Name: "foo"}, true)
	if err != nil {
		t.Fatalf("empty-value match should not decode: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("empty-value match: want 1, got %d", len(got))
	}
}

// Like Cloudflare, fakeZone reports names without a trailing dot, and a name
// filter with one matches nothing.
type fakeZone struct{ records []cfDNSRecord }

func (z *fakeZone) Do(req *http.Request) (*http.Response, error) {
	var sent cfDNSRecord
	if req.Body != nil {
		if err := json.NewDecoder(req.Body).Decode(&sent); err != nil {
			return nil, err
		}
	}

	var result any
	switch {
	case strings.HasSuffix(req.URL.Path, "/zones"):
		result = []cfZone{{ID: "zone123", Name: "example.com"}}
	case req.Method == http.MethodGet:
		var matches []cfDNSRecord
		for _, rec := range z.records {
			if rec.Name == req.URL.Query().Get("name") {
				matches = append(matches, rec)
			}
		}
		result = matches
	case req.Method == http.MethodPost:
		sent.ID = "created"
		z.records = append(z.records, sent)
		result = sent
	default:
		for i, rec := range z.records {
			if rec.ID != path.Base(req.URL.Path) {
				continue
			}
			if req.Method == http.MethodDelete {
				z.records = append(z.records[:i], z.records[i+1:]...)
				result = map[string]string{"id": rec.ID}
			} else {
				rec.Content = sent.Content
				z.records[i] = rec
				result = rec
			}
			break
		}
	}

	body, err := json.Marshal(map[string]any{"success": true, "result": result})
	if err != nil {
		return nil, err
	}
	return fakeClient{body: string(body)}.Do(req)
}

func TestExistingRecordFoundByName(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		recordName string
		storedName string
	}{
		{"subdomain", "foo", "foo.example.com"},
		{"apex-at", "@", "example.com"},
		{"apex-empty", "", "example.com"},
		{"subdomain-fqdn", "foo.example.com.", "foo.example.com"},
		{"apex-fqdn", "example.com.", "example.com"},
	}
	for _, c := range cases {
		newZone := func() *fakeZone {
			return &fakeZone{records: []cfDNSRecord{
				{ID: "existing", Type: "A", Name: c.storedName, Content: "192.0.2.1"},
			}}
		}

		t.Run("SetRecords/"+c.name, func(t *testing.T) {
			zone := newZone()
			p := &Provider{APIToken: "test", HTTPClient: zone}
			rec := libdns.Address{Name: c.recordName, IP: netip.MustParseAddr("192.0.2.2")}
			if _, err := p.SetRecords(ctx, "example.com.", []libdns.Record{rec}); err != nil {
				t.Fatalf("SetRecords: %v", err)
			}
			if len(zone.records) != 1 {
				t.Fatalf("want the existing record updated in place, zone now has %d records", len(zone.records))
			}
			if got := zone.records[0]; got.ID != "existing" || got.Content != "192.0.2.2" {
				t.Fatalf("want record existing with content 192.0.2.2, got %s with %s", got.ID, got.Content)
			}
		})

		t.Run("DeleteRecords/"+c.name, func(t *testing.T) {
			zone := newZone()
			p := &Provider{APIToken: "test", HTTPClient: zone}
			rec := libdns.Address{Name: c.recordName, IP: netip.MustParseAddr("192.0.2.1")}
			deleted, err := p.DeleteRecords(ctx, "example.com.", []libdns.Record{rec})
			if err != nil {
				t.Fatalf("DeleteRecords: %v", err)
			}
			if len(deleted) != 1 || len(zone.records) != 0 {
				t.Fatalf("want 1 deleted and 0 left, got %d deleted and %d left", len(deleted), len(zone.records))
			}
		})
	}
}

func equalStrings(a, b []string) bool {
	// FIXME: replace with slices.Equal in go >= 1.21.
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
