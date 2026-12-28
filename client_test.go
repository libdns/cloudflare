package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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

// fakeIDNZone is an in-memory zone. Like Cloudflare, it reports the zone name in
// Unicode, but stores record names and matches the name filter in Punycode.
type fakeIDNZone struct {
	unicode, punycode string
	records           []cfDNSRecord
}

func (z *fakeIDNZone) Do(req *http.Request) (*http.Response, error) {
	var sent cfDNSRecord
	if req.Body != nil {
		if err := json.NewDecoder(req.Body).Decode(&sent); err != nil {
			return nil, err
		}
	}

	respond := func(result any) (*http.Response, error) {
		body, err := json.Marshal(map[string]any{"success": true, "result": result})
		if err != nil {
			return nil, err
		}
		return fakeClient{body: string(body)}.Do(req)
	}

	const recordsPath = "/client/v4/zones/zone123/dns_records"
	route := req.Method + " " + req.URL.Path
	switch route {
	case "GET /client/v4/zones":
		return respond([]cfZone{{ID: "zone123", Name: z.unicode}})
	case "GET " + recordsPath:
		query := req.URL.Query()
		matches := []cfDNSRecord{}
		for _, rec := range z.records {
			if !query.Has("name") || query.Get("name") == rec.Name {
				matches = append(matches, rec)
			}
		}
		return respond(matches)
	case "POST " + recordsPath:
		sent.ID = fmt.Sprintf("rec%d", len(z.records)+1)
		sent.Name += "." + z.punycode
		z.records = append(z.records, sent)
		return respond(sent)
	}
	for i, rec := range z.records {
		switch route {
		case "PATCH " + recordsPath + "/" + rec.ID:
			z.records[i].Content = sent.Content
			return respond(z.records[i])
		case "DELETE " + recordsPath + "/" + rec.ID:
			z.records = append(z.records[:i], z.records[i+1:]...)
			return respond(map[string]string{"id": rec.ID})
		}
	}
	return nil, fmt.Errorf("unexpected request: %s", route)
}

func (z *fakeIDNZone) contents() []string {
	var contents []string
	for _, rec := range z.records {
		contents = append(contents, rec.Content)
	}
	return contents
}

func TestIDNZoneRecords(t *testing.T) {
	ctx := context.Background()

	cases := []struct{ unicode, punycode string }{
		{"テスト.example", "xn--zckzah.example"},
		{"ab--cd.example", "ab--cd.example"},
		{"ab--cd.テスト.example", "ab--cd.xn--zckzah.example"},
		{"é--foo.example", "xn----foo-9ra.example"},
	}
	for _, c := range cases {
		t.Run(c.unicode, func(t *testing.T) {
			zone := &fakeIDNZone{unicode: c.unicode, punycode: c.punycode}
			p := &Provider{APIToken: "test", HTTPClient: zone}
			zoneName := c.punycode + "."

			token := libdns.TXT{Name: "_acme-challenge.www", Text: "token"}
			got, err := p.AppendRecords(ctx, zoneName, []libdns.Record{token})
			if err != nil || len(got) != 1 || got[0].RR() != token.RR() {
				t.Errorf("AppendRecords: want %v, got %v, error %v", token, got, err)
			}
			got, err = p.GetRecords(ctx, zoneName)
			if err != nil || len(got) != 1 || got[0].RR() != token.RR() {
				t.Errorf("GetRecords: want %v, got %v, error %v", token, got, err)
			}

			newToken := libdns.TXT{Name: "_acme-challenge.www", Text: "new-token"}
			got, err = p.SetRecords(ctx, zoneName, []libdns.Record{newToken})
			if err != nil || len(got) != 1 || got[0].RR() != newToken.RR() {
				t.Errorf("SetRecords: want %v, got %v, error %v", newToken, got, err)
			}
			if want := []string{`"new-token"`}; !equalStrings(zone.contents(), want) {
				t.Errorf("zone after SetRecords: want %q, got %q", want, zone.contents())
			}

			got, err = p.DeleteRecords(ctx, zoneName, []libdns.Record{newToken})
			if err != nil || len(got) != 1 {
				t.Errorf("DeleteRecords: want 1 deleted record, got %v, error %v", got, err)
			}
			if len(zone.records) != 0 {
				t.Errorf("zone after DeleteRecords: want it empty, got %q", zone.contents())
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
