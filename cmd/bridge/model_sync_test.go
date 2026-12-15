package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
)

type fakeModelSender struct {
	mu      sync.Mutex
	uploads []string
	clears  []string
}

func (f *fakeModelSender) SendModel(_ context.Context, localRef, modelHash string, _ []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uploads = append(f.uploads, localRef+":"+modelHash)
	return nil
}

func (f *fakeModelSender) SendModelClear(_ context.Context, localRef string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clears = append(f.clears, localRef)
	return nil
}

type fakeModelProvider struct {
	mu      sync.Mutex
	jobKey  string
	pm      *adapter.PrintModel
	err     error
	fetches int
}

func (p *fakeModelProvider) ActiveJobKey(context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.jobKey, nil
}

func (p *fakeModelProvider) FetchPrintModel(context.Context, string) (*adapter.PrintModel, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fetches++
	return p.pm, p.err
}

func TestSyncModelOnceDedupBackoffAndClear(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }

	app := &bridgeApp{}
	sender := &fakeModelSender{}
	pm := &adapter.PrintModel{
		SHA256:     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		OP3DBytes:  []byte{1, 2, 3, 4},
		SourceKind: "mesh",
	}
	prov := &fakeModelProvider{jobKey: "job-1", err: errors.New("ftps timeout")}
	var st modelSyncState

	// Failure sets 30s backoff and prevents immediate re-fetch.
	app.syncModelOnce(context.Background(), sender, "h2s", prov, &st, clock)
	if prov.fetches != 1 || len(sender.uploads) != 0 {
		t.Fatalf("after 1st fail: fetches=%d uploads=%d", prov.fetches, len(sender.uploads))
	}
	now = now.Add(10 * time.Second)
	app.syncModelOnce(context.Background(), sender, "h2s", prov, &st, clock)
	if prov.fetches != 1 {
		t.Fatalf("expected backoff skip, got fetches=%d", prov.fetches)
	}

	// After backoff passes and fetch succeeds, model is uploaded once and deduplicated.
	now = now.Add(25 * time.Second)
	prov.mu.Lock()
	prov.err = nil
	prov.pm = pm
	prov.mu.Unlock()

	app.syncModelOnce(context.Background(), sender, "h2s", prov, &st, clock)
	app.syncModelOnce(context.Background(), sender, "h2s", prov, &st, clock)
	if prov.fetches != 2 || len(sender.uploads) != 1 {
		t.Fatalf("after success+dedup: fetches=%d uploads=%d", prov.fetches, len(sender.uploads))
	}

	// Idle transition clears the model once.
	prov.mu.Lock()
	prov.jobKey = ""
	prov.mu.Unlock()
	app.syncModelOnce(context.Background(), sender, "h2s", prov, &st, clock)
	app.syncModelOnce(context.Background(), sender, "h2s", prov, &st, clock)
	if len(sender.clears) != 1 || sender.clears[0] != "h2s" {
		t.Fatalf("expected 1 clear for h2s, got %v", sender.clears)
	}
}
