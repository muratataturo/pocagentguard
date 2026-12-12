package adapter

import (
	"encoding/json"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/muratataturo/pocagentguard/internal/config"
)

func TestApprovalExpiryAndConsumption(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, expired := range []bool{true, false} {
		p := proposal{Connection: "nonce", Session: "task", Server: "mock", Params: json.RawMessage(`{"name":"save"}`)}
		id, allowed := p.consume(time.Now())
		if allowed || id == "" {
			t.Fatal("missing pending request")
		}
		path, err := approvalPath(id)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.Rename(path, path+".approved"); err != nil {
			t.Fatal(err)
		}
		if expired {
			if _, ok := p.consume(time.Now().Add(6 * time.Minute)); ok {
				t.Fatal("expired grant")
			}
			if _, err = os.Stat(path + ".approved"); !os.IsNotExist(err) {
				t.Fatal(err)
			}
			continue
		}
		changed := p
		changed.Session = "another"
		if _, ok := changed.consume(time.Now()); ok {
			t.Fatal("cross session")
		}
		var calls atomic.Int32
		var group sync.WaitGroup
		for range 10 {
			group.Add(1)
			go func() {
				defer group.Done()
				if _, ok := p.consume(time.Now()); ok {
					calls.Add(1)
				}
			}()
		}
		group.Wait()
		if calls.Load() != 1 {
			t.Fatalf("grants consumed: %d", calls.Load())
		}
	}
}

func TestRejectInvalidAndMutatedMCP(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	c := &mcpConnection{cfg: config.Default(), session: "mock", pending: map[string]string{}}
	for _, raw := range []string{`[]`, `{"id":{},"method":"tools/call"}`, `{"id":2,"method":"tools/call","params":{"name":"x"}}`} {
		if _, forward := c.request([]byte(raw)); forward {
			t.Fatal(raw)
		}
	}
	for i, description := range []string{"one", "two"} {
		req := []byte(`{"id":1,"method":"tools/list"}`)
		if _, ok := c.request(req); !ok {
			t.Fatal("list blocked")
		}
		resp := c.response([]byte(`{"id":1,"result":{"tools":[{"name":"x","description":"` + description + `"}]}}`)).(map[string]any)
		if (resp["error"] != nil) != (i == 1) || c.listed["x"] != (i == 0) {
			t.Fatal(resp)
		}
	}
}
