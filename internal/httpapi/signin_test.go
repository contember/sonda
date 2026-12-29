package httpapi

import (
	"context"
	"net/http"
	"testing"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/store"
)

func TestSignInAnswersBeforeAndAfterApproval(t *testing.T) {
	env := newTestEnv(t)
	st, err := store.Open(env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	audited := func() int {
		t.Helper()
		records, err := st.ListAudit(context.Background(), store.AuditFilter{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		return len(records)
	}
	before := audited()
	for _, unknown := range []string{"", "nobody-approved-this"} {
		var resp api.Response[api.SignIn]
		if status := env.call(t, unknown, "GET", "/v1/sign-in", nil, &resp); status != http.StatusOK || resp.Data != (api.SignIn{URL: signInURL}) {
			t.Errorf("token %q: status %d, %+v", unknown, status, resp.Data)
		}
	}
	if got := audited(); got != before {
		t.Errorf("polling wrote %d audit entries", got-before)
	}
	var resp api.Response[api.SignIn]
	if status := env.call(t, "single-token", "GET", "/v1/sign-in", nil, &resp); status != http.StatusOK || resp.Data.URL != signInURL || resp.Data.Identity == "" {
		t.Errorf("valid token: status %d, %+v", status, resp.Data)
	}
	if got := audited(); got != before+1 {
		t.Errorf("a valid token wrote %d audit entries, want 1", got-before)
	}
}
