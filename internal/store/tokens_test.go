package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/token"
)

func TestApprovedTokens(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, st *Store) {
		ctx := context.Background()
		now := time.UnixMilli(1_700_000_000_000)
		grant := identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityLogs}
		people, main := map[string]Person{}, map[string]token.Hash{}
		for _, name := range []string{"alice", "bob"} {
			_, main[name] = token.New()
			if err := st.Create(ctx, identities.Identity{Name: name, TokenSHA256: main[name], Grants: []identities.Grant{grant}, CreatedAt: now}); err != nil {
				t.Fatal(err)
			}
			people[name] = Person{Identity: name, Issuer: "https://iam.example.com", Subject: "p-" + name, CreatedAt: now}
			if err := st.LinkPerson(ctx, people[name]); err != nil {
				t.Fatal(err)
			}
		}
		add := func(name, computer string, replace bool) token.Hash {
			t.Helper()
			_, hash := token.New()
			if err := st.AddToken(ctx, people[name], Token{Request: token.Request{Hash: hash, Name: computer}, CreatedAt: now}, replace); err != nil {
				t.Fatal(err)
			}
			return hash
		}
		opens := func(hash token.Hash) string {
			t.Helper()
			identity, err := st.FindByTokenHash(ctx, hash)
			if errors.Is(err, identities.ErrNotFound) {
				return ""
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(identity.Grants, []identities.Grant{grant}) {
				t.Errorf("grants %+v", identity.Grants)
			}
			return identity.Name
		}

		laptop, desktop, bobs := add("alice", "laptop", false), add("alice", "desktop", false), add("bob", "laptop", false)
		if opens(laptop) != "alice" || opens(desktop) != "alice" || opens(main["alice"]) != "alice" || opens(bobs) != "bob" {
			t.Error("a token opens the wrong identity")
		}
		if tokens, err := st.Tokens(ctx, "alice"); err != nil || len(tokens) != 2 || tokens[0].Name != "desktop" || tokens[0].Hash != desktop || !tokens[0].CreatedAt.Equal(now) {
			t.Errorf("tokens of alice: %+v, %v", tokens, err)
		}

		// A hash that exists stays with its owner, whoever presents it.
		for _, taken := range []token.Hash{laptop, bobs, main["bob"]} {
			if err := st.AddToken(ctx, people["alice"], Token{Request: token.Request{Hash: taken, Name: "laptop"}, CreatedAt: now}, true); !errors.Is(err, ErrTokenExists) {
				t.Errorf("existing hash: %v", err)
			}
		}
		if opens(laptop) != "alice" || opens(bobs) != "bob" {
			t.Error("a refused approval ended a token")
		}

		newer := add("alice", "laptop", true)
		if opens(laptop) != "" || opens(newer) != "alice" || opens(bobs) != "bob" {
			t.Error("replace did not end exactly the token of the same name and identity")
		}

		if name, err := st.EndToken(ctx, "bob", newer); err != nil || name != "" || opens(newer) != "alice" {
			t.Errorf("ended another identity's token: %q, %v", name, err)
		}
		if name, err := st.EndToken(ctx, "alice", newer); err != nil || name != "laptop" || opens(newer) != "" || opens(desktop) != "alice" {
			t.Errorf("end: %q, %v", name, err)
		}

		// Rotating the identity's own token keeps the approved ones.
		_, rotated := token.New()
		if err := st.SetTokenHash(ctx, "alice", rotated); err != nil {
			t.Fatal(err)
		}
		if opens(desktop) != "alice" || opens(rotated) != "alice" || opens(main["alice"]) != "" {
			t.Error("rotation and approved tokens interfere")
		}

		// Saving the same person again keeps the tokens; another person or no person ends them.
		same := people["alice"]
		same.Admin = true
		if err := st.LinkPerson(ctx, same); err != nil || opens(desktop) != "alice" {
			t.Errorf("saving the same person ended a token: %v", err)
		}
		other := people["alice"]
		other.Subject = "p-carol"
		if err := st.LinkPerson(ctx, other); err != nil || opens(desktop) != "" || opens(rotated) != "alice" {
			t.Errorf("another person: %v", err)
		}
		_, late := token.New()
		if err := st.AddToken(ctx, people["alice"], Token{Request: token.Request{Hash: late, Name: "late"}, CreatedAt: now}, false); !errors.Is(err, ErrPersonNotFound) {
			t.Errorf("approval by an unlinked person: %v", err)
		}
		if err := st.UnlinkPerson(ctx, "bob"); err != nil || opens(bobs) != "" || opens(main["bob"]) != "bob" {
			t.Errorf("unlink: %v", err)
		}
	})
}

func TestApprovedTokensAreBoundedAndEndWithTheIdentity(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, st *Store) {
		ctx := context.Background()
		_, hash := token.New()
		if err := st.Create(ctx, identities.Identity{Name: "alice", TokenSHA256: hash, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		alice := Person{Identity: "alice", Issuer: "https://iam.example.com", Subject: "p1", CreatedAt: time.Now()}
		if err := st.LinkPerson(ctx, alice); err != nil {
			t.Fatal(err)
		}
		add := func(name string, replace bool) (token.Hash, error) {
			_, hash := token.New()
			return hash, st.AddToken(ctx, alice, Token{Request: token.Request{Hash: hash, Name: name}, CreatedAt: time.Now()}, replace)
		}
		for i := range maxTokens {
			if _, err := add(fmt.Sprint("computer ", i), false); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := add("one more", false); !errors.Is(err, ErrTooManyTokens) {
			t.Errorf("over the limit: %v", err)
		}
		last, err := add("computer 0", true)
		if err != nil {
			t.Errorf("replacing at the limit: %v", err)
		}
		if err := st.Delete(ctx, "alice"); err != nil {
			t.Fatal(err)
		}
		if _, err := st.FindByTokenHash(ctx, last); !errors.Is(err, identities.ErrNotFound) {
			t.Errorf("a token outlived its identity: %v", err)
		}
	})
}

// An older Sonda unlinks a person without knowing the approved tokens.
func TestApprovedTokensNeedTheirPersonLinked(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, st *Store) {
		ctx := context.Background()
		alice, _ := linkedPersonWithToken(t, st)
		for _, change := range []string{
			`UPDATE identity_people SET subject = 'somebody else'`,
			`DELETE FROM identity_people`,
		} {
			_, hash := token.New()
			if err := st.AddToken(ctx, alice, Token{Request: token.Request{Hash: hash, Name: "laptop"}, CreatedAt: time.Now()}, false); err != nil {
				t.Fatal(err)
			}
			if _, err := st.db.ExecContext(ctx, change); err != nil {
				t.Fatal(err)
			}
			if _, err := st.FindByTokenHash(ctx, hash); !errors.Is(err, identities.ErrNotFound) {
				t.Errorf("%s: the token still works: %v", change, err)
			}
			if tokens, err := st.Tokens(ctx, "alice"); err != nil || len(tokens) != 0 {
				t.Errorf("%s: listed %+v, %v", change, tokens, err)
			}
			// Linking the same person again does not bring it back.
			if err := st.LinkPerson(ctx, alice); err != nil {
				t.Fatal(err)
			}
			if _, err := st.FindByTokenHash(ctx, hash); !errors.Is(err, identities.ErrNotFound) {
				t.Errorf("%s: the token came back: %v", change, err)
			}
		}
	})
}

func TestUnlinkingEndsATokenApprovedAtTheSameTime(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, st *Store) {
		ctx := context.Background()
		alice, _ := linkedPersonWithToken(t, st)
		for range 30 {
			if err := st.LinkPerson(ctx, alice); err != nil {
				t.Fatal(err)
			}
			_, hash := token.New()
			approved := make(chan error, 1)
			go func() {
				approved <- st.AddToken(ctx, alice, Token{Request: token.Request{Hash: hash, Name: "laptop"}, CreatedAt: time.Now()}, true)
			}()
			if err := st.UnlinkPerson(ctx, "alice"); err != nil {
				t.Fatal(err)
			}
			if err := <-approved; err != nil && !errors.Is(err, ErrPersonNotFound) {
				t.Fatal(err)
			}
			var left int
			if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM identity_tokens`).Scan(&left); err != nil || left != 0 {
				t.Fatalf("%d tokens left after the unlink, %v", left, err)
			}
		}
	})
}

func linkedPersonWithToken(t *testing.T, st *Store) (Person, token.Hash) {
	t.Helper()
	ctx := context.Background()
	_, main := token.New()
	_, hash := token.New()
	alice := Person{Identity: "alice", Issuer: "https://iam.example.com", Subject: "p1", CreatedAt: time.Now()}
	if err := errors.Join(
		st.Create(ctx, identities.Identity{Name: "alice", TokenSHA256: main, CreatedAt: time.Now()}),
		st.LinkPerson(ctx, alice),
		st.AddToken(ctx, alice, Token{Request: token.Request{Hash: hash, Name: "laptop"}, CreatedAt: time.Now()}, false),
	); err != nil {
		t.Fatal(err)
	}
	return alice, hash
}
