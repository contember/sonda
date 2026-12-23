package query

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/gqlguard"
	"github.com/contember/sonda/internal/policy"
)

// DataCheck is the result of checking one data binding against its source.
type DataCheck struct {
	Service     string
	Environment string
	Source      string
	// WriteAccess is set when the API key can write. The server refuses to start then.
	WriteAccess bool
	// Misconfigured is set when a listed entity or field does not exist. The binding serves
	// nothing then; the server starts and the other bindings answer.
	Misconfigured bool
	Errors        []string
	Warnings      []string
}

// personalField matches field names that often hold personal data.
var personalField = regexp.MustCompile(`(?i)(e-?mail|phone|birth|address|street|password|token|secret|iban|ssn|passport)`)

// CheckData introspects every data binding. It reports keys that can write, unreachable
// sources, listed entities and fields that do not exist (a typo in deny_fields would silently
// leave a field readable), and readable fields with names that suggest personal data.
//
// Bindings are checked in parallel, each with its own timeout, so a hanging engine cannot
// keep the check of another binding from finding a key that can write.
func (s *Service) CheckData(ctx context.Context) []DataCheck {
	scopes := s.authz.ContemberScopes()
	checks := make([]DataCheck, len(scopes))
	var wg sync.WaitGroup
	for i, scope := range scopes {
		wg.Go(func() {
			check := DataCheck{Service: scope.Service(), Environment: scope.Environment(), Source: scope.Source().Name}
			loadCtx, cancel := context.WithTimeout(ctx, schemaLoadTimeout)
			defer cancel()
			schema, err := LoadContemberSchema(loadCtx, s.connectors.Contember[scope.Source().Name], scope)
			if err != nil {
				var closed *ClosedBindingError
				check.WriteAccess = errors.As(err, &closed) && closed.writeAccess
				check.Errors = append(check.Errors, errorText(err))
			} else {
				check.Errors, check.Warnings = bindingFindings(schema, scope)
				check.Misconfigured = len(check.Errors) > 0
			}
			checks[i] = check
		})
	}
	wg.Wait()
	return checks
}

func bindingFindings(schema *gqlguard.Schema, scope authz.ContemberScope) (errs, warnings []string) {
	entities, _ := schema.Visible(policy.DataRules(scope, config.DefaultLimits))
	visible := map[string]bool{}
	for _, e := range entities {
		for _, f := range e.Fields {
			visible[e.Name+"."+f.Name] = true
			if f.Target == "" && personalField.MatchString(f.Name) {
				warnings = append(warnings, fmt.Sprintf("%s.%s is readable and may hold personal data; deny it unless agents need it", e.Name, f.Name))
			}
		}
	}
	for _, entity := range scope.Entities() {
		for _, field := range scope.AllowFields(entity) {
			if schema.HasField(entity, field) && !visible[entity+"."+field] {
				warnings = append(warnings, fmt.Sprintf("allow_fields: %s.%s stays hidden: deny_fields names it, or it is a relation whose target entity or other side is not allowed", entity, field))
			}
		}
	}
	return bindingErrors(schema, scope), warnings
}

// bindingErrors reports entities, allow_fields and deny_fields entries that do not exist in the
// schema. A typo in deny_fields would leave the field readable, so such a binding serves
// nothing.
func bindingErrors(schema *gqlguard.Schema, scope authz.ContemberScope) (errs []string) {
	for _, entity := range scope.Entities() {
		if !schema.HasEntity(entity) {
			errs = append(errs, fmt.Sprintf("entities: %s does not exist or the role cannot read it", entity))
			continue
		}
		for _, field := range scope.AllowFields(entity) {
			if !schema.HasField(entity, field) {
				errs = append(errs, fmt.Sprintf("allow_fields: %s.%s does not exist or the role cannot read it", entity, field))
			}
		}
	}
	for _, deny := range scope.DenyFields() {
		entity, field, _ := strings.Cut(deny, ".")
		if entity == "*" {
			if !slices.ContainsFunc(schema.EntityNames(), func(e string) bool { return schema.HasField(e, field) }) {
				errs = append(errs, fmt.Sprintf("deny_fields: no readable entity has a field %s", field))
			}
		} else if !schema.HasField(entity, field) {
			errs = append(errs, fmt.Sprintf("deny_fields: %s does not exist or the role cannot read it", deny))
		}
	}
	return errs
}

func errorText(err error) string {
	if e, ok := apierr.As(err); ok {
		return e.Message
	}
	return err.Error()
}
