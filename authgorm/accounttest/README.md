# Check a Project account adapter

Call the contract suite from a Project test after supplying its normal test database and account bindings:

```go
func TestAccountAdapters(t *testing.T) {
	accounttest.Check(t, newAccountFixture)
}
```

The fixture factory receives a `Seed` with the required active, lockout, and failure state. It creates one isolated account using the Project's test setup. Return the database handle, account ID, login, email, binding factories, and a `Read` callback that maps your actual columns to `Snapshot`. Keep SQL NULL timestamps as zero times. Supply `AssertDomain` with ordinary typed assertions for fields such as organization ID, profile data, and admission records.

The suite never creates, migrates, clears, or drops a schema. The factory owns test data and cleanup through `t.Cleanup`. Tests run serially. Use a fresh fixture for each invocation, and never pass a production connection. Imports belong in `_test.go` files.

`CheckLocal`, `CheckGrants`, and `CheckOAuth` can run separately when a Project implements only one account capability. `Check` runs all three. Provider creation is checked against the fixture's explicit `AllowOAuthCreate` policy. A closed invitation-based Project can reject provider signup while still supporting existing provider accounts.

The checks cover lookup and denial outcomes, stale credential guards, lockout, exact-address verification, targeted auth writes, Project-field preservation, and rollback through the supplied transaction. They do not replace service-level session, grant, or provider-state tests.

The [custom members fixture](../../integration/testdata/custommembers/internal/members/accounts_test.go) shows a complete renamed-model factory using the Project's real adapters. The [stock adapter test](../account_contract_test.go) exercises the same suite against `DefaultLocalAccounts`, `DefaultGrantAccounts`, and `DefaultOAuthAccounts`.
