# Auth feature parity

The first release should let a Project change its user schema, profile, email delivery, or signup rules and still upgrade its authentication implementation through Go modules. The baseline for existing behavior is the generated App at GoForj commit `12e884e2ea57a634cde7a32a8f9fe8e4cacf9508`. The Project owns its user model, applied migrations, and authorization decisions.

Use a checked box only when the behavior has a reproducible test. Keep the module private through this goal.

## Browser sessions

- [x] Preserve an existing SQLite browser session through a generated binary upgrade and authenticate with the original access cookie. [Browser upgrade](../integration/README.md)
- [x] Race two running Apps using the same refresh credential, accept exactly one rotation, and reject an authenticated peer after logout. [Browser test](../integration/browser.cjs)
- [x] Exercise SQL-backed expiry, idle expiry, revocation, cancellation, and concurrent rotation through separate SQLite connection pools. [Store tests](../session/gormsession/store_test.go)
- [ ] Complete account eligibility, inactivity, revoke-all, listing, activity tracking, and cleanup through the library. Distinguish persistence errors from credential denials and measure reads and latency with two Apps.
- [x] Verify rotation, renewal, revocation, expiry, and timestamp precision using the generated session schema on MySQL and PostgreSQL. [SQL conformance tests](../integration/sqlsessions/sessions_test.go)

## Account flows

- [ ] Authenticate stock and custom accounts through one contract. Cover compatible password hashes, lockout, inactive accounts, verification requirements, and authoritative eligibility reads.
- [x] Enroll a member with a required organization through an App-owned invitation. A failed insert rolls back the claim and concurrent claims create one member. [Enrollment tests](../authgorm/enrollment_test.go)
- [ ] Wire the stock and invitation enrollment paths into Apps. Disable public signup for local and first-time provider enrollment when configured and preserve existing accounts' sign-in.
- [ ] Change and reset passwords, including operator resets. Consume a reset grant, replace the credential, invalidate outstanding grants, and revoke sessions atomically. Test a login concurrent with a reset.
- [ ] Issue, resend, and claim address-bound verification grants. Change a recovery address atomically and preserve unrelated Project fields under concurrent edits.
- [ ] Send reset and verification mail through Project-owned delivery after commit. Preserve generic public outcomes, explicit local token exposure, and the usable grant on throttled resends.
- [ ] Exercise configured OAuth providers and a Project-supplied provider through sign-in, enrollment, link, and unlink. Cover single-use state, verified subject identity, collisions, duplicate callbacks, and preserving the last sign-in method.

## App and framework adoption

- [ ] Mount the default browser routes and replace one handler. Preserve cookies, error payloads, route-specific middleware, public profile shape, and the existing current-user facade. Handlers can read a principal from standard Go context.
- [ ] Prove bootstrap, operator commands, cleanup scheduling, route listing, OpenAPI, starter UI, and metrics in the private generated integration.
- [ ] Adopt a stock legacy Project explicitly. Preserve edited and unknown-baseline files. Record forward migration inputs, grant invalidation rules, deployment order, and rollback compatibility.
- [x] Change only the remote module pin and observe corrected account creation behavior with identical generated Go source. [Module pin test](../integration/module-pin.sh)
- [ ] Rerender a customized Project and preserve its model, migration history, branded delivery, and local module replacement together.
- [ ] Validate baseline and OAuth-enabled compositions on each supported database. Exercise the largest supported multi-App composition against shared and independent databases with explicit migration ownership.
- [ ] Complete independent API, storage, security, and adoption reviews and close their correctness findings. Run the module suites, generated Project suites, executable examples, and CI against the final revision.
