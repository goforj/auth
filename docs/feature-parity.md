# Auth feature parity

The first release should let a Project change its user schema, profile, email delivery, or signup rules and still upgrade its authentication implementation through Go modules. The baseline for existing behavior is the generated App at GoForj commit `12e884e2ea57a634cde7a32a8f9fe8e4cacf9508`. The Project owns its user model, applied migrations, and authorization decisions.

Use a checked box only when the behavior has a reproducible test. Keep the module private through this goal.

## Browser sessions

- [x] Preserve an existing SQLite browser session through a generated binary upgrade and authenticate with the original access cookie. [Browser upgrade](../integration/README.md)
- [x] Race two running Apps using the same refresh credential, accept exactly one rotation, and reject an authenticated peer after logout. [Browser test](../integration/browser.cjs)
- [x] Exercise SQL-backed expiry, idle expiry, revocation, cancellation, and concurrent rotation through separate SQLite connection pools. [Store tests](../session/gormsession/store_test.go)
- [x] Resolve session and account eligibility from committed SQLite data. Fail closed on database errors, sustain short idle timeouts, revoke and list by account, and clean up expired sessions. [Store management tests](../session/gormsession/management_test.go) · [Generated App suite](../integration/upgrade.sh)
- [x] Measure protected route reads and latency with two Apps and with cache I/O failing. [Results](../integration/README.md#protected-request-cost)
- [x] Verify rotation, renewal, revocation, expiry, and timestamp precision using the generated session schema on MySQL and PostgreSQL. [SQL conformance tests](../integration/sqlsessions/sessions_test.go)
- [x] Keep the React starter auth client signed in across replicas beyond its original cookie lifetime and keep delayed responses from undoing a rotation. Exercise the browser tracking migration and cross-pool recovery on PostgreSQL and MySQL. [Chromium check](../integration/browser-sliding.cjs) · [SQL conformance](../integration/sqlsessions/sessions_test.go)
- [x] Authenticate protected requests and perform refresh recovery in the versioned browser service. Check account eligibility, guard idle activity, publish only committed cookie changes and bind the principal to the request. [Standalone example](../examples/browser-authentication/main.go) · [Browser failure cases](../authgorm/browser_failures_test.go)

## Account flows

- [x] Authenticate stock and custom accounts through the same transaction contract. Cover legacy password hashes, account lockout, identifier and IP throttling, inactive accounts, and session issuance. [Login tests](../authgorm/login_test.go)
- [x] Run a reusable account binding contract against the stock model and the Project's renamed members model. Verify account and session rollback, competing recovery claims, and OAuth provisioning on real PostgreSQL and MySQL. [Account contract](../authgorm/accounttest/README.md) · [SQL transactions](../integration/sqlsessions/transactions_test.go)
- [x] Exercise local login, enrollment, and verification policy through the adopted App's normal HTTP and CLI entry points across all supported databases. [Compiled operator and HTTP test](../integration/operator-workflow.py) · [Database matrix](../integration/generated-sql.sh)
- [x] Enroll a member with a required organization through an App-owned invitation. A failed insert rolls back the claim and concurrent claims create one member. [Enrollment tests](../authgorm/enrollment_test.go)
- [x] Run the stock and invitation paths through generated Apps. The custom members App requires an organization, disables public local and first-time provider signup, and accepts a linked provider for an existing account. [Custom members fixture](../integration/custom-members.py)
- [x] Change and reset passwords in the module, including operator resets. Consume a reset grant, replace the credential, invalidate outstanding grants, and revoke sessions atomically. Test a login concurrent with a reset. [Grant tests](../authgorm/grants_test.go) · [Login and reset tests](../authgorm/login_test.go)
- [x] Issue, resend, and claim address-bound verification grants. Change a recovery address atomically using a Project-bound transaction. [Custom account and rollback tests](../authgorm/grants_custom_test.go)
- [x] Deliver committed grants through the Project's delivery implementation. A throttled resend preserves the usable grant. [Grant delivery tests](../authgorm/grants_test.go)
- [x] Serve standard-library and generated HTTP recovery handlers, keep operational failures private, return the Project's verification profile, and clear cookies only after a committed reset. [HTTP tests](../authweb/recovery_test.go)
- [x] Exclude provider-only accounts with empty, malformed, or legacy placeholder hashes from password recovery until an operator provisions a local password. [Recovery tests](../authgorm/grants_test.go)
- [x] Verify public response uniformity, local token exposure, operator resets and profile updates through the adopted routes, including delivery and database failures. [Generated route suite](../integration/generated-sql.sh) · [HTTP failure cases](../authweb/recovery_test.go)
- [x] Exercise GitHub, Google, Microsoft, Apple, GitLab.com, Discord, LinkedIn, and a custom provider against HTTP fixtures. [Provider tests](../oauth/provider_test.go) · [GitLab.com, Discord, and LinkedIn](../oauth/profile_providers_test.go) · [Apple identity token tests](../oauth/apple_test.go)
- [x] Exercise configured OAuth providers and a Project-supplied provider through sign-in, enrollment, link, and unlink. Cover single-use state, verified subject identity, collisions, duplicate callbacks, and preserving the last sign-in method. [Generated provider suite](../integration/generated-sql.sh) · [Custom provider](../integration/custom-members.py) · [Cross-site link and replay](../integration/oauth-form-post.cjs)
- [x] Exchange Facebook authorization codes and resolve app-scoped account IDs through Graph API. [Facebook protocol tests](../oauth/facebook_test.go)
- [x] Verify OIDC signatures, audiences, nonces, signing-key rotation, and issuer-scoped identities. A changed issuer cannot finish a pending login. [Protocol tests](../oauth/oidc_test.go) · [Account isolation](../authgorm/oidc_issuer_test.go)
- [x] Complete Slack OIDC enrollment with captured discovery and a locally signed ID token. [Offline Slack example](../examples/slack-oidc/main.go)

## App and framework adoption

- [x] Publish the model and repository from the selected auth module. Preview and publish a second module through the same private CLI. Keep a renamed, edited account model through rerender and multi-App builds. [Two-package CLI check](../integration/package-publish.py) · [Multi-App check](../integration/multi-app.sh)
- [x] Mount the default browser routes and replace one handler. Preserve cookies, error payloads, route-specific middleware, public profile shape, and the existing current-user facade. Handlers can read a principal from standard Go context. [Four-App route and OpenAPI test](../integration/multi-app.sh)
- [x] Prove bootstrap, operator commands, cleanup scheduling, route listing, OpenAPI, starter UI, and metrics in the private generated integration. [Multi-App check](../integration/multi-app.sh) · [Browser frontends](../integration/starter-project.py) · [Metrics assertion](../integration/operator-workflow.py)
- [x] Adopt a stock legacy Project explicitly. Preserve edited and unknown-baseline files. Record forward migration inputs, grant invalidation rules, deployment order, and rollback compatibility. [Upgrade and preservation tests](../integration/upgrade.sh) · [Deployment order](../authgorm/migrations/README.md)
- [x] Change only the remote module pin and observe corrected account creation behavior with identical generated Go source. [Module pin test](../integration/module-pin.sh)
- [x] Rerender a customized stock Project twice, preserve its model, applied migration sources, branded reset message, and local module replacement, then build and enroll with the Project's organization column. [Customization test](../integration/customized-project.py)
- [x] Add named Apps to a running single-App Project. Verify shared and independent sessions, schema ownership, the selected named database, bootstrap, and per-App OAuth and signup policy with four compiled binaries. [Multi-App test](../integration/multi-app.sh)
- [x] Validate baseline and OAuth-enabled compositions on each supported database. Exercise the largest supported multi-App composition against shared and independent databases with explicit migration ownership. [SQL matrix](../integration/generated-sql.sh) · [Full starter Project](../integration/starter-project.py) · [Schema ownership](../integration/multi-app.sh)
- [x] Close the independent API, storage, security, and adoption reviews. Regressions cover custom account errors, grant rollback, short idle windows, sensitive HTTP capture, protected handler context, and private module pin preservation. [Grant failures](../authgorm/grants_failure_test.go) · [Short idle windows](../authgorm/browser_activity_test.go) · [HTTP middleware](../authweb/middleware_service_test.go) · [Pin preservation](../integration/owner-pin.sh)

## Final revision checks

Accept a revision only when all three private workflows pass for the same commit. The Test workflow runs the module, executable examples, vulnerability scan and browser upgrade. SQL sessions runs cross-engine transaction and concurrency tests. Generated auth builds the private renderer and exercises all six Project fixtures.

[![Test](https://github.com/goforj/auth/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/goforj/auth/actions/workflows/test.yml) [![SQL sessions](https://github.com/goforj/auth/actions/workflows/sql-sessions.yml/badge.svg?branch=main)](https://github.com/goforj/auth/actions/workflows/sql-sessions.yml) [![Generated auth](https://github.com/goforj/auth/actions/workflows/generated-auth.yml/badge.svg?branch=main)](https://github.com/goforj/auth/actions/workflows/generated-auth.yml)
