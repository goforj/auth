# Adopt browser lifetime tracking

Apply `000004_browser_sessions.<driver>.sql` through the Project's next migration before enabling `gormsession.NewBrowser` or `LocalAuthentication.WithBrowserSessions`. The original `gormsession.New` store and its `Record` keep their existing schema contract. The module never applies migrations automatically.

The additive fields record the expiry last sent to the browser, the digest that owns that expiry, and proof of the immediate predecessor. Predecessor proof includes a two-second deadline and the user agent and IP captured when the successor won. Later activity metadata cannot change that proof. A separate current-digest marker prevents an ordinary store rotation from making older predecessor evidence valid again.

Stop legacy session writers and drain their in-flight responses before deploying browser tracking on every replica. Legacy recovery responses can re-emit an unchanged refresh cookie after a newer response. Mixing those writers with the new implementation cannot preserve cookie ordering. MySQL DDL commits independently, so keep session writes paused through every migration statement. Rollback to an older binary also requires a coordinated transition and restores its former cookie behavior. Keep the additive columns when rolling back code.

Leave existing browser expiry fields NULL. An already extended server expiry cannot establish when the browser's current cookie expires. A protected request with the verified current refresh establishes the marker through a real CAS rotation. Access alone cannot mint a refresh cookie. A browser that has already lost its refresh cookie must sign in again.

Initial issuance and explicit refresh preserve their configured browser lifetime. Protected requests compare projected eligibility with the last minted cookie expiry. Eligibility is the earlier of projected server expiry and the current time plus idle timeout. With idle expiry disabled, eligibility is projected server expiry. The server projection preserves any longer existing expiry and considers the configured renewal lifetime.

When eligibility exceeds the last minted browser expiry, the CAS winner commits a successor, both expiries, and predecessor evidence together. Valid-access requests participate in this check too. Otherwise, protected fallback can extend server expiry and issue access alone. A still-valid access request keeps its usual activity policy when no browser rotation is needed. An unknown legacy marker requires a successor even if the server expiry is far in the future.

Only the CAS winner returns a refresh credential. Protected requests carrying the immediate predecessor can recover access during grace with the captured browser binding. They never receive the old or current refresh credential. Explicit refresh rejects predecessors. The wire format and single canonical refresh cookie remain unchanged.

This ordering protects concurrent responses for the same session and its immediate predecessor. It does not order independent logins or different account sessions sharing a browser. Authorization still reads committed session and account eligibility. Transition failures return no cookies and remain operational errors, including on a valid-access request that needs browser maintenance.


## Idle activity

An idle timeout of ten minutes or less records activity on each verified access request. This keeps two requests inside successive short idle windows from expiring the session early. The guarded write checks the current session owner and expiry before it records activity.

Longer windows record access activity at most once every five minutes. With sparse requests, a replica can require a new login up to five minutes earlier than a timer based on the last individual request. The database timestamp determines the cutoff across replicas. The generated App defaults to a two-hour idle timeout. A nonpositive timeout disables idle expiry.
