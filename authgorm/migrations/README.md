# Adopt bound recovery grants

These forward SQL inputs extend the existing `auth_password_resets` and `auth_email_verifications` tables. Copy the file for your driver into the Project's next migration. Keep the original migration IDs unchanged. The module never runs migrations at startup.

Stop legacy grant writers and pause recovery endpoints before applying the migration. MySQL DDL commits independently, so keep recovery traffic paused through every statement. Deploy the new grant implementation before resuming traffic. Mixed legacy and new grant writers cannot preserve address and credential binding.

Legacy rows do not record the original address or credential. The supplied migration marks unbound pending grants used. Ask their owners to request fresh links. Sessions, passwords, verified addresses, and previously used grant timestamps remain unchanged. This grant transition is separate from session continuity.

Do not backfill a pending grant with the account's current address and fingerprint unless independent trusted evidence establishes that both match issuance. Current account state alone cannot prove that a legacy grant is still eligible. If you have that evidence, review a Project-specific migration that preserves only those proven bindings. `credential_fingerprint` is the lowercase SHA-256 hex digest of the stored password hash. It is not another copy of the password hash. Do not write raw secrets or password hashes into grant rows.

The bearer format remains the existing 32-byte URL-safe, unpadded base64 value. The stored token digest remains lowercase SHA-256 hex. New reset grants record the exact current email and credential fingerprint. New verification grants record the exact current email. Unknown bindings are rejected even if their expiry is in the future.

A code rollback can use the old binary with these additive columns still present. Keep the columns. A code rollback does not restore expired legacy links or reverse SQL. The old binary also restores its former, weaker grant behavior. Stop recovery traffic during any such rollback, and plan adoption again before resuming the new implementation.

Bind `DefaultGrantAccounts` for the stock `users` schema. A custom `GrantAccounts` implementation must use the supplied transaction, lock the account before grant or session writes, and update only auth fields. Login's guarded account write must acquire the same account row lock before creating a session. This order ensures a concurrent reset either rejects the old credential or revokes the session it created.

Use `ReplacePassword` for trusted operator resets. Use `ResetPassword` for a delivered grant. Both revoke every session and invalidate outstanding reset grants. `ChangePassword` verifies the current credential and keeps only the caller's owned active session. Profile writes must use `ChangeEmail` or call `ChangeEmailTx` inside their own transaction. Direct email or password column updates bypass the multi-row invalidation guarantee.

Requests commit grants before calling `GrantDelivery`. Delivery failure leaves the committed grant usable and appears only in `GrantRequestResult.DeliveryError` for private reporting. Return the same public accepted response for missing, inactive, throttled, delivered, and delivery-failed reset requests. Keep infrastructure errors private. `ExposeTokens` defaults to false and is an explicit local development setting. A throttled request leaves the previous grant untouched. An accepted resend invalidates the previous grant before delivery.

### Retry a failed delivery

If a mail provider is unavailable, retry the original delivery through your mailer. The database stores a digest, so it cannot reconstruct the link. A durable queue must protect the original message as a credential. Restrict access, encrypt stored messages, deduplicate retries, and discard expired messages. Suppress obsolete retries when an accepted resend replaces the grant. Never log the link, the message body, or the transport error text.

If the message never reached the queue and the original token is gone, wait for the resend throttle to expire and request a new link. An immediate request may return the same public response without sending anything. Do not enable token exposure to recover a lost message.

`GrantDelivery` runs after commit. Enqueuing in this callback leaves a window between commit and enqueue. If the Project needs atomic message creation, it must own the transaction that writes both the state change and a protected outbox record. The delivery callback alone cannot provide that guarantee.

## MySQL session timestamp precision

The stock MySQL session table records whole seconds. An App with a 500 ms idle timeout can therefore reject an active session. Apply `000003_session_precision.mysql.sql` before enabling database-backed activity checks that require fractional seconds. The migration widens the existing timestamp columns to microsecond precision and preserves session IDs, refresh digests, indexes, and foreign keys. SQLite and PostgreSQL already record fractional seconds.

The previous binary can use the widened columns during a code rollback. Applying the separate MySQL down script discards fractional precision, so use it only for an intentional schema rollback. Schedule the table alteration according to the size of the Project's session table.
