# Auth module releases

The [manifest](module-manifest.txt) lists the modules that ship together. The examples and integration modules are local consumers. Leave their relative replacements in place.

## Before the first release

The driver manifests pin `76c51b550570`, which includes the native authentication and session drivers. Preserve that commit in the merge history until the pins point to published module versions. Squashing the branch and deleting it could leave those pseudo-versions unreachable.

## Native adapter name

The native authentication module is `github.com/goforj/auth/ormauth`, with package name `ormauth`. It replaces the pre-release `authorm` directory. No remote tags or Go module proxy versions for the old module were found during the rename. Update pre-release consumers to the new import path. The session adapter remains `github.com/goforj/auth/session/ormsession`.

## Prepare a release

1. Choose one semantic version for the core and drivers. Pin sibling requirements to reachable revisions that supply the APIs each driver needs. Use published versions when available. A tag planned for this release cannot satisfy a pre-release consumer check. Keep published manifests free of replacements. The Make targets use [temporary module files](local-modfile.sh) to test the checkout.
2. Run `make check-modules check-generated vet test test-integration` and `./integration/rawlogin/verify.sh`. Review the changes to each module manifest.
3. Check the coordinated pins with `scripts/check-module-manifest.sh vX.Y.Z` once the release tooling has staged them. This check works offline before the tags exist.
4. For an authorized release, use the same release commit for each tag below. Tag the core first, followed by the session and SQL drivers, then their dependents.

| Module directory | Tag pattern |
| --- | --- |
| `.` | `vX.Y.Z` |
| `session/gormsession` | `session/gormsession/vX.Y.Z` |
| `session/ormsession` | `session/ormsession/vX.Y.Z` |
| `authsql` | `authsql/vX.Y.Z` |
| `ormauth` | `ormauth/vX.Y.Z` |
| `authapp` | `authapp/vX.Y.Z` |
| `authgorm` | `authgorm/vX.Y.Z` |
| `oauthflow/oauthsql` | `oauthflow/oauthsql/vX.Y.Z` |

After publication, run `./scripts/check-driver-upgrade.sh vX.Y.Z` with the released version. It upgrades a single-module consumer and builds a fresh consumer for each driver with workspaces disabled. Verify all eight tags before recommending the version to Projects.
