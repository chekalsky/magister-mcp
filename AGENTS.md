# Project instructions

Use [README.md](README.md) for user-facing setup, client compatibility and verification commands. Keep project documentation in README.md and AGENTS.md: public guidance belongs in README.md; maintenance instructions and concise current context belong here. Release notes belong only in the GitHub release body.

## Working rules

- Keep educational operations read-only and MCP cache-first. Tool calls read SQLite; acquisition runs separately for explicitly configured accounts and selected categories.
- Keep administration and MCP on separate listeners. Keep the admin password, Magister credentials, MCP bearer and tunnel runtime key separate.
- Use invented fixtures and intercepted responses in development and tests. Keep account data, secrets, session files and raw payloads out of output, command arguments and build inputs.
- Use explicit authorization for live account access, deployment, pushes and publication. Leave upstream merge decisions to a human reviewer.
- Preserve the user's installation choices: published images for Docker and ZimaOS; ZimaOS installation through App Center. Prefer the newest stable release when available, otherwise the newest prerelease. Keep specific installation versions out of README examples.
- Treat a client's documented MCP support separately from verified compatibility. The OpenAI tunnel serves supported OpenAI products; other clients need their own reachable, authenticated MCP endpoint.

## Change workflow

1. Inspect the owning source before changing behavior. For access, storage and contracts, read [core.py](src/magister_mcp/core.py), [admin.py](src/magister_mcp/admin.py) and [mcp_app.py](src/magister_mcp/mcp_app.py). For listeners and acquisition, read [__main__.py](src/magister_mcp/__main__.py), [magister_auto.py](src/magister_mcp/magister_auto.py) and [magister_source.py](src/magister_mcp/magister_source.py).
2. For container or installation changes, inspect [compose.yaml](compose.yaml), [Dockerfile](Dockerfile), [.dockerignore](.dockerignore) and the CI workflows. Preserve persistent volumes and listener separation.
3. For upstream changes, follow the vendor procedure below. Extend acquisition only after establishing record meanings and request bounds.
4. If work is parallelized, split file ownership and agree on interfaces before editing. Run the combined checks after integration using the commands in README.md. Report observed results and unverified behavior; update the current-state section here when it materially changes.
5. For a one-off Actions completion check, use `gh run watch <run-id> --repo <owner/repo> --exit-status`, then report the conclusion and run link. Use recurring automation only when recurring monitoring is requested or a persistent monitor is needed.

## Architecture and access invariants

One application process owns administration, MCP and a periodic scheduler. The standard Compose installation publishes LAN administration on port 8787 and keeps MCP on a Unix socket shared with the tunnel sidecar. The native application can use loopback Streamable HTTP instead. The sidecar has its own egress network and reads the socket/bearer volume without access to the educational database.

- The first successful account setup enables calendar collection and sharing for initially linked students. Calendar acquisition groups schedule, homework and tests. Grades, assignments, study guides and attendance are independently opt-in. Later discoveries leave new students disabled; upgrades preserve saved selections.
- Check the live session and current collection/sharing permissions in the same transaction as each read, including every page. Hidden and unknown students produce indistinguishable denial results. Revocation must also discard in-flight acquisition results from the old scope.
- Start new caches empty. Promote only complete section snapshots transactionally; failed or partial sections retain earlier data and their own status. The first complete snapshot is a baseline. Infer removals only within completed coverage; retention cleanup does not create removal events.
- Bind authenticated cursors to scope/revision and invalidate them when permissions change. Preserve distinct responses for denial, empty coverage, invalid requests, unavailable/partial/stale data and change reset.
- Use Europe/Amsterdam dates with an exclusive upper endpoint and UTC observation timestamps. Keep request, response, pagination, text and retention bounds explicit in the owning source and tests.
- Treat normalized school text as untrusted data. MCP tools do not open school links or fetch attachments. Administration escapes output and requires its session, form token and matching origin for mutations; MCP checks its bearer and allowed Host and rejects Origin headers.
- Keep state directories owner-only and credential/session files owner-readable only. SQLite and backups contain plaintext educational records. Validate the build context and wheel/source contents so local configuration, caches and sessions stay excluded.

## Upstream adapter maintenance

The source of truth for repositories, revisions, checksums and patch order is [upstream.json](src/magister_mcp/_vendor/upstream.json). Preserve both upstream MIT notices and original attribution. User-facing attribution is in README.md.

To update or reproduce the vendor:

1. Fetch the manifest's upstream files at their recorded revisions. Review changes in an isolated candidate before modifying runtime source; keep candidate execution separate from live data and write credentials.
2. In the directory containing pristine `magister.py`, apply [magister-login.patch](patches/magister-login.patch) with `git apply`, then install the reviewed vendor files and update the manifest checksums together.
3. Run `uv run --no-sync python scripts/check_vendor.py`. It checks installed hashes, reverses the patch in a temporary directory, and reapplies it to verify reproducibility.
4. Run the intercepted upstream-contract tests and combined README checks. Inspect built distributions for the patched client and both license notices. Leave upstream merge decisions to a human reviewer.

Preserve these source boundaries:

| Area | Maintenance constraint |
| --- | --- |
| Discovery and identity | Read the parent's own account and linked-student directory. Validate source identifiers and retain installation/account-bound opaque IDs. A replaced account clears the old household's cache and approvals. |
| Calendar | Collect lessons, homework and tests together within bounded dates. Translate the app's exclusive end to the upstream inclusive `tot`; request schedule changes only when authorized. |
| Grades | Use the most recent active enrollment and preserve known values/weights. Keep missing scale provenance explicit; calculate only from compatible, complete inputs. |
| Attendance | Retain minimal absence/late status. Exclude absence reasons and inferred presence. |
| Study guides | Keep bounded plain-text previews and existing item/time/text budgets. Full sections, links and attachments remain outside acquisition. |
| School transport | Use HTTPS GET at the configured school host; reject redirects and ambient proxies. Bound response size and deadlines. Sanitize failures and honor rate-limit delays. |
| Login and sessions | Preserve callback-state validation, fresh state/nonce, exact account selection and one-time-code handling. Separate rejected credentials from unsupported login protocols. Persist verified, expiring, account-bound sessions atomically. |

The login worker runs bounded subprocess attempts outside cache write transactions. Unsupported interactions such as SSO/passkeys stop sign-in; an expired or rejected session blocks MCP reads. Preserve tests for both legacy and December 18 login-bundle formats when updating the pinned client.

## Account diagnostics

[magister_probe.py](src/magister_mcp/magister_probe.py) supports isolated diagnostics. Its default `--session-file PATH` preflight checks permissions, format and expiry locally without a request. With explicit live-access authorization, `--connect` makes one read-only account request; `--sign-in SCHOOL_SLUG` uses a private interactive terminal for credentials and a requested one-time code, verifies the account and saves a session.

Use a separate owner-only directory outside the checkout for probe sessions. The probe does not download students or write the educational cache. A successful account probe does not verify calendar acquisition, renewal or any MCP client, and its session is separate from the automatic worker's account-bound session. Inspect `--help` and the session implementation before using a probe result in recovery. Exit code 1 means a request failed; 2 means invalid/unavailable session or input.

## Release procedure

After explicit publication authorization:

1. Commit and push only the reviewed changes and the requested version tag. Preserve unrelated local files. The tag workflow runs native AMD64/ARM64 container checks before image publication; stable tags also publish `latest`, while prerelease tags leave it unchanged.
2. Watch the tag workflow with `gh run watch`. Verify both public platform manifests and the image revision, and confirm the stable version tag and `latest` resolve to the same image index.
3. Create the GitHub release only after successful image checks. Put release notes in its body and attach a credential-free Compose asset. Stable release assets can default to the published `latest` image with a `MAGISTER_IMAGE` override. GitHub's `/releases/latest/download/compose.yaml` requires a stable release; use the Releases page for prereleases.
4. Keep publication separate from deployment and live account testing. Record the verified release outcome in its GitHub release body and report the run link and image digest. Keep ongoing verification limits below.

## Verification context — 2026-12-20

- All 82 synthetic tests passed, including HTTP and Unix-socket black-box listener coverage. Locked installation, Ruff, mypy, vendor integrity, workflow YAML/shell validation, stable/prerelease tag selection, and package inspection passed. Documentation now consists of README.md and AGENTS.md; 61 references and eight shell examples validated, and the 0.2.0 review archives were refreshed after consolidation.
- The operator reports the existing installation is working. This preparation made no live account requests. Other-client recipes are based on provider documentation and remain unverified end to end; Meta AI requires an additional early-access OAuth integration.
- The local Docker daemon and Compose plugin were unavailable. Multi-architecture container verification must run in release CI. Check GitHub Releases and the registry for current publication state rather than treating local version metadata as evidence of a published release.
