<h1 align="center">Magister MCP</h1>

<p align="center">
  <strong>School schedules, homework and grades for your AI assistant.</strong><br>
  Self-hosted · Read-only · Local SQLite cache
</p>

<p align="center">
  <a href="https://github.com/chekalsky/magister-mcp/actions/workflows/ci.yml"><img src="https://github.com/chekalsky/magister-mcp/actions/workflows/ci.yml/badge.svg?branch=main" alt="Synthetic CI"></a>
  <a href="https://github.com/chekalsky/magister-mcp/releases"><img src="https://img.shields.io/github/v/release/chekalsky/magister-mcp?include_prereleases&style=flat-square&color=356859" alt="Latest release, including prereleases"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-356859?style=flat-square" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="#quick-start">Docker Compose</a> ·
  <a href="#zimaos-installation">ZimaOS</a> ·
  <a href="#mcp-clients">MCP clients</a> ·
  <a href="#connect-chatgpt">ChatGPT</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#tool-reference">Tools</a> ·
  <a href="#troubleshooting">Troubleshooting</a>
</p>

Magister MCP gives MCP-compatible assistants eleven read-only tools for a parent account's selected educational data. It refreshes a local SQLite cache every 15 minutes. The included [OpenAI Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) connects ChatGPT privately; other clients can use an authenticated Streamable HTTP endpoint.

## Features

| Capability | What it provides |
| --- | --- |
| **Plan the school week** | Lessons, cancellations, homework and upcoming tests. |
| **Review learning data** | Grades, assignment status, study-guide previews and attendance. Each category is opt-in. |
| **Control access locally** | Collection and sharing settings for each student and category, plus cache deletion and retention controls. |
| **Track freshness and changes** | Connection status, synchronization timestamps, cached coverage and changes since the first complete download. |

All educational operations are read-only. MCP calls use the cache; scheduled refreshes contact Magister. The local admin page provides a seven-day preview and a manual refresh button.

## Quick start

**Choose your installation:** follow the Docker Compose steps below, or use the [ZimaOS App Center instructions](#zimaos-installation) for a Zima NAS.

You need [Docker Engine with a recent Compose plugin](https://docs.docker.com/compose/install/) and a Magister parent account with password sign-in. Authenticator-based two-factor sign-in requires its Base32 setup secret. School SSO and passkeys are unsupported.

> [!NOTE]
> Download the Compose file from the newest [GitHub release](https://github.com/chekalsky/magister-mcp/releases). Prefer the latest stable release when available; otherwise use the newest prerelease. The release file selects its matching image for Linux AMD64 or ARM64.

### 1. Download the release configuration

For a fresh installation, create a private directory on the Docker host:

```sh
umask 077
mkdir -p magister-mcp
cd magister-mcp
touch .env
chmod 600 .env
```

Download the newest release's **compose.yaml** asset into this directory. The release file uses the published container image. No source checkout or image build is required.

<details>
<summary><strong>Download the latest stable Compose file from the command line</strong></summary>

Once a stable release is available, GitHub provides this version-independent download:

```sh
curl -fL --output compose.yaml \
  https://github.com/chekalsky/magister-mcp/releases/latest/download/compose.yaml
```

GitHub excludes prereleases from `/latest`. If no stable release exists yet, download the newest prerelease's asset from the Releases page instead. See [GitHub's release-link documentation](https://docs.github.com/en/repositories/releasing-projects-on-github/linking-to-releases).

</details>

### 2. Configure the account

Open `.env` in a local editor and replace the example values:

```dotenv
MAGISTER_SCHOOL='your-school'
MAGISTER_USERNAME='your-parent-login'
MAGISTER_PASSWORD='your-magister-password'
MAGISTER_ADMIN_PASSWORD='choose-a-separate-admin-password'

# Required only for authenticator-based two-factor sign-in:
# MAGISTER_TOTP_SECRET='your-base32-setup-secret'
```

For `example.magister.net`, the school label is `example`. The admin password protects this application's local dashboard. See [configuration](#configuration) for all settings and password quoting.

Leave `MAGISTER_IMAGE` unset to use the release file's default. Once a stable `latest` image is published, you can follow stable updates by setting `MAGISTER_IMAGE=ghcr.io/chekalsky/magister-mcp:latest`.

### 3. Pull and start

```sh
docker compose config --quiet
docker compose pull app
docker compose up -d app
docker compose ps
```

The first sign-in discovers linked students and downloads their calendars. Check `docker compose logs --tail=80 app` for `Magister account session ready.`, then inspect synchronization in the admin page. Container health confirms listener readiness; check the category timestamps to confirm a successful download.

### 4. Review access

Open `http://<docker-host-private-ip>:8787` from your LAN, or [localhost:8787](http://127.0.0.1:8787) on the host. Sign in with `MAGISTER_ADMIN_PASSWORD`.

> [!IMPORTANT]
> The first successful account setup automatically collects and shares calendars for all initially linked students. Review the [collection and sharing settings](#access-controls) before connecting ChatGPT. Grades, assignments, study guides and attendance are opt-in.

Once the data and sharing settings look right, [connect ChatGPT](#connect-chatgpt).

## ZimaOS installation

Install through **App Center**, using the Compose file and container image from the newest [GitHub release](https://github.com/chekalsky/magister-mcp/releases). ZimaOS pulls the image for your NAS automatically.

### 1. Prepare the release file

Download **compose.yaml** from the newest [GitHub release](https://github.com/chekalsky/magister-mcp/releases): the latest stable release if available, otherwise the newest prerelease.

Open a private copy in a text editor. The web importer does not receive the `.env` used by the CLI instructions, so replace the `${...}` expressions with literal values:

- Set `app.image` to the full image reference supplied in that release's Compose file. If it is wrapped in `${MAGISTER_IMAGE:-...}`, use the default reference after `:-`. You can use `ghcr.io/chekalsky/magister-mcp:latest` once that stable alias is published.
- Under `app.environment`, change only these entries, keeping all other keys:

```yaml
MAGISTER_SCHOOL: "your-school"
MAGISTER_USERNAME: "your-parent-login"
MAGISTER_PASSWORD: "your-magister-password"
MAGISTER_ADMIN_PASSWORD: "choose-a-separate-admin-password"
MAGISTER_TOTP_SECRET: ""
MAGISTER_ADMIN_ORIGIN: ""
```

Set `MAGISTER_TOTP_SECRET` to the Base32 setup secret if your account requires authenticator codes. Keep `MAGISTER_ADMIN_ORIGIN` empty for access by private IP. Write a literal dollar sign as `$$` in Compose YAML, including inside quoted passwords.

<details>
<summary><strong>Include the ChatGPT tunnel in this installation</strong></summary>

Create a tunnel and runtime key using [ChatGPT setup, step 1](#1-create-a-tunnel). In the private Compose copy:

1. Under `tunnel-client.environment`, replace `CONTROL_PLANE_TUNNEL_ID` and `CONTROL_PLANE_API_KEY` with your literal values.
2. Remove `profiles: [tunnel]` from `tunnel-client` so ZimaOS starts it with the app.
3. Keep the sidecar's image, command, socket mount, network and other environment entries unchanged.

Complete the installation and review local sharing before adding the plugin in ChatGPT. The runtime key stays in the tunnel container; the app generates its own separate MCP bearer.

</details>

For an app-only installation, remove the `tunnel-client` service from the private copy. Keep the app's healthcheck, networks, security settings and both named volume definitions.

### 2. Import in App Center

1. Open ZimaOS **App Center**, then **Install a Customized App**. Some versions show this under the dashboard's **+** button.
2. Select **Import → Docker Compose** and paste your prepared YAML.
3. Select **Submit**, then review the image, account settings, volumes and port **8787**.
4. Select **Install** and wait for the image download and app startup.

ZimaOS documents this flow in its [custom app installation guide](https://www.zimaspace.com/docs/zimaos/app-store/paperless-ai-install). Keep this private Compose copy for future maintenance; it contains your account credentials.

### 3. Open and connect

Open `http://<nas-private-ip>:8787`, sign in with your admin password, and review [access controls](#access-controls) and synchronization. Initial students' calendars are collected and shared automatically; check those selections before adding the plugin. If you included the tunnel, finish with [Add the plugin in ChatGPT](#3-add-the-plugin-in-chatgpt).

Manage the installed stack through ZimaOS. When updating, preserve its existing volumes and account settings so the cache and sharing selections remain available.

## Connect ChatGPT

You need access to custom MCP servers in ChatGPT web and permission to use a Platform tunnel. These are separate permissions; check [ChatGPT availability and workspace requirements](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt).

### 1. Create a tunnel

In [OpenAI Platform tunnel settings](https://platform.openai.com/settings/organization/tunnels):

1. Create or select a tunnel associated with your intended ChatGPT workspace and owning Platform organization.
2. Create a restricted runtime API key with **Tunnels Read + Use**. Creating or editing the tunnel requires **Tunnels Read + Manage**.
3. Keep the tunnel ID and runtime key for the installation settings below.

### 2. Start the tunnel client

**Docker Compose:** add these values to the private `.env` beside `compose.yaml`:

```dotenv
CONTROL_PLANE_TUNNEL_ID='your-tunnel-id'
CONTROL_PLANE_API_KEY='your-tunnel-runtime-key'
```

Start the included sidecar:

```sh
docker compose --profile tunnel config --quiet
docker compose --profile tunnel up -d
docker compose --profile tunnel logs --tail=80 tunnel-client
```

**ZimaOS:** configure and start the sidecar as part of the [App Center import](#zimaos-installation). Use the ZimaOS app interface to check its state and logs.

Keep both services running during discovery and use. The tunnel opens an outbound HTTPS connection to `api.openai.com:443`; no public MCP listener, public hostname or inbound router rule is required.

### 3. Add the plugin in ChatGPT

In the intended workspace on [ChatGPT web](https://chatgpt.com/plugins):

1. Open **Plugins → + → Add custom MCP server**.
2. Name it **Magister MCP**. Choose **Tunnel** and select your tunnel or enter its ID.
3. Choose **No authentication** if prompted. The sidecar supplies the app's local MCP bearer.
4. Review the warning, create the plugin and check the eleven discovered tools. Install it privately.
5. Start a new conversation, type `@`, and select **Magister MCP**.

Try: **“List the students I can access. For one of them, show this week's homework and when it was last synced.”** ChatGPT should call `list_students` first and use a returned student ID. After enabling and syncing extra categories, try asking for assignment deadlines, study-guide topics or recent grades.

See the [ChatGPT custom MCP guide](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt) for the current interface and permissions.

## MCP clients

The server uses **Streamable HTTP with a bearer credential**. The standard Docker/ZimaOS installation keeps MCP on a private Unix socket for the OpenAI tunnel. Other clients need a reachable HTTP endpoint; the OpenAI tunnel is not a shared connection service for other providers.

| Client | Connection path | Verification |
| --- | --- | --- |
| **ChatGPT** | Included OpenAI Secure MCP Tunnel. | Existing installation reported working by the operator. |
| **Claude Code** | Local or reachable HTTP MCP server with an Authorization header. | Configuration follows [Claude Code's MCP documentation](https://code.claude.com/docs/en/mcp); live client verification pending. |
| **Claude web / Desktop remote connectors** | Reachable HTTPS endpoint on port 443, using the API-key/Bearer sign-in option. Local Desktop servers are a separate integration. | Requires additional endpoint setup; see [Claude connector requirements](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp). |
| **Grok Build / CLI** | HTTP MCP server with an Authorization header. | Configuration follows [Grok's MCP documentation](https://docs.grok.com/build/features/mcp-servers); live client verification pending. |
| **Grok API** | Remote MCP tool pointed at a reachable HTTPS endpoint with server authorization. | Requires additional endpoint setup; see [Grok Remote MCP tools](https://docs.grok.com/developers/tools/remote-mcp). This does not establish support in the consumer Grok chat interface. |
| **OpenClaw / Clawdbot** | Streamable HTTP server configured under Settings → MCP. | Follows [OpenClaw's MCP client documentation](https://docs.openclaw.ai/tools/mcp); live client verification pending. |
| **Meta AI** | Early-access connector program with MCP onboarding and OAuth account linking. | Additional integration required: this server does not implement OAuth account linking. See [Meta AI Connectors](https://dev.meta.ai/products/connectors). |

Client support is separate from model choice. Using a Grok or Llama model inside an MCP-capable host uses that host's tools; it does not add a connector to the consumer Grok or Meta AI apps.

<details>
<summary><strong>Local HTTP setup for Claude Code, Grok Build and OpenClaw</strong></summary>

This route runs a native Python installation on the client machine. Use the source checkout from [Development](#development) and create the private `.env` with the account settings above. In that checkout:

```sh
uv sync --locked
unset MAGISTER_MCP_UDS
uv run --env-file .env --no-sync python -m magister_mcp
```

The native defaults provide administration at `http://127.0.0.1:8787` and authenticated MCP at `http://127.0.0.1:8000/mcp`. Review local access settings after sign-in. This is a separate local installation; using the existing NAS cache from another provider requires a separately configured MCP endpoint.

In a second terminal in the same checkout, load the generated Authorization value without printing it:

```sh
export MAGISTER_MCP_AUTH="$(cat .state/mcp-token)"
```

The file already contains the `Bearer` prefix. Start your client from that environment, or supply the variable privately to its service runtime.

**Claude Code:** add this entry to its MCP configuration and check `/mcp`:

```json
{
  "mcpServers": {
    "magister": {
      "type": "http",
      "url": "http://127.0.0.1:8000/mcp",
      "headers": {
        "Authorization": "${MAGISTER_MCP_AUTH}"
      }
    }
  }
}
```

**Grok Build CLI:** add this to its private `~/.grok/config.toml` and run `grok mcp doctor magister`:

```toml
[mcp_servers.magister]
url = "http://127.0.0.1:8000/mcp"
headers = { Authorization = "${MAGISTER_MCP_AUTH}" }
```

**OpenClaw:** open **Settings → MCP → Add server**, name it `magister`, select **Streamable HTTP**, and use `http://127.0.0.1:8000/mcp`. In the scoped config editor, set `headers.Authorization` to `${MAGISTER_MCP_AUTH}`. Check it with `openclaw mcp doctor magister --probe`.

These are configuration recipes, not completed live compatibility tests. Cloud connectors need their own reachable HTTPS deployment; localhost URLs and the OpenAI tunnel do not provide that route. Keep administration separate from any MCP gateway.

</details>

## Configuration

For CLI installations, set variables in `.env` beside `compose.yaml`. For ZimaOS imports, use literal values in the private Compose copy.

| Variable | Purpose | When to set it |
| --- | --- | --- |
| `MAGISTER_IMAGE` | Application image override. | Usually leave unset. Use `ghcr.io/chekalsky/magister-mcp:latest` when available to follow stable releases. In ZimaOS, edit `app.image`. |
| `MAGISTER_SCHOOL` | Lowercase label before `.magister.net`. | Required. |
| `MAGISTER_USERNAME` | Parent account login. | Required. |
| `MAGISTER_PASSWORD` | Magister account password. | Required. |
| `MAGISTER_ADMIN_PASSWORD` | Local administration password. | Set a separate password; the fallback is `admin`. |
| `MAGISTER_TOTP_SECRET` | Authenticator's Base32 setup secret. | Required for unattended authenticator challenges; a six-digit code is insufficient. |
| `MAGISTER_ADMIN_ORIGIN` | Exact browser origin for administration. | Optional; leave empty for normal private-IP access. |
| `CONTROL_PLANE_TUNNEL_ID` | OpenAI tunnel identity. | When using ChatGPT. |
| `CONTROL_PLANE_API_KEY` | Tunnel runtime API key. | When using ChatGPT; separate from application credentials. |

<details>
<summary><strong>Password quoting and private configuration</strong></summary>

In `.env`, single-quoted values preserve dollar signs. Escape a literal apostrophe as `\'`. In Compose YAML, write each literal dollar sign as `$$`. See [Docker environment-file syntax](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/#env-file-syntax) and [Compose interpolation](https://docs.docker.com/reference/compose-file/interpolation/).

Keep account settings, tunnel keys, sessions and backups private. Docker administrators can read container environment values. After changing CLI environment settings, recreate the affected service with `docker compose up -d app` or `docker compose --profile tunnel up -d`; restarting a container does not update its environment.

</details>

## Access controls

In local administration, under **Access and retention**:

1. **Collect into the cache** selects what is stored locally. Lessons, homework and tests are collected together as **Calendar**.
2. **Share over MCP** selects what connected clients may read. Both permissions must be enabled for a category.
3. **Save access** applies the selection. Use **Refresh Magister** after enabling more categories and check its last successful synchronization.

Revoking sharing affects subsequent tool calls. Students discovered after the initial account setup remain disabled until selected. Historical record and change retention defaults to 30 days and can be set from 1 to 365 days. You can delete cached data by student and category from the same page.

All callers using the installation's MCP bearer share the same access. Permitted tool results reach the connected client and, depending on its configuration, its model provider. Keep connections private; copies already shared can remain outside this installation after local deletion.

## How it works

```mermaid
flowchart LR
    ChatGPT["ChatGPT"] <-->|Secure MCP Tunnel| Tunnel["Tunnel client"]
    Tunnel <-->|Private Unix socket| App["Magister MCP + SQLite"]
    Clients["Other MCP clients"] <-->|Configured HTTP endpoint| App
    Magister["Magister"] -->|Read-only sync every 15 min| App
    Admin["LAN admin · port 8787"] --> App
```

Administration and MCP use separate listeners. The app holds Magister credentials and the cache. The tunnel client holds the OpenAI runtime key and reads a separate generated MCP bearer from the shared socket volume. Port 8787 is for local administration; keep it private to the LAN.

## Tool reference

| Tool | Returns |
| --- | --- |
| `list_students` | Permitted student labels and local IDs. |
| `get_schedule` | Lessons, cancellations and timetable changes. |
| `get_homework` | Homework, due dates and available completion status. |
| `get_upcoming_tests` | Scheduled tests, subjects and deadlines. |
| `get_assignments` | Assignment metadata, deadlines and status. |
| `get_grades` | Cached grade values, weights and reporting periods. |
| `get_grade_summary` | Local summary with explicit calculation exclusions. |
| `get_study_guides` | Titles, topics and limited plain-text section previews. |
| `get_attendance` | Dates and attendance status. |
| `get_changes` | Changes after the first complete download establishes a baseline. |
| `get_connection_status` | Connection state and freshness of permitted data. |

<details>
<summary><strong>Query windows, freshness and known data limits</strong></summary>

- Date queries use Europe/Amsterdam dates with an exclusive `end` and a maximum 31-day window. Omit both dates for the next seven days, or the seven days through today for attendance. Results are limited to cached coverage.
- Record pages default to 50 items, with a maximum of 200 and an additional response-size limit. Follow the returned cursor when more data is available.
- Cache data older than 24 hours is marked stale. An expired or rejected Magister session blocks educational reads. Failed or partial downloads retain earlier data with section status information.
- The current grade feed has no confirmed maximum scale. Grade summaries report those grades as excluded and do not produce a weighted average.
- Study guides expose bounded previews; attachments are not downloaded.

</details>

## Operations

For CLI installations, run Compose commands from the original installation directory. For ZimaOS, use the installed app's controls and preserve its stack identity.

| Task | Docker Compose command |
| --- | --- |
| Check the app | `docker compose ps` |
| Read app logs | `docker compose logs --tail=80 app` |
| Read tunnel logs | `docker compose --profile tunnel logs --tail=80 tunnel-client` |
| Stop the stack and retain state | `docker compose --profile tunnel stop` |
| Apply app configuration changes | `docker compose up -d app` |

### Storage and backups

| Named volume | Contents |
| --- | --- |
| `app-state` | SQLite cache, Magister session and saved access settings. |
| `mcp-socket` | Private MCP socket and generated bearer. |

Named volumes survive container recreation. Keep the Compose project name and existing volumes when moving or updating an installation. Stop both services before backing up `app-state` and your private configuration. The cache and backups contain educational records in plaintext and account-session material. Removing volumes, including with `docker compose down --volumes`, deletes persisted state.

### Updates

Use the newest compatible [GitHub release](https://github.com/chekalsky/magister-mcp/releases), review its notes, and back up first. Keep the matching Compose configuration, existing volumes and account settings.

- **Docker Compose:** if following `:latest`, run `docker compose pull app`, then `docker compose up -d app`. Otherwise update `MAGISTER_IMAGE` to the newest release's image first. For an existing tunnel installation, use `docker compose --profile tunnel up -d` to apply the complete stack.
- **ZimaOS:** pull and recreate the installed app through its settings if following `:latest`, or update its image to the newest release's GHCR reference first. Preserve volumes, credentials and any tunnel configuration.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Admin page unavailable | Use the host's private IP and port 8787. Check app state, firewall rules and any configured `MAGISTER_ADMIN_ORIGIN`. |
| Admin password rejected | Use `MAGISTER_ADMIN_PASSWORD`, separate from the school login. Apply changed settings by recreating the app. |
| No students or calendar data | Check account state, school label, credentials, category timestamps and app logs. An empty calendar can be valid. |
| Session needs attention | Check credentials and the authenticator setup secret. School SSO and passkeys are unsupported. |
| Unsupported login protocol | Update to an image containing the current login fix, then recreate the app. |
| Extra categories unavailable | Enable both collection and sharing, save, refresh, and inspect section status. |
| Tunnel missing in ChatGPT | Check workspace association and **Tunnels Read + Use** permissions. |
| Tool discovery or calls fail | Check app health, sidecar state/logs, tunnel ID/key and outbound HTTPS. Port 8787 is the admin page. |

## Development

<details>
<summary><strong>Build from source on a development machine</strong></summary>

```sh
git clone https://github.com/chekalsky/magister-mcp.git
cd magister-mcp
docker build -t magister-mcp:local .
```

Create a private `.env` using the account settings above, with `MAGISTER_IMAGE=magister-mcp:local`, then start with `docker compose up -d app`. The checkout's Compose file references an image and has no `build` section. Build inputs exclude environment files, sessions and caches.

</details>

<details>
<summary><strong>Run the development checks</strong></summary>

Use Python 3.13 and `uv`:

```sh
uv sync --locked
uv run --no-sync python scripts/check_vendor.py
uv run --no-sync ruff check .
uv run --no-sync ruff format --check .
uv run --no-sync mypy src
uv run --no-sync pytest
docker compose config --quiet
docker compose --profile tunnel config --quiet
docker build -t magister-mcp:local .
```

Tests use invented records and simulated Magister responses.

</details>

## Project status

The operator reports the existing installation is working. The [release workflow](https://github.com/chekalsky/magister-mcp/actions/workflows/publish-image.yml) runs synthetic tests, Compose validation, builds and smoke tests on AMD64 and ARM64 before publishing. Stable version tags also publish `:latest`; prereleases publish only their version tag. Additional client configurations are based on their documented transports and have not yet been verified end to end with live accounts.

## Disclaimer

Magister MCP is an independent, unofficial project. It is not affiliated with, endorsed by, or supported by Magister or its provider. Magister and other referenced product names and trademarks belong to their respective owners.

Use this software at your own risk and in accordance with Magister's terms of use and your school's policies.

## License

[MIT](LICENSE). The adapter includes code from [OdynBrouwer's Magister School integration](https://github.com/OdynBrouwer/magister-school-integration) and the [original Magister tool](https://github.com/nlitsme/magister-tool). Their [integration license](src/magister_mcp/_vendor/LICENSE.odynbrouwer) and [original tool license](src/magister_mcp/_vendor/LICENSE.magister-tool) are included.
