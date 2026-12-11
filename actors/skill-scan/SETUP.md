# Publishing Skill Scan on Apify: the publisher's steps

Nothing here has been done. The Actor has not been created, priced or published on Apify. These are
the steps, in order, for the person who publishes it. The Store page is `.actor/README.md`; this
file is not part of the image and is not shown to users.

## 1. Create the Actor

Create it from this repository: Git URL with the branch and the folder `actors/skill-scan`. The
Docker context is the repository root (`.actor/actor.json` sets `dockerContextDir`).

## 2. Pricing: pay per event, one event, still "proposed"

1. Choose **Pay per event**.
2. Apify adds default events. **Remove `apify-default-dataset-item`.** Keep only the event
   **`skill-scan`**, and set its price to the figure the publisher approves. The proposed price is
   **$0.03**, and it stays proposed until the publisher approves it: `.actor/pay_per_event.json` and
   the README record the proposal, not a decision.
3. Leave `apify-actor-start` to Apify. It is a platform event and is not part of the `skill-scan` price.
4. If the price changes, change it in three places: `.actor/pay_per_event.json`, the price in
   `.actor/README.md`, and `PRICE_USD` in `test/definition.test.ts`. The definition test fails until
   they agree.

Why the default dataset-item event must go: with it priced, every item written to the dataset would
be charged, and free items (errors) must stay free. The Actor's gate sees it and refuses every paid
scan with `pricing_misconfigured`; in a batch run that makes the run exit with an error, and a
Store check run would fail. It fails closed, but it is the first thing to hit.

Before listing, confirm the Actor really is pay per event. If it is published without it, the paid
tool is served unmetered (the Actor logs an alert and sets a status message, and still scans), which
is only meant for testing.

## 3. Standby and memory

Standby on, MCP path `/mcp`, **single-tenant** (Settings, Server tenancy). Memory 1024 MB minimum,
1024 MB default, 2048 MB maximum (`actor.json` sets these). One scan runs at a time, and a scan holds
at most a 20 MiB download, its 32 MiB expansion and a scanner thread whose heap is capped at 192 MB.
Measured with a hostile input (two skill folders of pattern-dense text at the scanner's caps, run
through the real worker): the process peaked at about 465 MB, so 512 MB would leave almost nothing,
which is why the minimum is 1024. An independent review measured 1.1 GB for two such scans at once under the old 512 MB cap.

## 4. The GitHub token (optional, recommended before listing)

Without a token GitHub allows about 60 API requests an hour per address, and Apify's addresses are
shared. A scan makes about 5, so the Standby server allows 10 scans an hour and real users will meet
`github_rate_limited` often. With a token the allowance is 5,000 requests an hour and the server allows
30 scans in 10 minutes.

1. Create a **fine-grained personal access token** on a GitHub account the publisher controls:
   **Repository access: Public repositories (read-only)**, and **no permissions** added. (A classic
   token with no scopes also works.) Give it an expiry and diarise the renewal. It must not have any
   repository permission: it exists only to raise the rate limit, and the Actor is documented as
   unable to read private repositories.
2. In the Actor's **Source, Environment variables**, add `GITHUB_TOKEN` with the token as the value
   and **tick "Secret"**, so Apify encrypts it and hides it.
3. Rebuild. At start the Actor logs only "Scanning with a GitHub token." or "Scanning with no GitHub
   token.", and a value that is not shaped like a token is ignored with a log line that does not repeat it.

The token is sent only to `api.github.com`, never to the download host, never logged, and never put in
a result or an error. If the variable is unset, the Actor works as before, with the lower limit.

## 5. The Store check

Run the batch form once, with the prefilled URL, and read the dataset item before enabling the price.
That is the one path that reaches the real GitHub: the build sandbox could not, so the redirect from
the API host to the download host, the `Link` header read and `accept-encoding: identity` have so far
been tested only against a stand-in.

## 6. Updating the dependencies or the base image

- Dependencies are installed with `npm ci` from `package-lock.json`, so builds never resolve a newer
  release. To change one: edit `package.json`, run `npm install --package-lock-only`, review the
  lockfile diff, run the tests, commit both.
- The base image is pinned by tag and digest in the Dockerfile. To move it, look up the new tag's
  digest (Docker Hub, or `mirror.gcr.io`), change both, and run the tests.
