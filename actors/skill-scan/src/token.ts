// The optional GitHub token: read once, at start, from the Actor's secret environment variable.
//
// Without a token GitHub allows an address about 60 API requests an hour, which is about twelve
// scans, and the address is shared with other Apify runs. With one the allowance is 5,000 an hour.
// The token is only ever for reading public data: it must have no repository permissions (a
// fine-grained token for "Public repositories (read-only)", or a classic token with no scopes), so
// it cannot read a private repository even if one is asked for.
//
// The token is a secret. It is read here and nowhere else, kept in the scan's environment, sent
// only as the Authorization header of a request to the API host (github.ts), and never logged,
// never put in a result, an error message or a status message. This file has no log call, and
// `describeToken` is all that may be shown of it.

/** The name of the secret environment variable. */
export const GITHUB_TOKEN_ENV = 'GITHUB_TOKEN';

/** What GitHub's token formats have in common: letters, digits, underscore and hyphen, and no space or line break. */
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{20,255}$/;

export type TokenRead = { token: string; problem?: undefined } | { token?: undefined; problem: string | undefined };

/**
 * The token from the environment. An unset or empty variable is no token (no problem). A value that
 * does not look like a GitHub token is ignored, with a problem that names no part of the value.
 */
export function readGithubToken(env: Readonly<Record<string, string | undefined>>): TokenRead {
  const raw = env[GITHUB_TOKEN_ENV];
  if (raw === undefined) return { problem: undefined };
  const value = raw.trim();
  if (value === '') return { problem: undefined };
  if (!TOKEN_SHAPE.test(value)) return { problem: `${GITHUB_TOKEN_ENV} is set but is not in the shape of a GitHub token (letters, digits, "_" and "-", 20 to 255 characters), so it is ignored and scans run without a token.` };
  return { token: value };
}

/** What may be said about a token in a log or a status: whether there is one, never any part of it. */
export const describeToken = (token: string | undefined): string => (token === undefined ? 'no GitHub token' : 'a GitHub token');
