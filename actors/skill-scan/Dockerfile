# Apify Actor image for Skill Scan (batch runs, and Standby with MCP at /mcp).
#
# The Docker context is the repository root (.actor/actor.json: "dockerContextDir": "../../.."), so
# the image takes the skillscan engine from where it lives, at the same paths, instead of a forked
# copy. Node runs the TypeScript sources directly (type stripping is on by default in Node 26):
# there is no build step to drift. The engine itself is plain ES modules with no dependencies.
# The base image is pinned by tag and by digest (the multi-platform index of apify/actor-node:26-slim,
# read from Docker Hub and from mirror.gcr.io on 2026-12-11), so a rebuild gets the same base. To move
# to a newer base, resolve the new tag's digest, change both here and re-run the tests.
FROM apify/actor-node:26-slim@sha256:30e115e472ecd784376efd60cd209de7fc73cf88fda02f32ca6f65b2bc762ba5

USER myuser
WORKDIR /usr/src/app

# Runtime dependencies first, so source edits keep this layer cached: the Apify SDK, the MCP server
# and zod, installed exactly as the committed package-lock.json says (versions and integrity hashes,
# transitive ones too). `npm ci` fails if the lockfile and package.json disagree, and never resolves
# a newer release at build time: this container carries the caller's Apify token.
COPY --chown=myuser:myuser actors/skill-scan/package.json actors/skill-scan/package-lock.json actors/skill-scan/
RUN npm ci --prefix actors/skill-scan --omit=dev --ignore-scripts --no-audit --no-fund

# The engine, with the root package.json that marks it as an ES module, then the Actor.
COPY --chown=myuser:myuser package.json ./
COPY --chown=myuser:myuser src src
COPY --chown=myuser:myuser actors/skill-scan/.actor/input_schema.json actors/skill-scan/.actor/
COPY --chown=myuser:myuser actors/skill-scan/src actors/skill-scan/src

# Fail the build, not a user's run, if a module does not load or the self-scan does not report.
RUN node actors/skill-scan/src/check-build.ts

CMD ["node", "actors/skill-scan/src/main.ts"]
