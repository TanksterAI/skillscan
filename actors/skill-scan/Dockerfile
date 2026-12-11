# Apify Actor image for Skill Scan (batch runs, and Standby with MCP at /mcp).
#
# The Docker context is the repository root (.actor/actor.json: "dockerContextDir": "../../.."), so
# the image takes the skillscan engine from where it lives, at the same paths, instead of a forked
# copy. Node runs the TypeScript sources directly (type stripping is on by default in Node 26):
# there is no build step to drift. The engine itself is plain ES modules with no dependencies.
FROM apify/actor-node:26-slim

USER myuser
WORKDIR /usr/src/app

# Runtime dependencies first, so source edits keep this layer cached: the Apify SDK, the MCP server
# and zod, pinned exactly in the Actor's package.json with no lockfile.
COPY --chown=myuser:myuser actors/skill-scan/package.json actors/skill-scan/
RUN npm install --prefix actors/skill-scan --omit=dev --ignore-scripts --no-package-lock --no-audit --no-fund

# The engine, with the root package.json that marks it as an ES module, then the Actor.
COPY --chown=myuser:myuser package.json ./
COPY --chown=myuser:myuser src src
COPY --chown=myuser:myuser actors/skill-scan/.actor/input_schema.json actors/skill-scan/.actor/
COPY --chown=myuser:myuser actors/skill-scan/src actors/skill-scan/src

# Fail the build, not a user's run, if a module does not load or the self-scan does not report.
RUN node actors/skill-scan/src/check-build.ts

CMD ["node", "actors/skill-scan/src/main.ts"]
