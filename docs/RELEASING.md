# Releasing

open.vault is on npm as `@journey-to-code/open.vault`. A release is a
version number, a changelog heading, a tag, and a publish.

## Each release

1. On a branch: set `version` in `package.json`, and in `CHANGELOG.md` put
   a `## [x.y.z] - date` heading under `## [Unreleased]`, above the lines it
   releases. Merge it once CI passes.
2. On GitHub, draft a release with a new tag `vx.y.z` on `main`, paste that
   version's changelog lines, and publish it.
3. The Publish workflow checks the tag against `package.json`, runs the
   tests, and publishes. Nothing is published if either fails.

Version numbers follow Semantic Versioning. The envelope format has its own
number, the `v` in every envelope, and changes far less often: a new one
means stored data was sealed in the old one, so say in the changelog what
still opens.

## Once, before the first release from the workflow

npm can't be told to trust a workflow for a package that doesn't exist yet,
so the first version is published by hand.

1. From a clean checkout of the tagged commit, signed in to npm as someone
   who may publish under `@journey-to-code`:

   ```sh
   npm test
   npm publish
   ```

2. On npmjs.com, open the package's settings and add a **trusted
   publisher**: GitHub Actions, organization `journey-to-code-org`,
   repository `open.vault`, workflow file `publish.yml`.
3. In the same settings, require two-factor sign-in and **disallow
   tokens** for publishing, so the workflow is the only way a new version
   gets out.

There is no npm token in this repository's secrets, and there shouldn't be.
