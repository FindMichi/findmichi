# Contributing

Thanks for helping! Before your first pull request is merged you need to sign the [CLA](CLA.md); the CLA Assistant check on the pull request explains how (one comment, once).

## Ground rules

- **Self-hosted only.** Never add a default server, telemetry, analytics, update checks or calls to third-party services (including "what is my IP" services). CI runs `scripts/banned-strings.sh` on sources and build artifacts.
- **Secure coding (OWASP Top 10 / ASVS 5.0).** Parameterised SQL only; no `innerHTML`/inline scripts; validate all input; never log secrets; constant-time comparisons for secrets; cookies `HttpOnly; Secure; SameSite=Strict`; CSRF tokens on every state-changing form.
- **No home-made cryptography.** Use vetted libraries only.
- **Licences.** Add an SPDX header to new files: `AGPL-3.0-only` under `server/`, `Apache-2.0` elsewhere.
- **Tests.** Security-relevant code (authentication, ban ladder, access control, egress policy) needs tests.

## Development

```sh
# server
cd server && go test -race ./...
# extension
cd extension && npm ci && npm run check && npm run build
# repository checks
scripts/banned-strings.sh --self-test && scripts/banned-strings.sh && scripts/check-spdx.sh
```

Commit messages: short imperative summary, details in the body.
