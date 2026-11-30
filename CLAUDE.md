# CLAUDE.md — rcan-ts

The official TypeScript SDK for the RCAN robot communication protocol. Node.js 18+. Surface: `RCANMessage` (create/validate/serialize), `RobotURI`, the `MessageType` enum, `validateLoaForScope()` for Level-of-Assurance enforcement, plus federation, consent, multimodal, replay, and delegation support.

**Don't write version numbers or test counts into this file.** `src/version.ts` holds `SPEC_VERSION` and `SDK_VERSION`; `package.json` holds the published version. (This file previously carried three contradictory version/count claims.)

## Gotchas

- **The published npm package is `rcan-ts`** — NOT `@continuonai/rcan`, which 404s. Verify with `npm view rcan-ts version`.
- **`MessageType` integers MUST match rcan-py exactly.** They are canonical wire values — never renumber an existing one, only append. A mismatch between the two SDKs is a silent cross-language protocol break.
- **`contribute` sits between chat and control** in scope ordering. `validateLoaForScope()` maps it to `minLoaChat`, not its own tier: `discover`/`status` → `minLoaDiscover`/`minLoaStatus`, `chat`/`contribute` → `minLoaChat`, `control` → `minLoaControl`, `safety` → `minLoaSafety`.

## Conventions

- Strict TypeScript — **no `any` in public APIs**.
- Everything public is exported from `src/index.ts`; don't let consumers deep-import.
- Tests use Jest with ts-jest.
- **No runtime dependencies beyond built-in Node modules.** Staying dependency-free is deliberate — adding one is a real decision.
