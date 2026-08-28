# cim frontend workspace

This directory holds the cim frontend projects (npm workspaces, one
place, unified management):

| Member          | Package       | Purpose                                     |
|-----------------|---------------|---------------------------------------------|
| `sdk/`          | `@cim/sdk`    | TypeScript client SDK (fetch, zero deps)    |
| `cim-web/`      | `cim-web`     | cim 管理控制台                              |

Adding a future frontend project = add a directory here and register it
in `workspaces` below — nothing at the repo root changes.

> **门户 (`cim-portal`) 已迁至独立仓库 `~/workspace/web/`**: 产品注册 +
> dashboard + iframe 切换。接入新产品 = 在新仓库的 `src/products/`
> 放一个 ts 文件, 构建其独立镜像 (`make image`)。详见该仓库 README。

## Consuming `@cim/sdk` as a library
`cim-web` is the **reference sample** for SDK consumption. It treats
the SDK exactly like any other npm library — a normal dependency
declaration, no path aliases, no source-copying:

```jsonc
// frontend/cim-web/package.json
{
  "dependencies": {
    // npm resolves the range to the workspace member (frontend/sdk)
    // before looking at any registry; once the SDK is published, the
    // same range resolves to the published package with no code
    // change. pnpm/yarn users may write "workspace:*" instead.
    "@cim/sdk": "^0.1.0"
  }
}
```

```ts
// any module in the consumer — plain package import
import { CimClient, SessionManager, type SessionState } from '@cim/sdk';
```

### Recipe for a new project *inside* this workspace

1. `mkdir frontend/<name> && cd frontend/<name>` — give it a
   `package.json` with `"name"` and `"@cim/sdk": "workspace:*"`.
2. Register the directory in the `workspaces` array of
   `frontend/package.json`.
3. `cd frontend && npm install` — npm links `node_modules/@cim/sdk` to
   `frontend/sdk`.
4. Build the SDK once before type-checking the consumer:
   `npm run build --workspace @cim/sdk` (types resolve from
   `sdk/dist/index.d.ts`).
5. Add a script entry (e.g. `build`, `test`) and reach it with
   `npm run <script> --workspace <name>`.

### Recipe for a consumer *outside* this workspace

The SDK is an ordinary package — point a `file:` dependency at it:

```jsonc
{
  "dependencies": {
    "@cim/sdk": "file:../cim/frontend/sdk"
  }
}
```

`npm install` symlinks it like a published lib; build
(`npm run build` inside `sdk/`) before the consumer's type-check runs.
When the SDK is eventually published to a registry, the dependency
becomes a plain version range — consumer code does not change.

## Commands (run inside `frontend/`)

| Command                     | Effect                                            |
|-----------------------------|---------------------------------------------------|
| `npm install`               | Install all workspace members                     |
| `npm test`                  | `@cim/sdk` unit tests (vitest)                    |
| `npm run build`             | Build SDK, then type-check + build the console (→ `cim-web/dist/`) |
| `npm run dev`               | Console dev server :3000, proxies `/apis`, `/token`, `/authz`, `/userinfo` to `CIM_BACKEND_PORT` (default :30050) |
| `npm run typecheck`         | `tsc --noEmit` in every member                   |

The console build emits to `cim-web/dist/`; `make web-build` /
`web-image` package it for nginx hosting. `make web-install` /
`web-test` / `web-dev` wrap the relevant targets from the repo root.