# Audren Web App (`audren.xyz`)

Static-export Next.js 16 site + Cloudflare Worker (`worker/index.ts`) hosting the landing page, animated guides (`/how-it-works/`), honest comparison (`/compare/`), live `0 B`-setup WebAssembly prover & 1-TX Spending Card sandbox (`/demo/`), interactive Gateway Policy Builder (`/gateways/`), 4-SDK Developer hub (`/developers/`), and full technical specification (`/architecture/`).

## Local Development & Verification

```bash
# Build local @audren-xyz/sdk prerequisite once (apps/web links file:../../packages/sdk):
CI=1 npx --yes pnpm@10 --dir ../../packages/sdk install --frozen-lockfile
CI=1 npx --yes pnpm@10 --dir ../../packages/sdk build

# Then install, run, check, and dry-run apps/web:
CI=1 npx --yes pnpm@10 install --frozen-lockfile
CI=1 npx --yes pnpm@10 dev
CI=1 npx --yes pnpm@10 check
CI=1 npx --yes pnpm@10 deploy:dry-run
```
