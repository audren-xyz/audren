# Audren Web App (`audren.xyz`)

Static-export Next.js 16 site + Cloudflare Worker (`worker/index.ts`) hosting the Audren landing page, interactive guides (`/how-it-works/`), comparison matrix (`/compare/`), Shielded Wallet, Proof Permissions & Browser Sandbox (`/demo/`), Gateway Policy Builder (`/gateways/`), 4-SDK Developer hub (`/developers/`), and full protocol specification (`/architecture/`).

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
