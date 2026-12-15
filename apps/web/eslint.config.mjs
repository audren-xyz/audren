import nextVitals from "eslint-config-next/core-web-vitals";

const config = [
  ...nextVitals,
  {
    ignores: [".next/**", "out/**", "public/wasm/**", "worker.ts"],
  },
];

export default config;
