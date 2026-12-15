import nextVitals from "eslint-config-next/core-web-vitals";

const config = [
  ...nextVitals,
  {
    ignores: [".next/**", "out/**", "dist/**", "dist-worker/**", "public/wasm/**"],
  },
];

export default config;
