// copies self-hosted font files from node_modules into public/fonts
import { copyFileSync, mkdirSync } from "node:fs";

const files = [
  ["@fontsource-variable/sora/files/sora-latin-wght-normal.woff2", "sora.woff2"],
  ["@fontsource/jetbrains-mono/files/jetbrains-mono-latin-400-normal.woff2", "jetbrains-mono-400.woff2"],
];
mkdirSync("public/fonts", { recursive: true });
for (const [from, to] of files) copyFileSync(`node_modules/${from}`, `public/fonts/${to}`);
console.log(`copied ${files.length} font files`);
