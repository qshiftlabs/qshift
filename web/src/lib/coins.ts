// Coins for the public API: each coin points to the tracked repos of its node software (tracker/coins.json).
import list from "../../../tracker/coins.json";
import { noCryptoFound, type TrackerEntry } from "./tracker";

export interface Coin {
  symbol: string;
  name: string;
  coingecko?: string;
  /** tracked repos; the first is the main client and gives the coin's grade */
  clients: string[];
  note?: string;
}

export const coins: Coin[] = list.coins;

/** most coins one call may ask for */
export const maxCoinsPerCall = 100;

/** by symbol (BTC) or CoinGecko id (bitcoin), any case */
export function coinOf(id: string): Coin | undefined {
  const k = id.trim().toLowerCase();
  return coins.find((c) => c.symbol.toLowerCase() === k) ?? coins.find((c) => c.coingecko === k);
}

/** the coin as data: its grade from the main client, and every client with its own grade */
export function coinJson(c: Coin, entries: TrackerEntry[], appUrl: string) {
  const site = appUrl.replace(/\/$/, "");
  const byRepo = new Map(entries.map((e) => [e.repo, e]));
  const clients = c.clients.map((repo) => {
    const e = byRepo.get(repo);
    const r = e?.row;
    return {
      repo,
      name: e?.name ?? repo,
      grade: r && !noCryptoFound(r) ? r.grade : null,
      ...(r ? { scannedAt: new Date(r.scanned_at).toISOString(), weakToday: r.high, quantumVulnerable: r.critical } : {}),
      page: `${site}/open-source/${repo}`,
    };
  });
  const main = clients[0];
  return {
    symbol: c.symbol,
    name: c.name,
    ...(c.coingecko ? { coingecko: c.coingecko } : {}),
    grade: main?.grade ?? null,
    ...(main?.scannedAt ? { scannedAt: main.scannedAt } : {}),
    mainClient: main?.repo,
    ...(c.note ? { note: c.note } : {}),
    page: main?.page,
    badge: `${site}/coins/${c.symbol}/badge.svg`,
    icon: `${site}/coins/${c.symbol}/badge.svg?style=icon`,
    api: `${site}/api/v1/coins/${c.symbol}`,
    clients,
  };
}
