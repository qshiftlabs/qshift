/** one CSV cell, quoted, with spreadsheet formulas defused */
export function csvCell(v: unknown): string {
  const s = String(v ?? "");
  return `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`;
}

export const csvLine = (cells: unknown[]) => cells.map(csvCell).join(",");
