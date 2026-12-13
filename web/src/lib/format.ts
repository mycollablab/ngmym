const nf = new Intl.NumberFormat('en-US');
const compact = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 });

export const num = (n: number | null | undefined) => (n == null ? '-' : nf.format(n));
export const short = (n: number | null | undefined) => (n == null ? '-' : compact.format(n));

export function bytes(n: number | null | undefined): string {
  if (n == null) return '-';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

// Durations arrive in microseconds.
export function micros(us: number | null | undefined): string {
  if (us == null) return '-';
  if (us < 1000) return `${Math.round(us)} µs`;
  if (us < 1_000_000) return `${(us / 1000).toFixed(us < 10_000 ? 1 : 0)} ms`;
  return `${(us / 1_000_000).toFixed(2)} s`;
}

export function percent(fraction: number): string {
  const p = fraction * 100;
  return `${p > 0 && p < 0.1 ? p.toFixed(2) : p.toFixed(1)}%`;
}

export function dateTime(unixSeconds: number | null | undefined): string {
  if (!unixSeconds) return '-';
  return new Date(unixSeconds * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export function date(unixSeconds: number | null | undefined): string {
  if (!unixSeconds) return '-';
  return new Date(unixSeconds * 1000).toLocaleDateString(undefined, { dateStyle: 'medium' });
}

// "in 3 days", "2 hours ago"
export function relative(unixSeconds: number | null | undefined): string {
  if (!unixSeconds) return '-';
  const diff = unixSeconds - Date.now() / 1000;
  const abs = Math.abs(diff);
  const [value, unit] =
    abs < 90 ? [Math.round(abs), 'second'] : abs < 5400 ? [Math.round(abs / 60), 'minute'] : abs < 129600 ? [Math.round(abs / 3600), 'hour'] : [Math.round(abs / 86400), 'day'];
  const label = `${value} ${unit}${value === 1 ? '' : 's'}`;
  return diff >= 0 ? `in ${label}` : `${label} ago`;
}

// Whether a certificate with these names is valid for a domain. A wildcard
// stands for exactly one label: *.example.com covers www.example.com, but
// neither example.com itself nor a.b.example.com.
export function covers(certDomains: string[], domain: string): boolean {
  const d = domain.toLowerCase();
  return certDomains.some((c) => {
    c = c.toLowerCase();
    if (c === d) return true;
    if (!c.startsWith('*.')) return false;
    const rest = d.split('.').slice(1).join('.');
    return rest !== '' && rest === c.slice(2) && !d.startsWith('*.');
  });
}

// The domains of a list that a certificate with these names does not cover.
export function uncovered(certDomains: string[], domains: string[]): string[] {
  return domains.filter((d) => !covers(certDomains, d));
}

// The country's name in the browser's language, from its ISO code.
let regionNames: Intl.DisplayNames | null = null;
export function countryName(code: string | null | undefined): string {
  if (!code) return '(unknown)';
  try {
    regionNames ??= new Intl.DisplayNames(undefined, { type: 'region' });
    return regionNames.of(code.toUpperCase()) ?? code;
  } catch {
    return code;
  }
}
