// Sorting and live search for the list pages.

type Sortable = string | number | boolean | null | undefined;

export interface Column<T> {
  key: string;
  label: string;
  // What the column sorts by. Without it the header is not clickable.
  sort?: (row: T) => Sortable;
  class?: string;
}

export class TableView {
  query = $state('');
  key = $state('');
  desc = $state(false);

  // A click sorts ascending, a second descending, a third restores the
  // original order.
  toggle(key: string) {
    if (this.key !== key) {
      this.key = key;
      this.desc = false;
    } else if (!this.desc) {
      this.desc = true;
    } else {
      this.key = '';
      this.desc = false;
    }
  }

  // rows that match every word of the search, in the chosen order. text is
  // what a row can be found by.
  apply<T>(rows: T[], columns: Column<T>[], text: (row: T) => string): T[] {
    const words = this.query.toLowerCase().split(/\s+/).filter(Boolean);
    let out = rows;
    if (words.length) {
      out = rows.filter((r) => {
        const hay = text(r).toLowerCase();
        return words.every((w) => hay.includes(w));
      });
    }
    const by = columns.find((c) => c.key === this.key)?.sort;
    if (!by) return out;
    const dir = this.desc ? -1 : 1;
    return out
      .map((row, i) => ({ row, i, v: by(row) }))
      .sort((a, b) => compare(a.v, b.v, dir) || a.i - b.i)
      .map((x) => x.row);
  }
}

// Empty values go last in either direction.
function compare(a: Sortable, b: Sortable, dir: number): number {
  const ea = a === null || a === undefined || a === '';
  const eb = b === null || b === undefined || b === '';
  if (ea || eb) return ea === eb ? 0 : ea ? 1 : -1;
  if (typeof a === 'number' && typeof b === 'number') return (a - b) * dir;
  if (typeof a === 'boolean' && typeof b === 'boolean') return (Number(b) - Number(a)) * dir;
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' }) * dir;
}
