<script lang="ts">
  // A time-series line chart on uPlot. One y axis, at most three series in
  // the fixed palette order, a crosshair with a live legend on hover, and a
  // legend row that names every series so color never carries identity alone.
  import uPlot from 'uplot';

  interface SeriesDef { label: string; slot: 1 | 2 | 3; values: (number | null)[] }

  let { times, series, format = (v: number) => String(v), height = 220, fill = false }:
    { times: number[]; series: SeriesDef[]; format?: (v: number) => string; height?: number; fill?: boolean } = $props();

  let el: HTMLDivElement;
  let plot: uPlot | undefined;

  const cssVar = (name: string) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

  function isolated(u: uPlot, seriesIdx: number): number[] | null {
    const d = u.data[seriesIdx];
    const out: number[] = [];
    for (let i = 0; i < d.length; i++) {
      if (d[i] != null && d[i - 1] == null && d[i + 1] == null) out.push(i);
    }
    return out;
  }

  function build() {
    plot?.destroy();
    const axisColor = cssVar('--muted');
    const grid = { stroke: cssVar('--grid'), width: 1 };
    const ticks = { stroke: cssVar('--axis'), width: 1 };
    plot = new uPlot(
      {
        width: el.clientWidth,
        height,
        padding: [8, 8, 0, 0],
        cursor: { y: false, points: { size: 8 } },
        legend: { live: true },
        scales: { x: { time: true }, y: { range: (_u, _min, max) => [0, max > 0 ? max * 1.1 : 1] } },
        axes: [
          { stroke: axisColor, grid: { show: false }, ticks, font: '11px system-ui', size: 28 },
          { stroke: axisColor, grid, ticks: { show: false }, font: '11px system-ui', size: 56, values: (_u, vals) => vals.map((v) => format(v)) },
        ],
        series: [
          { value: (_u, v) => (v == null ? '-' : new Date(v * 1000).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' })) },
          ...series.map((s) => {
            const color = cssVar(`--series-${s.slot}`);
            return {
              label: s.label,
              stroke: color,
              width: 2,
              spanGaps: false,
              // Draw a marker only where a value has no neighbor to connect
              // to; otherwise a lone sample between idle buckets is invisible.
              points: { show: true, size: 6, filter: isolated },
              fill: fill && series.length === 1 ? color + '1f' : undefined,
              value: (_u: uPlot, v: number | null) => (v == null ? '-' : format(v)),
            };
          }),
        ],
      },
      [times, ...series.map((s) => s.values)] as uPlot.AlignedData,
      el,
    );
  }

  // Rebuild when the data changes (cheap at ~300 points) and when the
  // container or color scheme changes.
  $effect(() => {
    void times;
    void series;
    build();
  });

  $effect(() => {
    const ro = new ResizeObserver(() => plot?.setSize({ width: el.clientWidth, height }));
    ro.observe(el);
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    mq.addEventListener('change', build);
    return () => {
      ro.disconnect();
      mq.removeEventListener('change', build);
      plot?.destroy();
    };
  });
</script>

<div class="chart" bind:this={el}></div>

<style>
  .chart { width: 100%; min-width: 0; }
  .chart :global(.u-legend) { font: 12px var(--sans); color: var(--text-2); text-align: left; padding-top: 4px; }
  .chart :global(.u-legend .u-value) { color: var(--text); font-variant-numeric: tabular-nums; }
  .chart :global(.u-legend .u-marker) { border-radius: 2px; }
  .chart :global(.u-legend th) { text-transform: none; letter-spacing: 0; font-size: 12px; padding: 0; border: 0; color: var(--text-2); font-weight: 500; }
  .chart :global(.u-legend td) { padding: 0; border: 0; }
  .chart :global(.u-legend tr:hover > td) { background: none; }
</style>
