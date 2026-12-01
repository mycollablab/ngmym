<script lang="ts" generics="T">
  import type { Column, TableView } from '../lib/table.svelte';

  let { view, columns }: { view: TableView; columns: Column<T>[] } = $props();
</script>

<thead>
  <tr>
    {#each columns as c (c.key)}
      {#if c.sort}
        <th class={c.class} aria-sort={view.key === c.key ? (view.desc ? 'descending' : 'ascending') : 'none'}>
          <button type="button" class="sort" class:on={view.key === c.key} onclick={() => view.toggle(c.key)}
            title={view.key !== c.key ? `Sort by ${c.label.toLowerCase()}` : view.desc ? 'Back to the original order' : 'Sort the other way'}>
            {c.label}<span class="arrow" aria-hidden="true">{view.key === c.key ? (view.desc ? '▼' : '▲') : '↕'}</span>
          </button>
        </th>
      {:else}
        <th class={c.class}>{c.label}</th>
      {/if}
    {/each}
  </tr>
</thead>

<style>
  .sort {
    all: unset; cursor: pointer; display: inline-flex; align-items: center; gap: 5px;
    font: inherit; color: inherit; text-transform: inherit; letter-spacing: inherit;
  }
  .sort:hover, .sort.on { color: var(--text); }
  .sort:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; border-radius: 3px; }
  .arrow { font-size: 9px; opacity: 0.45; }
  .sort.on .arrow, .sort:hover .arrow { opacity: 1; }
</style>
