<script lang="ts">
  import type { TableView } from '../lib/table.svelte';

  // shown and total say how much of the list the search leaves.
  let { view, shown, total, placeholder = 'Search' }: { view: TableView; shown: number; total: number; placeholder?: string } = $props();
</script>

{#if total > 0}
  <div class="search">
    <input type="search" bind:value={view.query} {placeholder} aria-label={placeholder} spellcheck="false" autocomplete="off"
      onkeydown={(e) => { if (e.key === 'Escape') view.query = ''; }} />
    {#if view.query.trim()}
      <span class="muted count" role="status">{shown} of {total}</span>
      <button type="button" class="small" onclick={() => (view.query = '')}>Clear</button>
    {/if}
  </div>
{/if}

<style>
  .search { display: flex; align-items: center; gap: 10px; }
  .search input { max-width: 420px; }
  .count { font-size: 12.5px; white-space: nowrap; }
</style>
