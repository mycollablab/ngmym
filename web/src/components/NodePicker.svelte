<script lang="ts">
  // Chooses whose analytics are shown: this node, others, or any combination.
  // Analytics stay on the node that recorded them; the server combines the
  // answers of the nodes chosen here.
  import { cluster, selectNodes } from '../lib/state.svelte';

  const nodes = $derived(cluster.status.nodes);
  const all = $derived(nodes.length > 0 && cluster.selected.length === nodes.filter((n) => n.node?.analytics !== false).length);

  function toggle(id: string) {
    const next = cluster.selected.includes(id) ? cluster.selected.filter((x) => x !== id) : [...cluster.selected, id];
    if (next.length) selectNodes(next); // at least one node stays chosen
  }
</script>

{#if cluster.status.enabled && nodes.length > 1}
  <div class="nodes" role="group" aria-label="Nodes to show data from">
    <span class="lbl">Nodes</span>
    {#each nodes as n (n.id)}
      {@const none = n.node?.analytics === false}
      <label class="check" class:off={!n.reachable || none} title={none ? 'This node records no analytics' : n.reachable ? undefined : 'This node cannot be reached right now'}>
        <input type="checkbox" checked={cluster.selected.includes(n.id)} onchange={() => toggle(n.id)}
          disabled={none || (cluster.selected.length === 1 && cluster.selected[0] === n.id)} />
        {n.name}{#if n.self}<span class="muted"> (this node)</span>{/if}{#if none}<span class="muted"> (no analytics)</span>{/if}
      </label>
    {/each}
    <button type="button" class="link" onclick={() => selectNodes(all && cluster.status.self && nodes.find((n) => n.self)?.node?.analytics !== false ? [cluster.status.self] : nodes.filter((n) => n.node?.analytics !== false).map((n) => n.id))}>
      {all ? 'This node only' : 'All nodes'}
    </button>
  </div>
{/if}

<style>
  .nodes { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 14px; }
  .lbl { font-size: 12.5px; font-weight: 600; color: var(--text-2); }
  .off { opacity: 0.6; }
</style>
