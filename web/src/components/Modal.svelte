<script lang="ts">
  import type { Snippet } from 'svelte';

  let { title, onclose, wide = false, children, footer }: { title: string; onclose: () => void; wide?: boolean; children: Snippet; footer?: Snippet } = $props();

  let dialog: HTMLDialogElement;
  // A click on the backdrop closes the dialog only when the press started
  // there too: selecting text and releasing outside must not discard a form.
  let pressedOutside = false;
  $effect(() => {
    dialog.showModal();
  });
</script>

<!-- The native dialog gives focus trapping and Escape for free. -->
<dialog bind:this={dialog} class:wide onclose={onclose} onmousedown={(e) => (pressedOutside = e.target === dialog)} onclick={(e) => e.target === dialog && pressedOutside && dialog.close()}>
  <header class="spread">
    <h2>{title}</h2>
    <button class="small" onclick={() => dialog.close()} aria-label="Close">Close</button>
  </header>
  <div class="body">{@render children()}</div>
  {#if footer}<footer class="row">{@render footer()}</footer>{/if}
</dialog>

<style>
  dialog {
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--surface);
    color: var(--text);
    padding: 0;
    width: min(560px, calc(100vw - 32px));
    max-height: calc(100vh - 48px);
    box-shadow: 0 16px 48px rgba(0, 0, 0, 0.25);
  }
  dialog[open] { display: flex; flex-direction: column; }
  dialog.wide { width: min(860px, calc(100vw - 32px)); }
  dialog::backdrop { background: rgba(0, 0, 0, 0.45); }
  header { padding: 14px 18px; border-bottom: 1px solid var(--border); }
  .body { padding: 18px; overflow-y: auto; display: flex; flex-direction: column; gap: 14px; }
  footer { padding: 12px 18px; border-top: 1px solid var(--border); justify-content: flex-end; }
</style>
