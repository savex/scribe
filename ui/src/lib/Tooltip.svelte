<script lang="ts">
  // The tooltip of the label under the pointer (tip.ts): shown after it rested there for
  // TIP_DELAY_MS, gone when the pointer leaves, a key or button is pressed or something scrolls.
  import { TIP_DELAY_MS } from "./tip";

  let shown = $state<{ name: string; about: string } | null>(null);
  let box = $state<HTMLElement>();
  let over: Element | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const hide = () => {
    clearTimeout(timer);
    shown = null;
  };
  const show = (el: Element) => {
    if (!el.isConnected) return;
    shown = { name: el.getAttribute("data-tip-name") ?? "", about: el.getAttribute("data-tip") ?? "" };
  };
  const move = (e: PointerEvent) => {
    const el = e.target instanceof Element ? e.target.closest("[data-tip]") : null;
    if (el === over) return;
    over = el;
    hide();
    if (el) timer = setTimeout(() => show(el), TIP_DELAY_MS);
  };
  const leave = () => {
    over = null;
    hide();
  };
  // Under the label, above it where there is no room, always inside the window. Set through the
  // style object, which the CSP allows (it refuses style attributes in markup).
  $effect(() => {
    if (!shown || !box || !over) return;
    const label = over.getBoundingClientRect();
    const { width, height } = box.getBoundingClientRect();
    const below = label.bottom + 6;
    const top = below + height > window.innerHeight - 4 ? label.top - height - 6 : below;
    box.style.left = `${Math.max(4, Math.min(label.left, window.innerWidth - width - 4))}px`;
    box.style.top = `${Math.max(4, top)}px`;
  });
  $effect(() => () => clearTimeout(timer));
</script>

<svelte:window onpointerover={move} onpointerdown={hide} onkeydown={hide} onscrollcapture={hide} onblur={leave} />
<svelte:document onpointerleave={leave} />

{#if shown}
  <div class="tip" role="tooltip" bind:this={box}>
    {#if shown.name}<b>{shown.name}</b>{/if}{#if shown.about}<span>{shown.about}</span>{/if}
  </div>
{/if}
