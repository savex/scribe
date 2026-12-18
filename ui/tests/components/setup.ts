// jsdom has no layout and no ResizeObserver (Svelte's bind:clientHeight uses one): a no-op one,
// so list heights read 0 and no row count is sent.
class NoResize {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver ??= NoResize as unknown as typeof ResizeObserver;
