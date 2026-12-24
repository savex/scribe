// The explanations of value labels: any element with `data-tip` shows its text after the pointer
// rested on it for TIP_DELAY_MS (Tooltip.svelte draws it). Not a setting: change it here.
export const TIP_DELAY_MS = 3000;

/** The attributes of a label that is explained: `about` in a sentence, under its `name`. */
export const tip = (about: string | undefined, name = "") =>
  about || name ? { "data-tip": about ?? "", "data-tip-name": name } : {};
